//! Bounded dependency scheduling independent of the translation toolchain.
use std::{collections::{BTreeMap,BTreeSet}, sync::mpsc, time::{Duration, Instant}};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Passed, Failed, Blocked }

impl State {
    pub fn label(self) -> &'static str {
        match self { Self::Passed => "passed", Self::Failed => "failed", Self::Blocked => "blocked" }
    }
}

#[derive(Debug)]
pub struct Stage<T> {
    pub name: &'static str,
    pub dependencies: Vec<&'static str>,
    pub task: T,
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub state: State,
    pub elapsed: Duration,
    pub started: Option<Duration>,
    pub workers: usize,
    pub error: Option<String>,
}

fn validate<T>(stages: &[Stage<T>]) -> Result<Vec<Vec<usize>>, String> {
    let names: BTreeSet<_> = stages.iter().map(|stage| stage.name).collect();
    if names.len() != stages.len() { return Err("duplicate pipeline stage".into()); }
    let edges: Vec<Vec<usize>> = stages.iter().map(|stage| {
        stage.dependencies.iter().map(|name| stages.iter().position(|other| other.name == *name)
            .ok_or_else(|| format!("{} requires unknown stage {name}", stage.name))).collect()
    }).collect::<Result<_, String>>()?;
    let mut resolved = BTreeSet::new();
    loop {
        let before = resolved.len();
        for (index, dependencies) in edges.iter().enumerate() {
            if dependencies.iter().all(|dep| resolved.contains(dep)) { resolved.insert(index); }
        }
        if resolved.len() == stages.len() { return Ok(edges); }
        if resolved.len() == before { return Err("pipeline dependency cycle".into()); }
    }
}

// Rank each stage by its estimated duration plus the longest downstream path.
// The validated graph is acyclic; resolve consumers before their dependencies.
fn critical_ranks(edges:&[Vec<usize>],costs:&[Duration])->Vec<Duration>{
    let mut consumers=vec![Vec::new();edges.len()];
    for (index,dependencies) in edges.iter().enumerate(){
        for &dependency in dependencies{consumers[dependency].push(index);}
    }
    let mut ranks=vec![None;edges.len()];
    let mut remaining=edges.len();
    while remaining!=0{
        for (index,children) in consumers.iter().enumerate(){
            if ranks[index].is_some()||children.iter().any(|&child|ranks[child].is_none()){continue;}
            let tail=children.iter().filter_map(|&child|ranks[child]).max().unwrap_or(Duration::ZERO);
            ranks[index]=Some(costs[index].saturating_add(tail));
            remaining-=1;
        }
    }
    ranks.into_iter().map(Option::unwrap).collect()
}

pub fn run<T:Sync>(
    stages:&[Stage<T>],jobs:usize,
    execute:impl Fn(&Stage<T>)->Result<(),String>+Sync,
    completed:impl FnMut(&Stage<T>,&Outcome),
)->Result<Vec<Outcome>,String>{
    run_estimated(stages,jobs,&vec![Duration::ZERO;stages.len()],execute,completed)
}

/// Stop admitting work on failure, but join every already-running worker.
/// Costs affect ordering only; they never bypass dependencies or verification.
pub fn run_estimated<T: Sync>(
    stages: &[Stage<T>], jobs: usize, costs:&[Duration],
    execute: impl Fn(&Stage<T>) -> Result<(), String> + Sync,
    completed: impl FnMut(&Stage<T>, &Outcome),
) -> Result<Vec<Outcome>, String> {
    run_budgeted(stages,jobs,jobs,&vec![1;stages.len()],costs,|stage,_|execute(stage),completed)
}

// Allocate one slot to every admitted stage, then distribute the remaining
// slots by estimated marginal savings under an idealized parallel speedup.
// Keep a small floor so zero-duration or unmeasured stages still share fairly.
fn allocate(ready:&[usize],free:usize,limits:&[usize],costs:&[Duration])->Vec<usize>{
    let mut slots=vec![1;ready.len()];
    for _ in ready.len()..free{
        let best=(0..ready.len()).filter(|&i|slots[i]<limits[ready[i]])
            .max_by(|&a,&b|{
                let gain=|i:usize|costs[ready[i]].as_secs_f64().max(0.25)/(slots[i] as f64*(slots[i]+1) as f64);
                gain(a).total_cmp(&gain(b)).then_with(||b.cmp(&a))
            });
        let Some(i)=best else{break;};
        slots[i]+=1;
    }
    slots
}

// A newly admitted long-running stage cannot relinquish its worker pool. Leave
// room for an independent parallel branch whose prerequisites are already running.
fn admission_budget(ready:&[usize],active:&BTreeMap<usize,usize>,edges:&[Vec<usize>],
    outcomes:&[Option<Outcome>],limits:&[usize],free:usize,capacity:usize,jobs:usize)->usize{
    if ready.is_empty()||active.is_empty()||active.len()+ready.len()>=jobs{return free;}
    let reserve=(0..edges.len()).filter(|&index|outcomes[index].is_none()&&!active.contains_key(&index)&&
        !ready.contains(&index)&&limits[index]>1&&edges[index].iter().any(|dep|active.contains_key(dep))&&
        edges[index].iter().all(|&dep|active.contains_key(&dep)||
            outcomes[dep].as_ref().is_some_and(|row|row.state==State::Passed)))
        .map(|index|{
            // These prerequisite pools must already be released before the next
            // stage can start. Reserve only the shortfall, not a second pool.
            let released:usize=edges[index].iter().filter_map(|dep|active.get(dep)).sum();
            // The verification and analysis branches have comparable long
            // tails. Keep up to half the budget available for a newly ready
            // parallel stage instead of leaving later work with one worker.
            (capacity/2).min(limits[index]).saturating_sub(released)
        }).max().unwrap_or(0);
    free-free.saturating_sub(ready.len()).min(reserve)
}

/// Share a finite worker budget between ready stages. A lone parallel stage
/// receives the full budget; independent lightweight stages reserve one slot.
/// Briefly reserve capacity for an independent branch that is about to become ready.
/// Budgets are advisory limits for external tools, not OS CPU affinities.
pub fn run_budgeted<T:Sync>(
    stages:&[Stage<T>],jobs:usize,capacity:usize,limits:&[usize],costs:&[Duration],
    execute:impl Fn(&Stage<T>,usize)->Result<(),String>+Sync,
    mut completed:impl FnMut(&Stage<T>,&Outcome),
)->Result<Vec<Outcome>,String>{
    if jobs==0||capacity==0{return Err("pipeline jobs and worker budget must be positive".into());}
    if limits.len()!=stages.len()||limits.contains(&0){return Err("invalid stage worker limits".into());}
    let edges=validate(stages)?;
    if costs.len()!=stages.len(){return Err("pipeline cost inventory mismatch".into());}
    let ranks=critical_ranks(&edges,costs);
    let mut order:Vec<_>=(0..stages.len()).collect();
    order.sort_by_key(|&index|(std::cmp::Reverse(ranks[index]),index));
    let scheduler_start=Instant::now();
    let mut outcomes = vec![None; stages.len()];
    let mut active = BTreeMap::new();
    let mut free=capacity;
    let mut failed = false;
    let (send, receive) = mpsc::channel();
    std::thread::scope(|scope| {
        loop {
            if !failed {
                let ready:Vec<_>=order.iter().copied().filter(|&index|
                    outcomes[index].is_none()&&!active.contains_key(&index)&&edges[index].iter().all(|&dep|
                        outcomes[dep].as_ref().is_some_and(|row:&Outcome|row.state==State::Passed)))
                    .take((jobs-active.len()).min(free)).collect();
                let budget=admission_budget(&ready,&active,&edges,&outcomes,limits,free,capacity,jobs);
                let allocation=allocate(&ready,budget,limits,costs);
                for (index,workers) in ready.into_iter().zip(allocation){
                    free-=workers;
                    active.insert(index,workers);
                    let stage=&stages[index];
                    println!("=== Pipeline: {} ===",stage.name);
                    let (send, execute) = (send.clone(), &execute);
                    scope.spawn(move || {
                        let started = Instant::now();
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(stage,workers)))
                            .unwrap_or_else(|_| Err("stage worker panicked".into()));
                        let (state, error) = match result {
                            Ok(()) => (State::Passed, None),
                            Err(error) => (State::Failed, Some(error)),
                        };
                        let _ = send.send((index, Outcome { state, elapsed: started.elapsed(), started:Some(started.duration_since(scheduler_start)), workers,error }));
                    });
                }
            }
            if active.is_empty() { break; }
            let first=receive.recv().expect("scheduler owns a sender");
            // Reclaim all completed pools before allocating again. In particular,
            // do not admit work when a failure is already queued for processing.
            for (index,outcome) in std::iter::once(first).chain(receive.try_iter()){
                active.remove(&index);
                free+=outcome.workers;
                failed|=outcome.state==State::Failed;
                completed(&stages[index],&outcome);
                outcomes[index]=Some(outcome);
            }
        }
    });
    Ok(outcomes.into_iter().map(|row| row.unwrap_or(Outcome {
        state: State::Blocked, elapsed: Duration::ZERO, started:None, workers:0,error: None,
    })).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn stage(name: &'static str, dependencies: &[&'static str]) -> Stage<()> {
        Stage { name, dependencies: dependencies.to_vec(), task: () }
    }

    #[test]
    fn rejects_invalid_graphs_before_running() {
        for stages in [vec![stage("a", &["missing"])], vec![stage("a", &["b"]), stage("b", &["a"])],
            vec![stage("a", &[]), stage("a", &[])]] {
            assert!(run(&stages, 2, |_| panic!("invalid graph executed"), |_, _| {}).is_err());
        }
    }

    #[test]
    fn dependencies_complete_before_consumers() {
        let stages = [stage("a", &[]), stage("b", &[]), stage("c", &["a", "b"])];
        let finished = Mutex::new(BTreeSet::new());
        let rows = run(&stages, 2, |stage| {
            let mut finished = finished.lock().unwrap();
            assert!(stage.dependencies.iter().all(|name| finished.contains(name)));
            finished.insert(stage.name);
            Ok(())
        }, |_, _| {}).unwrap();
        assert!(rows.iter().all(|row| row.state == State::Passed));
    }

    #[test]
    fn longest_dependency_chain_is_scheduled_first(){
        let stages=[stage("short",&[]),stage("long",&[]),stage("consumer",&["long"]),stage("join",&["short","consumer"])];
        let costs=[2,1,10,1].map(Duration::from_secs);
        let order=Mutex::new(Vec::new());
        let rows=run_estimated(&stages,1,&costs,|stage|{
            order.lock().unwrap().push(stage.name);
            Ok(())
        },|_,_|{}).unwrap();
        assert_eq!(*order.lock().unwrap(),["long","consumer","short","join"]);
        assert!(rows.iter().all(|row|row.started.is_some()));
        assert!(run_estimated(&stages,1,&costs[..3],|_|Ok(()),|_,_|{}).is_err());
    }

    #[test]
    fn measured_expensive_stage_receives_more_workers(){
        let costs=[76,3,4,1].map(Duration::from_secs);
        let limits=[12,12,12,1];
        let slots=allocate(&[0,1,2,3],12,&limits,&costs);
        assert_eq!(slots.iter().sum::<usize>(),12);
        assert!(slots[0]>=7);
        assert_eq!(slots[3],1);
        assert!(slots[1]>0&&slots[2]>0);
        assert_eq!(allocate(&[0],12,&limits,&costs),[12]);
        assert_eq!(allocate(&[3],12,&limits,&costs),[1]);
    }

    #[test]
    fn independent_upcoming_branch_preserves_worker_capacity(){
        let active=BTreeMap::from([(0,2)]);
        let outcomes=vec![None;3];
        let edges=vec![vec![],vec![],vec![0]];
        let limits=[12;3];
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,10,12,12),6);
        let larger_pool=BTreeMap::from([(0,6)]);
        assert_eq!(admission_budget(&[1],&larger_pool,&edges,&outcomes,&limits,6,12,12),6);
        let limited=[12,12,3];
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limited,10,12,12),9);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,10,12,2),10);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&[12,12,1],10,12,12),10);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,1,12,12),1);
        let joined=vec![vec![],vec![],vec![0,1]];
        assert_eq!(admission_budget(&[1],&active,&joined,&outcomes,&limits,10,12,12),10);
    }

    #[test]
    fn worker_budget_is_shared_and_reclaimed(){
        let stages=[stage("a",&[]),stage("b",&[]),stage("light",&[]),stage("join",&["a","b","light"])];
        let rows=run_budgeted(&stages,12,12,&[12,12,1,12],&[Duration::ZERO;4],
            |_,_|Ok(()),|_,_|{}).unwrap();
        assert_eq!(rows.iter().map(|row|row.workers).collect::<Vec<_>>(),[6,5,1,12]);
        assert!(rows.iter().all(|row|row.state==State::Passed));
        let serial=run_budgeted(&stages,1,12,&[12,12,1,12],&[Duration::ZERO;4],
            |_,_|Ok(()),|_,_|{}).unwrap();
        assert_eq!(serial.iter().map(|row|row.workers).collect::<Vec<_>>(),[12,12,1,12]);
    }

    #[test]
    fn failure_blocks_downstream_work() {
        let stages = [stage("a", &[]), stage("b", &["a"]), stage("c", &["b"])];
        let rows = run(&stages, 2, |stage| {
            assert_eq!(stage.name, "a");
            Err("fixture failure".into())
        }, |_, _| {}).unwrap();
        assert_eq!(rows.iter().map(|row| row.state).collect::<Vec<_>>(),
            [State::Failed, State::Blocked, State::Blocked]);
    }
}
