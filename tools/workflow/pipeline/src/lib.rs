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
fn preferred_workers(index:usize,capacity:usize,limits:&[usize],costs:&[Duration])->usize{
    if costs[index]>=Duration::from_secs(2){(capacity/3).max(1).min(limits[index])}else{1}
}

// Do not launch a long parallel stage with just one leftover slot if a
// running stage will release capacity. The budget remains a hard bound.
fn ready_batch(order:&[usize],active:&BTreeMap<usize,usize>,edges:&[Vec<usize>],
    outcomes:&[Option<Outcome>],limits:&[usize],costs:&[Duration],
    free:usize,capacity:usize,jobs:usize)->Vec<usize>{
    let mut ready=Vec::new();
    let mut remaining=free;
    let mut waiting=false;
    for &index in order{
        if outcomes[index].is_some()||active.contains_key(&index)||
            !edges[index].iter().all(|&dep|outcomes[dep].as_ref().is_some_and(|row|row.state==State::Passed)){continue;}
        if ready.len()+active.len()>=jobs||remaining==0{break;}
        let minimum=preferred_workers(index,capacity,limits,costs);
        if minimum>remaining{
            waiting=true;
            continue;
        }
        // Backfill only short, single-slot work while a higher-ranked
        // parallel stage waits for a useful pool.
        if waiting&&(limits[index]!=1||costs[index]>=Duration::from_millis(500)){continue;}
        ready.push(index);
        remaining-=minimum;
    }
    ready
}

fn allocate(ready:&[usize],free:usize,limits:&[usize],costs:&[Duration],capacity:usize)->Vec<usize>{
    // Preserve useful minimum pools for ordinary balanced work. When one
    // stage dominates the estimated total work, let marginal savings govern
    // allocation rather than forcing three equal pools.
    let total:Duration=ready.iter().map(|&index|costs[index]).sum();
    let largest=ready.iter().map(|&index|costs[index]).max().unwrap_or_default();
    let skewed=largest>total.saturating_sub(largest).saturating_mul(4);
    let mut slots:Vec<_>=ready.iter().map(|&index|if skewed{1}else{preferred_workers(index,capacity,limits,costs)}).collect();
    for _ in slots.iter().sum::<usize>()..free{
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
    outcomes:&[Option<Outcome>],limits:&[usize],costs:&[Duration],free:usize,capacity:usize,jobs:usize)->usize{
    if ready.is_empty()||active.len()+ready.len()>=jobs{return free;}
    // Group successors which become ready together. A single prerequisite
    // can release both audit and IR; its workers must not be counted twice.
    let mut groups=BTreeMap::<Vec<usize>,Vec<usize>>::new();
    for index in 0..edges.len(){
        if outcomes[index].is_some()||active.contains_key(&index)||ready.contains(&index)||
            limits[index]<=1||!ready.iter().any(|stage|!edges[index].contains(stage))||
            !edges[index].iter().all(|&dep|active.contains_key(&dep)||ready.contains(&dep)||
                outcomes[dep].as_ref().is_some_and(|row|row.state==State::Passed)){continue;}
        let mut pending:Vec<_>=edges[index].iter().copied().filter(|dep|active.contains_key(dep)||ready.contains(dep)).collect();
        if pending.is_empty(){continue;}
        pending.sort_unstable();
        pending.dedup();
        groups.entry(pending).or_default().push(preferred_workers(index,capacity,limits,costs));
    }
    let reserve=groups.into_iter().map(|(pending,mut pools)|{
        let released:usize=pending.iter().map(|dep|active.get(dep).copied().unwrap_or_else(||
            preferred_workers(*dep,capacity,limits,costs))).sum();
        let available_jobs=jobs.saturating_sub(active.len()+ready.len()).saturating_add(pending.len());
        pools.sort_unstable_by(|a,b|b.cmp(a));
        pools.into_iter().take(available_jobs).sum::<usize>().min(capacity).saturating_sub(released)
    }).max().unwrap_or(0);
    let minimum:usize=ready.iter().map(|&index|preferred_workers(index,capacity,limits,costs)).sum();
    free-free.saturating_sub(minimum).min(reserve)
}

/// Share a finite worker budget between ready stages. A lone parallel stage
/// receives the full budget; independent lightweight stages reserve one slot.
/// Briefly reserve capacity for an independent branch that is about to become ready.
/// Budgets are advisory limits for external tools, not OS CPU affinities.
pub fn run_budgeted<T:Sync>(
    stages:&[Stage<T>],jobs:usize,capacity:usize,limits:&[usize],costs:&[Duration],
    execute:impl Fn(&Stage<T>,usize)->Result<(),String>+Sync,
    completed:impl FnMut(&Stage<T>,&Outcome),
)->Result<Vec<Outcome>,String>{
    run_budgeted_adaptive(stages,jobs,capacity,limits,costs,execute,completed,|_,_,_|false)
}

// Adjust estimates after observing a stage outcome, before admitting its
// successors. Dependency checks and the shared worker budget remain intact.
pub fn run_budgeted_adaptive<T:Sync>(
    stages:&[Stage<T>],jobs:usize,capacity:usize,limits:&[usize],initial_costs:&[Duration],
    execute:impl Fn(&Stage<T>,usize)->Result<(),String>+Sync,
    mut completed:impl FnMut(&Stage<T>,&Outcome),
    mut adjust:impl FnMut(&Stage<T>,&Outcome,&mut [Duration])->bool,
)->Result<Vec<Outcome>,String>{
    let mut costs=initial_costs.to_vec();
    if jobs==0||capacity==0{return Err("pipeline jobs and worker budget must be positive".into());}
    if limits.len()!=stages.len()||limits.contains(&0){return Err("invalid stage worker limits".into());}
    let edges=validate(stages)?;
    if costs.len()!=stages.len(){return Err("pipeline cost inventory mismatch".into());}
    let mut order:Vec<_>=(0..stages.len()).collect();
    let rank=|order:&mut [usize],costs:&[Duration]|{
        let ranks=critical_ranks(&edges,costs);
        order.sort_by_key(|&index|(std::cmp::Reverse(ranks[index]),index));
    };
    rank(&mut order,&costs);
    let scheduler_start=Instant::now();
    let mut outcomes:Vec<Option<Outcome>> = vec![None; stages.len()];
    let mut active = BTreeMap::new();
    let mut free=capacity;
    let mut failed = false;
    let mut notifications:Vec<usize>=Vec::new();
    let (send, receive) = mpsc::channel();
    std::thread::scope(|scope| {
        loop {
            if !failed {
                let ready=ready_batch(&order,&active,&edges,&outcomes,limits,&costs,free,capacity,jobs);
                let budget=admission_budget(&ready,&active,&edges,&outcomes,limits,&costs,free,capacity,jobs);
                let allocation=allocate(&ready,budget,limits,&costs,capacity);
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
            // Start newly ready work before replaying completed-stage logs.
            // A large successful log must not keep reclaimed CPU slots idle.
            for index in notifications.drain(..){
                completed(&stages[index],outcomes[index].as_ref().unwrap());
            }
            if active.is_empty() { break; }
            let first=receive.recv().expect("scheduler owns a sender");
            // Reclaim all completed pools before allocating again. In particular,
            // do not admit work when a failure is already queued for processing.
            for (index,outcome) in std::iter::once(first).chain(receive.try_iter()){
                active.remove(&index);
                free+=outcome.workers;
                failed|=outcome.state==State::Failed;
                if !failed&&adjust(&stages[index],&outcome,&mut costs){rank(&mut order,&costs);}
                outcomes[index]=Some(outcome);
                notifications.push(index);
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
    fn observed_rebuild_changes_remaining_stage_priority(){
        let stages=[stage("build",&[]),stage("warm",&["build"]),stage("cold",&["build"])];
        let order=Mutex::new(Vec::new());
        let rows=run_budgeted_adaptive(&stages,1,12,&[12;3],&[1,5,1].map(Duration::from_secs),
            |stage,_|{order.lock().unwrap().push(stage.name);Ok(())},|_,_|{},
            |stage,_,costs|{
                if stage.name=="build"{costs[2]=Duration::from_secs(30);true}else{false}
            }).unwrap();
        assert_eq!(*order.lock().unwrap(),["build","cold","warm"]);
        assert!(rows.iter().all(|row|row.state==State::Passed&&row.workers==12));
    }

    #[test]
    fn measured_expensive_stage_receives_more_workers(){
        let costs=[76,1,1,1].map(Duration::from_secs);
        let limits=[12,12,12,1];
        let slots=allocate(&[0,1,2,3],12,&limits,&costs,12);
        assert_eq!(slots.iter().sum::<usize>(),12);
        assert!(slots[0]>=7);
        assert_eq!(slots[3],1);
        assert!(slots[1]>0&&slots[2]>0);
        assert_eq!(allocate(&[0],12,&limits,&costs,12),[12]);
        assert_eq!(allocate(&[3],12,&limits,&costs,12),[1]);
    }

    #[test]
    fn dominant_rebuild_is_not_capped_by_three_ready_stages(){
        let costs=[300,16,12].map(Duration::from_secs);
        let slots=allocate(&[0,1,2],12,&[12;3],&costs,12);
        assert_eq!(slots.iter().sum::<usize>(),12);
        assert!(slots[0]>=8);
        assert!(slots[1]>0&&slots[2]>0);
        let estimated=|workers:&[usize]|costs.iter().zip(workers).map(|(cost,workers)|cost.as_secs_f64()/(*workers as f64)).sum::<f64>();
        assert!(estimated(&slots)<estimated(&[4,4,4]));
        assert_eq!(allocate(&[0,1,2],12,&[12;3],&[16,12,10].map(Duration::from_secs),12),[4,4,4]);
    }

    #[test]
    fn independent_upcoming_branch_preserves_worker_capacity(){
        let active=BTreeMap::from([(0,2)]);
        let outcomes=vec![None;3];
        let edges=vec![vec![],vec![],vec![0]];
        let limits=[12;3];
        let costs=[Duration::ZERO,Duration::ZERO,Duration::from_secs(3)];
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&costs,10,12,12),8);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&[Duration::ZERO;3],10,12,12),10);
        let larger_pool=BTreeMap::from([(0,4)]);
        assert_eq!(admission_budget(&[1],&larger_pool,&edges,&outcomes,&limits,&costs,8,12,12),8);
        let limited=[12,12,3];
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limited,&costs,10,12,12),9);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&costs,10,12,2),10);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&[12,12,1],&costs,10,12,12),10);
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&costs,1,12,12),1);
        let joined=vec![vec![],vec![],vec![0,1]];
        assert_eq!(admission_budget(&[1],&active,&joined,&outcomes,&limits,&costs,10,12,12),10);
    }

    #[test]
    fn fanout_reserves_workers_for_both_parallel_successors(){
        let active=BTreeMap::from([(0,4)]);
        let outcomes=vec![None;4];
        let edges=vec![vec![],vec![],vec![0],vec![0]];
        let limits=[12;4];
        let costs=[4,12,4,4].map(Duration::from_secs);
        let budget=admission_budget(&[1],&active,&edges,&outcomes,&limits,&costs,8,12,12);
        assert_eq!(budget,4);
        assert_eq!(allocate(&[1],budget,&limits,&costs,12),[4]);
        // A stage limit of two admits only one successor alongside validation.
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&costs,8,12,2),8);
        let cheap=[Duration::from_secs(4),Duration::from_secs(12),Duration::from_millis(100),Duration::from_millis(100)];
        assert_eq!(admission_budget(&[1],&active,&edges,&outcomes,&limits,&cheap,8,12,12),8);
    }

    #[test]
    fn expensive_parallel_work_waits_for_a_useful_pool(){
        let active=BTreeMap::from([(0,11)]);
        let outcomes=vec![None;3];
        let edges=vec![vec![],vec![],vec![]];
        let costs=[8,4,1].map(Duration::from_secs);
        let limits=[12,12,1];
        assert!(ready_batch(&[0,1,2],&active,&edges,&outcomes,&limits,&costs,1,12,12).is_empty());
        let short=[Duration::from_secs(8),Duration::from_secs(4),Duration::from_millis(100)];
        assert_eq!(ready_batch(&[0,1,2],&active,&edges,&outcomes,&limits,&short,1,12,12),[2]);
        let active=BTreeMap::from([(0,6)]);
        assert_eq!(ready_batch(&[0,1,2],&active,&edges,&outcomes,&limits,&costs,6,12,12),[1,2]);
        assert_eq!(allocate(&[1,2],6,&limits,&costs,12),[5,1]);
        assert_eq!(ready_batch(&[0,1,2],&BTreeMap::new(),&edges,&outcomes,&limits,&costs,12,12,12),[0,1,2]);
    }

    #[test]
    fn serial_prerequisite_reserves_capacity_for_parallel_consumer(){
        let active=BTreeMap::new();
        let outcomes=vec![None;3];
        let edges=vec![vec![],vec![],vec![1]];
        let limits=[12,1,12];
        let costs=[4,1,3].map(Duration::from_secs);
        let budget=admission_budget(&[0,1],&active,&edges,&outcomes,&limits,&costs,12,12,12);
        assert_eq!(budget,9);
        assert_eq!(allocate(&[0,1],budget,&limits,&costs,12),[8,1]);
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
    fn ready_successor_starts_before_completion_log_replay(){
        let stages=[stage("producer",&[]),stage("consumer",&["producer"])];
        let (started,receive)=mpsc::channel();
        let rows=run(&stages,1,|stage|{
            if stage.name=="consumer"{started.send(()).unwrap();}
            Ok(())
        },|stage,_|{
            if stage.name=="producer"{
                receive.recv_timeout(Duration::from_secs(5)).expect("ready consumer delayed by log replay");
            }
        }).unwrap();
        assert!(rows.iter().all(|row|row.state==State::Passed));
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
