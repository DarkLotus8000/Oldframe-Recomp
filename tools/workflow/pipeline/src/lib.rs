//! Bounded dependency scheduling independent of the translation toolchain.
use std::{collections::BTreeSet, sync::mpsc, time::{Duration, Instant}};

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

/// Stop admitting work on failure, but join every already-running worker.
pub fn run<T: Sync>(
    stages: &[Stage<T>], jobs: usize,
    execute: impl Fn(&Stage<T>) -> Result<(), String> + Sync,
    mut completed: impl FnMut(&Stage<T>, &Outcome),
) -> Result<Vec<Outcome>, String> {
    if jobs == 0 { return Err("pipeline jobs must be positive".into()); }
    let edges = validate(stages)?;
    let mut outcomes = vec![None; stages.len()];
    let mut active = BTreeSet::new();
    let mut failed = false;
    let (send, receive) = mpsc::channel();
    std::thread::scope(|scope| {
        loop {
            if !failed {
                for (index, dependencies) in edges.iter().enumerate() {
                    if active.len() == jobs { break; }
                    if outcomes[index].is_some() || active.contains(&index) { continue; }
                    if !dependencies.iter().all(|&dep| outcomes[dep].as_ref()
                        .is_some_and(|row: &Outcome| row.state == State::Passed)) { continue; }
                    active.insert(index);
                    let stage = &stages[index];
                    println!("=== Pipeline: {} ===", stage.name);
                    let (send, execute) = (send.clone(), &execute);
                    scope.spawn(move || {
                        let started = Instant::now();
                        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(stage)))
                            .unwrap_or_else(|_| Err("stage worker panicked".into()));
                        let (state, error) = match result {
                            Ok(()) => (State::Passed, None),
                            Err(error) => (State::Failed, Some(error)),
                        };
                        let _ = send.send((index, Outcome { state, elapsed: started.elapsed(), error }));
                    });
                }
            }
            if active.is_empty() { break; }
            match receive.recv_timeout(Duration::from_secs(5)) {
                Ok((index, outcome)) => {
                    active.remove(&index);
                    failed |= outcome.state == State::Failed;
                    completed(&stages[index], &outcome);
                    outcomes[index] = Some(outcome);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let names: Vec<_> = active.iter().map(|&index| stages[index].name).collect();
                    println!("Pipeline running: {}", names.join(", "));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => unreachable!("scheduler owns a sender"),
            }
        }
    });
    Ok(outcomes.into_iter().map(|row| row.unwrap_or(Outcome {
        state: State::Blocked, elapsed: Duration::ZERO, error: None,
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
