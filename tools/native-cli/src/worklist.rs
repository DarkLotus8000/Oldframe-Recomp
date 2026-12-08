//! Deterministic breadth-first dependency planning and iterative Tarjan SCC.
use crate::coverage::Index;
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

type Graph = BTreeMap<u64, BTreeSet<u64>>;

#[derive(Clone,Debug,Deserialize,PartialEq,Eq,Serialize)]
pub struct Plan {
    pub work: Vec<u64>,
    pub cycles: Vec<Vec<u64>>,
    pub missing: Vec<u64>,
}

struct Frame<'a> {
    node: u64,
    children: std::collections::btree_set::Iter<'a,u64>,
}

fn enter<'a>(node: u64, graph: &'a Graph, indices: &mut HashMap<u64, usize>,
         low: &mut HashMap<u64, usize>, active: &mut HashSet<u64>,
         stack: &mut Vec<u64>) -> Frame<'a> {
    let index = indices.len();
    indices.insert(node, index);
    low.insert(node, index);
    active.insert(node);
    stack.push(node);
    Frame { node, children: graph[&node].iter() }
}

fn components(graph: &Graph) -> Vec<Vec<u64>> {
    let mut indices = HashMap::with_capacity(graph.len());
    let mut low = HashMap::with_capacity(graph.len());
    let mut active = HashSet::with_capacity(graph.len());
    let mut stack = Vec::with_capacity(graph.len());
    let mut result = Vec::new();
    for &root in graph.keys() {
        if indices.contains_key(&root) { continue; }
        let mut frames = vec![enter(root, graph, &mut indices, &mut low, &mut active, &mut stack)];
        while let Some(frame) = frames.last_mut() {
            let node = frame.node;
            if let Some(&child) = frame.children.next() {
                if !graph.contains_key(&child) { continue; }
                if !indices.contains_key(&child) {
                    frames.push(enter(child, graph, &mut indices, &mut low, &mut active, &mut stack));
                } else if active.contains(&child) {
                    let next = low[&node].min(indices[&child]);
                    low.insert(node, next);
                }
                continue;
            }
            frames.pop();
            if low[&node] == indices[&node] {
                let mut part = Vec::new();
                loop {
                    let child = stack.pop().unwrap();
                    active.remove(&child);
                    part.push(child);
                    if child == node { break; }
                }
                part.sort_unstable();
                result.push(part);
            }
            if let Some(parent) = frames.last() {
                let next = low[&parent.node].min(low[&node]);
                low.insert(parent.node, next);
            }
        }
    }
    result
}

pub fn plan(index: &Index, seeds: &[u64], excluded: &BTreeSet<u64>, limit: Option<usize>) -> Plan {
    let functions: BTreeMap<_, _> = index.functions.iter().map(|f| (f.start, &f.direct_callees)).collect();
    let mut pending: VecDeque<_> = seeds.iter().copied().filter(|pc|!excluded.contains(pc))
        .collect::<BTreeSet<_>>().into_iter().collect();
    // Mark roots when queued, not when popped. Shared dependencies enter the
    // frontier once while preserving the original first-discovery order.
    let mut seen:HashSet<_>=pending.iter().copied().collect();
    let mut work = Vec::with_capacity(limit.unwrap_or(functions.len()).min(functions.len()));
    let mut missing = BTreeSet::new();
    while limit.is_none_or(|limit| work.len() < limit) {
        let Some(node) = pending.pop_front() else { break; };
        let Some(children) = functions.get(&node) else {
            missing.insert(node);
            continue;
        };
        work.push(node);
        pending.extend(children.iter().copied().filter(|child| !excluded.contains(child) && seen.insert(*child)));
    }
    let selected: HashSet<_> = work.iter().copied().collect();
    let graph: Graph = work.iter().map(|&node| {
        (node, functions[&node].iter().copied().filter(|child| selected.contains(child)).collect())
    }).collect();
    let cycles = components(&graph).into_iter()
        .filter(|part| part.len() > 1 || graph[&part[0]].contains(&part[0])).collect();
    Plan { work, cycles, missing: missing.into_iter().collect() }
}

#[derive(Deserialize,Serialize)]
pub struct Cache{pub key:String,pub plan:Plan,pub plan_sha256:String}

impl Cache{
    pub fn new(key:String,plan:Plan)->Self{
        let plan_sha256=plan_digest(&plan);
        Self{key,plan,plan_sha256}
    }
}

fn plan_digest(plan:&Plan)->String{
    use sha2::{Digest,Sha256};
    format!("{:x}",Sha256::digest(serde_json::to_vec(plan).expect("serializable plan")))
}

pub fn cache_key(executable:&std::path::Path,index:&std::path::Path,seeds:&[u64],excluded:&BTreeSet<u64>,limit:Option<usize>)->Result<String,Box<dyn std::error::Error>>{
    use sha2::{Digest,Sha256};
    let hash=|path:&std::path::Path|->std::io::Result<String>{Ok(format!("{:x}",Sha256::digest(std::fs::read(path)?)))};
    cache_key_hashes(&hash(executable)?,&hash(index)?,seeds,excluded,limit)
}

pub fn cache_key_hashes(executable:&str,index:&str,seeds:&[u64],excluded:&BTreeSet<u64>,limit:Option<usize>)->Result<String,Box<dyn std::error::Error>>{
    use sha2::{Digest,Sha256};
    let mut digest=Sha256::new();
    for input in [executable,index]{digest.update(Sha256::digest(input.as_bytes()));}
    for input in [include_bytes!("worklist.rs").as_slice(),include_bytes!("coverage.rs").as_slice(),include_bytes!("../Cargo.lock").as_slice()]{
        digest.update(Sha256::digest(input));
    }
    digest.update(serde_json::to_vec(&(seeds,excluded,limit))?);
    Ok(format!("{:x}",digest.finalize()))
}

pub fn cached_plan(path: &std::path::Path, key: &str) -> Option<Plan> {
    use std::fs;
    let entry: Cache = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (entry.key == key && entry.plan_sha256==plan_digest(&entry.plan)).then_some(entry.plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(edges: &[(u64, &[u64])]) -> Index {
        serde_json::from_value(json!({"executable_sha256": "fixture",
            "functions": edges.iter().map(|(start, children)| json!({
                "start": start, "instruction_deltas": "", "basic_blocks": [], "direct_callees": children
            })).collect::<Vec<_>>()
        })).unwrap()
    }

    #[test]
    fn cycles_and_missing_targets() {
        let index = fixture(&[(1, &[2, 9]), (2, &[3]), (3, &[2])]);
        assert_eq!(plan(&index, &[1], &BTreeSet::new(), None),
                   Plan { work: vec![1, 2, 3], cycles: vec![vec![2, 3]], missing: vec![9] });
    }

    #[test]
    fn ordered_seeds_exclusions_limits_and_self_loops() {
        let index = fixture(&[(1, &[4, 3]), (2, &[2, 5]), (3, &[]), (4, &[])]);
        assert_eq!(plan(&index, &[2, 1, 2], &BTreeSet::from([4]), None),
                   Plan { work: vec![1, 2, 3], cycles: vec![vec![2]], missing: vec![5] });
        assert_eq!(plan(&index, &[2, 1], &BTreeSet::new(), Some(2)),
                   Plan { work: vec![1, 2], cycles: vec![vec![2]], missing: vec![] });
        assert!(plan(&index, &[1], &BTreeSet::new(), Some(0)).work.is_empty());
    }

    #[test]
    fn shared_dependencies_preserve_first_discovery_order(){
        let index=fixture(&[(1,&[3,4,3]),(2,&[4,3,5]),(3,&[5]),(4,&[5]),(5,&[1])]);
        let result=plan(&index,&[2,1],&BTreeSet::new(),None);
        assert_eq!(result.work,[1,2,3,4,5]);
        assert_eq!(result.cycles,[vec![1,3,4,5]]);
        assert_eq!(plan(&index,&[2,1],&BTreeSet::from([3]),Some(3)).work,[1,2,4]);
    }

    #[test]
    fn deep_graph_is_iterative() {
        let mut graph: Graph = (0..2000).map(|node| (node, BTreeSet::from([node + 1]))).collect();
        graph.insert(2000, BTreeSet::from([1000]));
        let parts = components(&graph);
        assert!(parts.contains(&(1000..=2000).collect()));
        assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), 2001);
    }
}
