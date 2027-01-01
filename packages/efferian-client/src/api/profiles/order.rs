//! A publish reply contains only the projections visible to grant targets.
//! Test whether those subsequences can come from one previous edition.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
};

use efferian_protocol::{MAX_PROFILE_BINDINGS, TargetImpact, validate_public_tool_name};

use super::Coverage;

#[derive(Default)]
pub(super) struct Previous<'a> {
    names: BTreeMap<&'a String, (usize, Coverage)>,
    next: Vec<Vec<usize>>,
}

impl<'a> Previous<'a> {
    // Number each name while checking coverage. Only adjacent pairs are
    // needed, so the number of edges is bounded by the size of the report.
    pub(super) fn include(&mut self, group: &'a TargetImpact) -> Option<BTreeSet<&'a String>> {
        let mut before = BTreeSet::new();
        let mut last = None::<usize>;
        for name in &group.before {
            if !before.insert(name) || validate_public_tool_name(name).is_err() {
                return None;
            }
            let (id, coverage) = self.names.entry(name).or_insert_with(|| {
                let id = self.next.len();
                self.next.push(Vec::new());
                (id, Coverage::default())
            });
            if !coverage.add(group.target) {
                return None;
            }
            if let Some(prior) = last.replace(*id) {
                self.next[prior].push(*id);
            }
        }
        (self.names.len() <= MAX_PROFILE_BINDINGS).then_some(before)
    }

    pub(super) fn fits(self, positions: &BTreeMap<&String, Option<usize>>) -> bool {
        let mut fixed = vec![None; self.names.len()];
        for (name, (id, _)) in self.names {
            fixed[id] = positions[name];
        }
        fits(&self.next, &fixed, MAX_PROFILE_BINDINGS)
    }
}

fn fits(next: &[Vec<usize>], fixed: &[Option<usize>], capacity: usize) -> bool {
    // Propagate the earliest and latest possible slot along each edge in
    // topological order and back. An unchanged name has exactly one slot.
    let mut incoming = vec![0; next.len()];
    for &id in next.iter().flatten() {
        incoming[id] += 1;
    }
    let mut order: Vec<_> = (0..next.len()).filter(|&id| incoming[id] == 0).collect();
    let mut first: Vec<_> = fixed.iter().map(|slot| slot.unwrap_or(0)).collect();
    for index in 0..next.len() {
        let Some(&id) = order.get(index) else {
            return false; // Conflicting subsequences form a cycle.
        };
        for &child in &next[id] {
            first[child] = first[child].max(first[id] + 1);
            incoming[child] -= 1;
            if incoming[child] == 0 {
                order.push(child);
            }
        }
    }
    let mut end: Vec<_> = fixed
        .iter()
        .map(|slot| slot.map_or(capacity, |i| i + 1))
        .collect();
    for &id in order.iter().rev() {
        for &child in &next[id] {
            end[id] = end[id].min(end[child] - 1);
        }
        if first[id] >= end[id] {
            return false;
        }
    }

    // Give each free slot to the available name whose interval ends first.
    // Every predecessor starts earlier and has an earlier deadline, so it
    // necessarily goes first. Gaps can belong to names without visible grants.
    order.sort_unstable_by_key(|&id| first[id]);
    let mut pending = order.into_iter().peekable();
    let mut deadlines = BinaryHeap::new();
    for slot in 0..capacity {
        while let Some(id) = pending.next_if(|&id| first[id] == slot) {
            deadlines.push(Reverse(end[id]));
        }
        if deadlines.pop().is_some_and(|Reverse(limit)| limit <= slot) {
            return false;
        }
        if pending.peek().is_none() && deadlines.is_empty() {
            return true;
        }
    }
    false
}

#[test]
fn matches_exhaustive_placement_with_one_hidden_name() {
    // All acyclic orders of four names up to relabeling, and every choice
    // of fixed positions in five slots. Compare with direct enumeration.
    let pairs = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];
    for mask in 0..1 << pairs.len() {
        let mut next = vec![vec![]; 4];
        for (bit, &(a, b)) in pairs.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                next[a].push(b);
            }
        }
        let orders: Vec<_> = (0..5usize.pow(4))
            .map(|code| [1, 5, 25, 125].map(|d| code / d % 5))
            .filter(|pos| pairs.iter().all(|&(i, j)| pos[i] != pos[j]))
            .filter(|pos| {
                next.iter()
                    .enumerate()
                    .all(|(i, edges)| edges.iter().all(|&j| pos[i] < pos[j]))
            })
            .collect();
        for code in 0..6usize.pow(4) {
            let fixed = [1, 6, 36, 216].map(|d| (code / d % 6).checked_sub(1));
            let possible = orders.iter().any(|pos| {
                fixed
                    .iter()
                    .zip(pos)
                    .all(|(&f, &p)| f.is_none_or(|i| i == p))
            });
            assert_eq!(fits(&next, &fixed, 5), possible, "{next:?} {fixed:?}");
        }
    }
}
