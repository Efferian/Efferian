//! Deterministic DFA verification for Draft 2020-12 schema regular expressions.
//!
//! Shared by both `efferian-hub` and `efferian-cli` so offline `check` and
//! live Hub `/plan` / `PUT` apply the exact same regex safety boundary.

use regex_automata::{
    MatchKind,
    dfa::{StartKind, dense},
    nfa::thompson::{self, WhichCaptures},
    util::{look::Look, primitives::StateID},
};
use regex_syntax::hir::{self, Hir, HirKind, literal};

use crate::{
    INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES,
    INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES, INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES,
    INPUT_SCHEMA_PATTERN_MAX_DFA_STATES, INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES, ValidationError,
};

const HIR_NEST_LIMIT: u32 = 250;
const MAX_AMBIGUOUS_INNER_PREFIX_CHECKS: usize = 4;

/// Reject any regex pattern that cannot be proven to stay inside `regex`'s
/// 64 KiB lazy DFA cache without clearing or falling back to `PikeVM` across
/// `Core`, `ReverseAnchored`, `ReverseSuffix`, and `ReverseInner` strategies.
pub fn verify_deterministic_pattern(pattern: &str) -> Result<(), ValidationError> {
    verify_deterministic_pattern_inner(pattern)
        .map_err(|()| ValidationError::InvalidField("input schema pattern"))
}

fn verify_deterministic_pattern_inner(pattern: &str) -> Result<(), ()> {
    let translated = jsonschema_regex::to_rust_regex(pattern)?;
    if translated.len() > INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES {
        return Err(());
    }
    let hir = regex_syntax::ParserBuilder::new()
        .nest_limit(HIR_NEST_LIMIT)
        .build()
        .parse(&translated)
        .map_err(|_| ())?;
    let fwd_nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new().nfa_size_limit(Some(INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)),
        )
        .build_from_hir(&hir)
        .map_err(|_| ())?;
    // Reject empty character classes (`State::Fail`, e.g. `[^\s\S]`, `\P{Any}`):
    // dead tails can collapse a full-pattern reverse NFA while inner strategies
    // strip the tail.
    if fwd_nfa
        .states()
        .iter()
        .any(|state| matches!(state, thompson::State::Fail))
    {
        return Err(());
    }
    // Reject all word boundaries, multiline anchors, and internal `^`/`$` while
    // allowing boundary-only anchors (`^a$`, `^x-|_id$`, `^a$|^b$`).
    if has_internal_look_around(&fwd_nfa) {
        return Err(());
    }
    // Start-anchored patterns never select `ReverseAnchored`, `ReverseSuffix`,
    // or `ReverseInner` in `regex-automata::meta`; `is_match` runs forward
    // anchored search only.
    if fwd_nfa.is_always_start_anchored() {
        return check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Anchored);
    }
    check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Both)?;
    let rev_nfa = reverse_nfa(&hir)?;
    check_dfa(&rev_nfa, MatchKind::All, StartKind::Anchored)?;
    // `regex-automata::meta::strategy::ReverseInner` strips the first
    // top-level concatenation element that yields a fast inner-literal
    // prefilter and runs `ReverseHybrid` on `rev(prefix)` alone. A satisfiable
    // suffix can flood/collapse `rev(prefix · suffix)` while `rev(prefix)`
    // alone blows past the 64 KiB cache into `PikeVM`. Mirror
    // `reverse_inner::InnerPrefilter::new` literal extraction so nullable and
    // non-fast splits are skipped, guaranteed-fast splits (`Memchr`/`Memmem`)
    // stop immediately after checking their prefix, and ambiguous multi-literal
    // (`Teddy`) candidates fail closed beyond a small cap.
    if let Some(subs) = top_concat(&hir) {
        let mut ambiguous_checks = 0usize;
        for split in 1..subs.len() {
            let Some(kind) = classify_inner_literal_split(&subs[split]) else {
                continue;
            };
            if kind == InnerLiteralKind::AmbiguousFast {
                ambiguous_checks += 1;
                if ambiguous_checks > MAX_AMBIGUOUS_INNER_PREFIX_CHECKS {
                    return Err(());
                }
            }
            let prefix = Hir::concat(subs[..split].to_vec());
            let prefix_rev = reverse_nfa(&prefix)?;
            check_dfa(&prefix_rev, MatchKind::All, StartKind::Anchored)?;
            if kind == InnerLiteralKind::GuaranteedFast {
                break;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InnerLiteralKind {
    // Always produces `Memchr`, `Memchr2`, `Memchr3`, or `Memmem` (`is_fast() == true`),
    // so `InnerPrefilter::new` unconditionally selects this split and stops.
    GuaranteedFast,
    // Multi-literal candidate with `min_len >= 3` that may produce a fast `Teddy`
    // prefilter depending on needle count and platform SIMD support.
    AmbiguousFast,
}

fn classify_inner_literal_split(hir: &Hir) -> Option<InnerLiteralKind> {
    if hir.properties().minimum_len().is_none_or(|len| len == 0) {
        return None;
    }
    let mut extractor = literal::Extractor::new();
    extractor.kind(literal::ExtractKind::Prefix);
    let mut prefixes = extractor.extract(hir);
    prefixes.make_inexact();
    prefixes.optimize_for_prefix_by_preference();
    let lits = prefixes.literals()?;
    if lits.is_empty() || lits.iter().any(|lit| lit.is_empty()) {
        return None;
    }
    // Mirrors `regex_automata::util::prefilter::Choice::new` + `PrefilterI::is_fast`:
    // only `Memchr`/`Memchr2`/`Memchr3`/`Memmem` (always fast) and `Teddy`
    // (`2..=64` needles, `min_len >= 3`) can ever report `is_fast() == true`.
    // `ByteSet` and `AhoCorasick` always report `is_fast() == false`.
    if lits.len() == 1 || (lits.len() <= 3 && lits.iter().all(|lit| lit.len() == 1)) {
        Some(InnerLiteralKind::GuaranteedFast)
    } else if lits.iter().all(|lit| lit.len() >= 3) {
        Some(InnerLiteralKind::AmbiguousFast)
    } else {
        None
    }
}

fn reverse_nfa(hir: &Hir) -> Result<thompson::NFA, ()> {
    thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .reverse(true)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)),
        )
        .build_from_hir(hir)
        .map_err(|_| ())
}

fn check_dfa(nfa: &thompson::NFA, match_kind: MatchKind, start_kind: StartKind) -> Result<(), ()> {
    let dfa = dense::Builder::new()
        .configure(
            dense::Config::new()
                .match_kind(match_kind)
                .start_kind(start_kind)
                .starts_for_each_pattern(false)
                .dfa_size_limit(Some(INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES))
                .determinize_size_limit(Some(INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES)),
        )
        .build_from_nfa(nfa)
        .map_err(|_| ())?;
    let state_bound = dfa.memory_usage() / (dfa.stride() * size_of::<u32>());
    if state_bound > INPUT_SCHEMA_PATTERN_MAX_DFA_STATES {
        return Err(());
    }
    // Guarantee the runtime lazy DFA cache (64 KiB) never clears or falls back
    // to `PikeVM`, accounting for transition table, subset states, NFA sparse
    // sets, sentinel unknown state, and Vec slack.
    let hybrid_cache_bound = dfa
        .memory_usage()
        .saturating_add(INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES)
        .saturating_add(nfa.states().len().saturating_mul(16))
        .saturating_add(dfa.stride().saturating_mul(size_of::<u32>()))
        .saturating_add(8 * 1024);
    if hybrid_cache_bound > INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES {
        return Err(());
    }
    Ok(())
}

// Mirrors `regex_automata::meta::reverse_inner::top_concat` and `flatten` so
// every prefix that `ReverseInner` can extract is checked identically.
fn top_concat(mut hir: &Hir) -> Option<Vec<Hir>> {
    loop {
        hir = match hir.kind() {
            HirKind::Empty
            | HirKind::Literal(_)
            | HirKind::Class(_)
            | HirKind::Look(_)
            | HirKind::Repetition(_)
            | HirKind::Alternation(_) => return None,
            HirKind::Capture(hir::Capture { sub, .. }) => sub,
            HirKind::Concat(subs) => {
                let concat = Hir::concat(subs.iter().map(flatten_hir).collect());
                return match concat.into_kind() {
                    HirKind::Concat(xs) => Some(xs),
                    _ => None,
                };
            }
        };
    }
}

fn flatten_hir(hir: &Hir) -> Hir {
    match hir.kind() {
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(hir::Literal(x)) => Hir::literal(x.clone()),
        HirKind::Class(x) => Hir::class(x.clone()),
        HirKind::Look(x) => Hir::look(*x),
        HirKind::Repetition(x) => Hir::repetition(x.with(flatten_hir(&x.sub))),
        HirKind::Capture(hir::Capture { sub, .. }) => flatten_hir(sub),
        HirKind::Alternation(xs) => Hir::alternation(xs.iter().map(flatten_hir).collect()),
        HirKind::Concat(xs) => Hir::concat(xs.iter().map(flatten_hir).collect()),
    }
}

fn has_internal_look_around(nfa: &thompson::NFA) -> bool {
    if nfa.look_set_any().is_empty() {
        return false;
    }
    let states = nfa.states();
    let mut has_look_start = false;
    let mut look_ends = Vec::new();
    for state in states {
        if let thompson::State::Look { look, next } = state {
            match *look {
                Look::Start => has_look_start = true,
                Look::End => look_ends.push(*next),
                _ => return true,
            }
        }
    }
    // Reject any `Look::Start` reachable after consuming at least one byte.
    if has_look_start {
        let mut visited = vec![0u8; states.len()];
        let start = nfa.start_anchored().as_usize();
        visited[start] = 1;
        let mut work = vec![(start, false)];
        while let Some((id, consumed)) = work.pop() {
            let mut push = |next: StateID, next_consumed: bool| {
                let idx = next.as_usize();
                let bit = if next_consumed { 2 } else { 1 };
                if visited[idx] & bit == 0 {
                    visited[idx] |= bit;
                    work.push((idx, next_consumed));
                }
            };
            match &states[id] {
                thompson::State::ByteRange { trans } => push(trans.next, true),
                thompson::State::Sparse(sparse) => {
                    for trans in sparse.transitions.iter() {
                        push(trans.next, true);
                    }
                }
                thompson::State::Dense(dense) => {
                    for &next in dense.transitions.iter() {
                        if next != StateID::ZERO {
                            push(next, true);
                        }
                    }
                }
                thompson::State::Look { look, next } => {
                    if consumed && *look == Look::Start {
                        return true;
                    }
                    push(*next, consumed);
                }
                thompson::State::Union { alternates } => {
                    for &alt in alternates.iter() {
                        push(alt, consumed);
                    }
                }
                thompson::State::BinaryUnion { alt1, alt2 } => {
                    push(*alt1, consumed);
                    push(*alt2, consumed);
                }
                thompson::State::Capture { next, .. } => push(*next, consumed),
                thompson::State::Fail | thompson::State::Match { .. } => {}
            }
        }
    }
    // Reject any `Look::End` that can still reach a consuming transition.
    if !look_ends.is_empty() {
        let mut seen = vec![false; states.len()];
        let mut stack = Vec::with_capacity(look_ends.len());
        for next in look_ends {
            let idx = next.as_usize();
            if !seen[idx] {
                seen[idx] = true;
                stack.push(idx);
            }
        }
        while let Some(id) = stack.pop() {
            match &states[id] {
                thompson::State::ByteRange { .. }
                | thompson::State::Sparse(_)
                | thompson::State::Dense(_) => return true,
                thompson::State::Look { next, .. } | thompson::State::Capture { next, .. } => {
                    let idx = next.as_usize();
                    if !seen[idx] {
                        seen[idx] = true;
                        stack.push(idx);
                    }
                }
                thompson::State::Union { alternates } => {
                    for &alt in alternates.iter() {
                        let idx = alt.as_usize();
                        if !seen[idx] {
                            seen[idx] = true;
                            stack.push(idx);
                        }
                    }
                }
                thompson::State::BinaryUnion { alt1, alt2 } => {
                    for alt in [alt1.as_usize(), alt2.as_usize()] {
                        if !seen[alt] {
                            seen[alt] = true;
                            stack.push(alt);
                        }
                    }
                }
                thompson::State::Fail | thompson::State::Match { .. } => {}
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::verify_deterministic_pattern;

    #[test]
    fn rejects_reverse_inner_prefix_flood_bypass_and_keeps_practical_patterns() {
        let reverse_inner_bypass = format!(
            "{}[k-s]{}[a-h]{{18}}(?:[a-d][a-h]*t|[a-h]*)(?:ttt+ZZ[01]+|ttZZ[01]+|tZZ(?:[01]?){{8}}[01]+)",
            "(".repeat(140),
            ")".repeat(140),
        );
        assert!(verify_deterministic_pattern(&reverse_inner_bypass).is_err());
        assert!(
            verify_deterministic_pattern(
                "[k-s][a-h]{18}(?:[a-d][a-h]*t|[a-h]*)(?:ttt+ZZ[01]+|ttZZ[01]+|tZZ(?:[01]?){8}[01]+)"
            )
            .is_err()
        );
        for bad in [
            "\\bfoo\\b",
            "\\Bfoo\\B",
            "^a$b$",
            "a^b$",
            "(?:^a)+",
            "(?:a$)+",
        ] {
            assert!(verify_deterministic_pattern(bad).is_err(), "{bad}");
        }
        for good in [
            "^[a-z0-9][a-z0-9_-]{0,63}$",
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
            "^a$|^b$",
            "^x-|_id$",
            "foo_[a-z]+_bar",
            "\\S+",
            "",
        ] {
            assert!(verify_deterministic_pattern(good).is_ok(), "{good}");
        }

        // Long nullable tails and literal-bearing chains must stay fast (no
        // quadratic O(N^2) prefix-DFA loop), while chains of > 4 ambiguous
        // multi-literal Teddy candidates fail closed.
        let nullable_tail = format!("(?:cd|ef|gh|ij)?[01]{{5}}1[01]*{}", "a*".repeat(80));
        assert!(verify_deterministic_pattern(&nullable_tail).is_ok());
        let class_opt_tail = format!("01{}", "[a-c]?[d-f]?".repeat(42));
        assert!(verify_deterministic_pattern(&class_opt_tail).is_ok());
        let repeated_literal = format!("a[01]{{8}}{}", "0[01]".repeat(60));
        assert!(verify_deterministic_pattern(&repeated_literal).is_ok());
        let at_limit = format!("x{}", "(?:foo|bar)".repeat(4));
        assert!(verify_deterministic_pattern(&at_limit).is_ok());
        let over_limit = format!("x{}", "(?:foo|bar)".repeat(5));
        assert!(verify_deterministic_pattern(&over_limit).is_err());
        let teddy_chain = format!("a[01]{{4}}{}", "(?:foo|bar)".repeat(12));
        assert!(verify_deterministic_pattern(&teddy_chain).is_err());
    }
}
