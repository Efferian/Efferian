//! Deterministic DFA verification for Draft 2020-12 schema regular expressions.
//!
//! Shared by both `efferian-hub` and `efferian-cli` so offline `check` and
//! live Hub `/plan` / `PUT` apply the exact same regex safety boundary.

use std::collections::HashSet;

use regex_automata::{
    MatchKind,
    dfa::{StartKind, dense, onepass},
    nfa::thompson::{self, WhichCaptures},
    util::{look::Look, primitives::StateID},
};
use regex_syntax::hir::{self, Hir, HirKind, literal};

use crate::{
    INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES,
    INPUT_SCHEMA_PATTERN_DETERMINIZE_SIZE_LIMIT_BYTES, INPUT_SCHEMA_PATTERN_DFA_SIZE_LIMIT_BYTES,
    INPUT_SCHEMA_PATTERN_MAX_DFA_STATES, INPUT_SCHEMA_PATTERN_ONEPASS_SIZE_LIMIT_BYTES,
    INPUT_SCHEMA_PATTERN_PREFILTER_DFA_SIZE_LIMIT_BYTES, INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES,
    ValidationError,
};

const HIR_NEST_LIMIT: u32 = 250;
const MAX_AMBIGUOUS_INNER_PREFIX_CHECKS: usize = 4;
const REGEX_DEFAULT_ONEPASS_SIZE_LIMIT_BYTES: usize = 1024 * 1024;
const ONEPASS_MAX_EXPLICIT_SLOTS: usize = 32;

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
    if fwd_nfa.memory_usage() > INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES {
        return Err(());
    }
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
    // `regex::Regex` (`Core::new`) attempts `OnePass` for both anchored and
    // unanchored patterns with `1..=32` explicit capture slots using `regex`'s
    // 1 MiB default limit. Bound it explicitly before the start-anchored exit.
    check_onepass(&fwd_nfa)?;
    // Start-anchored patterns never select `ReverseAnchored`, `ReverseSuffix`,
    // or `ReverseInner` in `regex-automata::meta`; `is_match` runs forward
    // anchored search only.
    if fwd_nfa.is_always_start_anchored() {
        return check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Anchored);
    }
    check_dfa(&fwd_nfa, MatchKind::LeftmostFirst, StartKind::Both)?;
    // Bound literal prefilter DFAs (`AhoCorasickKind::DFA` and `Teddy::anchored_ac`)
    // that `regex-automata::meta::strategy::new` builds for unanchored patterns
    // before or alongside `Core`, since an exact alternation of contiguous char
    // ranges + shared suffix collapses in `dense::DFA` while expanding into an
    // unminimized multi-megabyte Aho-Corasick trie.
    check_prefix_prefilter(&hir, false)?;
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
            let Some(kind) = classify_inner_literal_split(&subs[split])? else {
                continue;
            };
            if kind == InnerLiteralKind::AmbiguousFast {
                ambiguous_checks += 1;
                if ambiguous_checks > MAX_AMBIGUOUS_INNER_PREFIX_CHECKS {
                    return Err(());
                }
            }
            // Mirror `reverse_inner.rs`: after selecting a fast inner literal on
            // `subs[split]`, `regex-automata` extracts prefixes again from the
            // full `concat_suffix = Hir::concat(subs[split..])`.
            let suffix = Hir::concat(subs[split..].to_vec());
            check_prefix_prefilter(&suffix, true)?;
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

fn check_prefix_prefilter(hir: &Hir, make_inexact: bool) -> Result<(), ()> {
    let mut extractor = literal::Extractor::new();
    extractor.kind(literal::ExtractKind::Prefix);
    let mut prefixes = extractor.extract(hir);
    if make_inexact {
        prefixes.make_inexact();
    }
    prefixes.optimize_for_prefix_by_preference();
    check_prefilter_literals(&prefixes)
}

/// Conservatively bound the Aho-Corasick DFA that `regex-automata::util::prefilter::Choice::new`
/// constructs for `Teddy::anchored_ac` (`2..=64` needles) or `AhoCorasickKind::DFA`
/// (`<= 500` needles, or `2..=64` fallback without SIMD).
fn check_prefilter_literals(prefixes: &literal::Seq) -> Result<(), ()> {
    let Some(lits) = prefixes.literals() else {
        return Ok(());
    };
    if lits.is_empty() || lits.iter().any(|lit| lit.is_empty()) {
        return Ok(());
    }
    // `Memchr`, `Memchr2`, `Memchr3`, `Memmem`, and `ByteSet` (`> 64` 1-byte
    // needles where `Teddy` declines) never allocate an Aho-Corasick DFA.
    if lits.len() == 1
        || (lits.len() <= 3 && lits.iter().all(|lit| lit.len() == 1))
        || (lits.len() > 64 && lits.iter().all(|lit| lit.len() == 1))
    {
        return Ok(());
    }
    // Mirror `aho_corasick::util::alphabet::ByteClassSet::set_range(b, b)`:
    // each present byte `b` inserts class boundaries at `b - 1` (if `b > 0`)
    // and `b`, without merging separated absent-byte intervals.
    let mut boundaries = [false; 256];
    let mut sorted: Vec<&[u8]> = Vec::with_capacity(lits.len());
    for lit in lits {
        let bytes = lit.as_bytes();
        sorted.push(bytes);
        for &b in bytes {
            if b > 0 {
                boundaries[usize::from(b - 1)] = true;
            }
            boundaries[usize::from(b)] = true;
        }
    }
    sorted.sort_unstable();
    // Exact non-root trie node count equals the number of distinct non-empty
    // prefixes across all literals (`sum(len(s_i) - lcp(s_{i-1}, s_i))`),
    // avoiding false rejections on prefix-sharing sets like `[0-9]{2}` / `\d\d`.
    let mut unique_prefixes = 0usize;
    for (idx, bytes) in sorted.iter().enumerate() {
        let lcp = if idx == 0 {
            0
        } else {
            sorted[idx - 1]
                .iter()
                .zip(bytes.iter())
                .take_while(|(a, b)| a == b)
                .count()
        };
        unique_prefixes = unique_prefixes.saturating_add(bytes.len() - lcp);
    }
    let alphabet_len = 1 + boundaries[..255].iter().filter(|&&split| split).count();
    let stride = alphabet_len.next_power_of_two().min(256);
    // `nnfa.states().len() <= unique_prefixes + 4`; `StartKind::Both`
    // duplicates the trie (`2 * nnfa.states().len() - 4 <= 2 * unique_prefixes + 4`).
    // Charge `StartKind::Both` uniformly so non-SIMD hosts falling back from
    // `Teddy` to `AhoCorasick` stay bounded identically.
    let max_dfa_states = unique_prefixes.saturating_mul(2).saturating_add(4);
    let trans_bytes = max_dfa_states
        .saturating_mul(stride)
        .saturating_mul(size_of::<u32>());
    // Under `StartKind::Both`, failure-transition match copying can turn up to
    // `unique_prefixes` non-root trie nodes into match states (2 per node in
    // the DFA), each owning a `Vec<PatternID>` header plus a min-cap-4 ID
    // buffer, alongside `pattern_lens`.
    let per_match_state_bytes = size_of::<Vec<u32>>() + size_of::<u32>() * 4;
    let match_bytes = unique_prefixes
        .saturating_mul(per_match_state_bytes * 2)
        .saturating_add(lits.len().saturating_mul(size_of::<u32>()));
    if trans_bytes.saturating_add(match_bytes) > INPUT_SCHEMA_PATTERN_PREFILTER_DFA_SIZE_LIMIT_BYTES
    {
        return Err(());
    }
    Ok(())
}

fn check_onepass(fwd_nfa: &thompson::NFA) -> Result<(), ()> {
    let explicit_slots = fwd_nfa.group_info().explicit_slot_len();
    if explicit_slots == 0 || explicit_slots > ONEPASS_MAX_EXPLICIT_SLOTS {
        return Ok(());
    }
    let mut distinct_nexts = HashSet::new();
    for state in fwd_nfa.states() {
        match state {
            thompson::State::ByteRange { trans } => {
                distinct_nexts.insert(trans.next);
            }
            thompson::State::Sparse(sparse) => {
                for trans in sparse.transitions.iter() {
                    distinct_nexts.insert(trans.next);
                }
            }
            thompson::State::Dense(dense) => {
                for &next in dense.transitions.iter() {
                    if next != StateID::ZERO {
                        distinct_nexts.insert(next);
                    }
                }
            }
            _ => {}
        }
    }
    let stride = fwd_nfa.byte_classes().alphabet_len().next_power_of_two();
    let upper_bound = distinct_nexts
        .len()
        .saturating_add(4)
        .saturating_mul(stride)
        .saturating_mul(size_of::<u64>())
        .saturating_add(1024);
    if upper_bound <= INPUT_SCHEMA_PATTERN_ONEPASS_SIZE_LIMIT_BYTES {
        return Ok(());
    }
    // Only build the exact `OnePass` DFA when the static NFA upper bound
    // exceeds 48 KiB: if `OnePass` declines (non-one-pass or > 1 MiB), `regex`
    // also skips it (0 bytes); if it builds over 48 KiB, reject.
    match onepass::Builder::new()
        .configure(
            onepass::Config::new()
                .match_kind(MatchKind::LeftmostFirst)
                .starts_for_each_pattern(true)
                .size_limit(Some(REGEX_DEFAULT_ONEPASS_SIZE_LIMIT_BYTES)),
        )
        .build_from_nfa(fwd_nfa.clone())
    {
        Ok(dfa) if dfa.memory_usage() > INPUT_SCHEMA_PATTERN_ONEPASS_SIZE_LIMIT_BYTES => Err(()),
        Ok(_) | Err(_) => Ok(()),
    }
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

fn classify_inner_literal_split(hir: &Hir) -> Result<Option<InnerLiteralKind>, ()> {
    if hir.properties().minimum_len().is_none_or(|len| len == 0) {
        return Ok(None);
    }
    let mut extractor = literal::Extractor::new();
    extractor.kind(literal::ExtractKind::Prefix);
    let mut prefixes = extractor.extract(hir);
    prefixes.make_inexact();
    prefixes.optimize_for_prefix_by_preference();
    // `reverse_inner::prefilter_with_literals` builds `Prefilter::new` before
    // checking `pre.is_fast()`, so bound the literal set unconditionally.
    check_prefilter_literals(&prefixes)?;
    let Some(lits) = prefixes.literals() else {
        return Ok(None);
    };
    if lits.is_empty() || lits.iter().any(|lit| lit.is_empty()) {
        return Ok(None);
    }
    // Mirrors `regex_automata::util::prefilter::Choice::new` + `PrefilterI::is_fast`:
    // only `Memchr`/`Memchr2`/`Memchr3`/`Memmem` (always fast) and `Teddy`
    // (`2..=64` needles, `min_len >= 3`) can ever report `is_fast() == true`.
    // `ByteSet` and `AhoCorasick` always report `is_fast() == false`.
    if lits.len() == 1 || (lits.len() <= 3 && lits.iter().all(|lit| lit.len() == 1)) {
        Ok(Some(InnerLiteralKind::GuaranteedFast))
    } else if lits.iter().all(|lit| lit.len() >= 3) {
        Ok(Some(InnerLiteralKind::AmbiguousFast))
    } else {
        Ok(None)
    }
}

fn reverse_nfa(hir: &Hir) -> Result<thompson::NFA, ()> {
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .reverse(true)
                .which_captures(WhichCaptures::None)
                .nfa_size_limit(Some(INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES)),
        )
        .build_from_hir(hir)
        .map_err(|_| ())?;
    if nfa.memory_usage() > INPUT_SCHEMA_PATTERN_SIZE_LIMIT_BYTES {
        return Err(());
    }
    Ok(nfa)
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
    if dfa.memory_usage() > INPUT_SCHEMA_PATTERN_DENSE_DFA_SIZE_LIMIT_BYTES {
        return Err(());
    }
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

        // Large literal prefilter DFAs (`AhoCorasickKind::DFA` and
        // `Teddy::anchored_ac`) must fail closed across full-pattern prefixes,
        // captured `Core.pre`, and `ReverseInner` `subs[split]` / `concat_suffix`.
        let ac_pre = format!(
            "(?:[a-i][01]|[j-r][02]|[s-z][03]|[A-I][04]|[J-R][12]|[S-Z][13]|[:-@][14]|[\u{00c0}-\u{00c8}][23]|[\u{00c9}-\u{00d1}][24]|[\u{00d2}-\u{00da}][34]|[\u{00db}-\u{00e3}][05]|[\u{00e4}-\u{00ec}][15]|[\u{00ed}-\u{00f5}][25]|[\u{00f6}-\u{00fe}][35]){}ABCD",
            "9".repeat(66)
        );
        assert!(verify_deterministic_pattern(&ac_pre).is_err());
        let ac_core_pre = format!("([a-g][h-n][o-s]{})", "9".repeat(80));
        assert!(verify_deterministic_pattern(&ac_core_pre).is_err());
        let teddy_64 = format!("[a-h][0-7]{}", "x".repeat(60));
        assert!(verify_deterministic_pattern(&teddy_64).is_err());
        let reverse_inner_split = format!("[a-z]+(?:[0-4]{s}|[5-9]{s})[a-z]+", s = "z".repeat(40));
        assert!(verify_deterministic_pattern(&reverse_inner_split).is_err());
        let reverse_inner_suffix = format!(
            "[a-z]+(?:aaa|bbb|ccc|ddd|eee|fff|ggg|hhh){}[a-z]+",
            "q".repeat(80)
        );
        assert!(verify_deterministic_pattern(&reverse_inner_suffix).is_err());
        for good_alt in [
            "[0-9]{2}",
            "\\d\\d",
            "(?:GET|POST|PUT|DELETE|PATCH)",
            "(?:http|https|ssh|ftp|ws|wss)",
            "^(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)$",
        ] {
            assert!(verify_deterministic_pattern(good_alt).is_ok(), "{good_alt}");
        }

        // Overlapping-suffix literal alternations can multiply Aho-Corasick
        // match states up to `unique_prefixes` via failure transitions and must
        // be rejected above the 24 KiB prefilter budget.
        let nested_rep = |ch: char, count: usize| {
            let mut out = String::new();
            for _ in 0..count {
                out.push_str("(?:");
                out.push(ch);
            }
            for _ in 0..count {
                out.push_str(")?");
            }
            out
        };
        let overlapping_suffix_bomb = format!(
            "(?:b{}{}b|a{})",
            nested_rep('b', 21),
            "a".repeat(27),
            nested_rep('a', 26),
        );
        assert!(verify_deterministic_pattern(&overlapping_suffix_bomb).is_err());

        // Capturing one-pass amplification (~126 KiB `OnePass` DFA on a small
        // `dense::DFA`) must be rejected above 48 KiB, while non-capturing,
        // non-one-pass capturing, >32-slot capturing, and compact capturing
        // controls all stay accepted.
        let high_stride_tail: String = (0u8..23)
            .map(|i| char::from(b'!' + i * 4))
            .filter(|ch| !matches!(ch, '-' | '[' | ']' | '\\' | '^'))
            .chain((0u32..27).map(|i| char::from_u32(0x00C0 + i * 2).unwrap_or('a')))
            .collect();
        let onepass_bomb = format!(
            "^aa(?:(a)|(c)|(e)|(g)|(i)|(k)|(m)|(o)|(q)|(s)|(u)|(w)|(y)|(0)|(2)){{8}}[{high_stride_tail}]"
        );
        let non_capturing_control =
            format!("^aa(?:a|c|e|g|i|k|m|o|q|s|u|w|y|0|2){{8}}[{high_stride_tail}]");
        let non_onepass_control = format!(
            "^a?(?:(a)|(c)|(e)|(g)|(i)|(k)|(m)|(o)|(q)|(s)|(u)|(w)|(y)|(0)|(2)){{8}}[{high_stride_tail}]"
        );
        let over_slot_limit_control = format!(
            "^aa(?:(a)|(c)|(e)|(g)|(i)|(k)|(m)|(o)|(q)|(s)|(u)|(w)|(y)|(0)|(2)|(4)|(6)){{8}}[{high_stride_tail}]"
        );
        assert!(verify_deterministic_pattern(&onepass_bomb).is_err());
        assert!(verify_deterministic_pattern(&non_capturing_control).is_ok());
        assert!(verify_deterministic_pattern(&non_onepass_control).is_ok());
        assert!(verify_deterministic_pattern(&over_slot_limit_control).is_ok());
        assert!(verify_deterministic_pattern("^([a-z0-9]+)-([0-9]{2})$").is_ok());

        // Final built dense DFA and Thompson NFA `memory_usage()` must stay
        // within 24 KiB and 16 KiB respectively (including match-state tables
        // and `GroupInfo` overhead added after builder limits).
        assert!(verify_deterministic_pattern("^[acegikmoqs]a{1,169}").is_ok());
        assert!(verify_deterministic_pattern("^[acegikmoqs]a{1,170}").is_err());
        let nested_captures = format!("{}a{}", "(".repeat(250), ")".repeat(250));
        assert!(verify_deterministic_pattern(&nested_captures).is_err());
    }
}
