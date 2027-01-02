//! The fence/sanitize prompt-injection defenses and the anti-fabrication backstop. Split
//! out of the adjudicate module root purely to keep every file under the 1,000-line cap
//! (repo CLAUDE.md). These are pure helpers: `sanitize`/`fence` neutralize untrusted text,
//! and the anti-fabrication backstops (`guard_fabricated_cve` for a fabricated CVE *id*,
//! `guard_fabricated_reachability_tag` for a fabricated `loaded-at-runtime` *tag* —)
//! are grounding/integrity checks that never decide breach. The cross-pass verdict cache no longer keys on a predicted-input
//! fingerprint; it keys on a hash of the deterministic prompt (see
//! `prompt::prompt_cache_key`).

use crate::engine::graph::{Behavior, NodeKey, Relation, SecurityGraph};

use super::Verdict;

/// Normalize free text before CVE extraction so a model can't dodge the
/// anti-fabrication guard with a cosmetic spelling of a CVE id. Uppercases ASCII,
/// folds the unicode dash family (U+2010..U+2015, U+2212) to the ASCII hyphen,
/// and collapses any run of whitespace to a single hyphen — so `cve-2023-9999`,
/// `CVE 2023 9999`, and `CVE‑2023‑9999` (unicode hyphen) all canonicalize to the
/// ASCII `CVE-2023-9999` that [`extract_cve_ids`] looks for. The SAME
/// normalization is applied to the real evidence ids, so a legitimate citation
/// still matches. The result is used only for id matching, never for display.
fn normalize_cve_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_ws = false;
    for ch in text.chars() {
        let mapped = match ch {
            // Unicode dash family folded to the ASCII hyphen.
            '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}' | '\u{2015}'
            | '\u{2212}' => Some('-'),
            c if c.is_whitespace() => None, // handled via run-collapsing below
            c => Some(c.to_ascii_uppercase()),
        };
        match mapped {
            Some(c) => {
                out.push(c);
                prev_ws = false;
            }
            None => {
                // Collapse a whitespace run to a single hyphen so `CVE 2023 9999`
                // reads as the hyphenated form.
                if !prev_ws {
                    out.push('-');
                    prev_ws = true;
                }
            }
        }
    }
    out
}

/// Extract CVE ids (`CVE-<4-digit year>-<4+ digit sequence>`) mentioned in free text,
/// used to check the model's `reason` against the real evidence. Endpoints are ASCII so
/// byte slicing is safe.
pub(crate) fn extract_cve_ids(text: &str) -> Vec<String> {
    let digits = |s: &str| s.bytes().take_while(|b| b.is_ascii_digit()).count();
    let mut ids = Vec::new();
    for (i, _) in text.match_indices("CVE-") {
        let rest = &text[i + 4..];
        if digits(rest) == 4 && rest[4..].starts_with('-') {
            let n = digits(&rest[5..]);
            if n >= 4 {
                ids.push(format!("CVE-{}", &rest[..5 + n]));
            }
        }
    }
    ids
}

/// Shared gate for an `Exploitable`-only backstop: acts ONLY on an `Exploitable`
/// verdict, leaving every other verdict untouched. `check` is handed the model's
/// `Exploitable` reason and returns `Some(downgrade)` to override the verdict, or
/// `None` to let it stand. Used by the one remaining backstop, [`guard_fabricated_cve`]
/// (anti-fabrication), which downgrades a fabricated-CVE citation to `Uncertain`.
fn guard_exploitable(verdict: Verdict, check: impl FnOnce(&str) -> Option<Verdict>) -> Verdict {
    match &verdict {
        Verdict::Exploitable(reason) => check(reason).unwrap_or(verdict),
        _ => verdict,
    }
}

/// Hallucination guard: a small CPU model can copy a CVE id from the prompt's
/// worked examples onto a workload that has none. If it PROMOTES (`Exploitable`) while
/// citing a CVE absent from the entry's real evidence, the citation is fabricated — so
/// downgrade to the skeptic verdict. A hallucinated CVE can then never promote an action;
/// the entry is re-judged next pass. A legitimate `Exploitable` via a non-CVE step (host
/// escape, cross-tenant network) cites no CVE and passes through untouched.
pub(crate) fn guard_fabricated_cve(
    verdict: Verdict,
    real_ids: &std::collections::HashSet<String>,
) -> Verdict {
    // Canonicalize both sides identically (case / unicode dash / spacing) so a
    // cosmetic spelling can neither evade detection nor cause a false positive
    // against a legitimately-cited id.
    let real_ids: std::collections::HashSet<String> =
        real_ids.iter().map(|c| normalize_cve_text(c)).collect();
    guard_exploitable(verdict, |reason| {
        let fabricated: Vec<String> = extract_cve_ids(&normalize_cve_text(reason))
            .into_iter()
            .filter(|c| !real_ids.contains(c))
            .collect();
        (!fabricated.is_empty()).then(|| {
            Verdict::Uncertain(format!(
                "model cited CVE(s) not in the evidence (possible hallucination): {}",
                fabricated.join(", ")
            ))
        })
    })
}

/// Tag-grounding guard (G1): the sibling of [`guard_fabricated_cve`] one token deeper.
/// A small CPU judge can cite a REAL CVE id (so the id guard passes) yet attribute the
/// `[reachability: loaded-at-runtime]` tag to it — the single tag that IS exploitation evidence —
/// when NO evidence line carries that tag (every CVE is `not-observed`). The two live protector
/// flips did exactly this: *"Critical CVEs with [reachability: loaded-at-runtime] tags
/// (CVE-2023-45853, …)"* over evidence that tags all four `not-observed`. The audit's R1 explains
/// why: `loaded-at-runtime` is the most-primed phrase in the prompt (≈10× in the instructions,
/// 0× in the evidence), so the model copy-completes it.
///
/// `evidence_has_loaded` is whether the entry's (or entry+downstream's) evidence carries a
/// genuinely loaded-at-runtime CVE. It MUST be decided by the caller from the TYPED
/// `Vulnerability::reachability` field (e.g. by checking whether
/// [`super::evidence::reachable_cve_lines`] — which filters on that typed field before
/// rendering — is non-empty), never by substring-matching the rendered CVE evidence lines
/// this guard used to take directly. Those lines carry the untrusted trivy `title` appended
/// last, so a `not-observed` CVE whose title is forged to read the literal tag
/// text would satisfy a substring test even though nothing was ever observed loading — the
/// same forgery the CVE-evidence filter itself had to close, one guard deeper.
///
/// **This is a GROUNDING/integrity check, not a breach-decision gate (ADR-0029 scope-note).** It
/// is a membership test over the CLOSED three-value reachability vocabulary *our own code*
/// renders ([`graph::Reachability::label`]) — it weighs no severity, re-derives no breach, and can
/// never fire toward a breach. Like [`guard_fabricated_cve`] it acts ONLY on an `Exploitable` and
/// downgrades to the skeptic `Uncertain` (never `Refuted`), so the entry is simply re-judged next
/// pass. It fires only when the `Exploitable` reason ASSERTS a loaded-at-runtime tag the evidence
/// does not contain; an `Exploitable` that cites a genuinely loaded-at-runtime CVE, or cites no
/// such tag at all (a real exposed-secret / live-signal breach), passes through untouched.
pub(crate) fn guard_fabricated_reachability_tag(
    verdict: Verdict,
    evidence_has_loaded: bool,
) -> Verdict {
    guard_exploitable(verdict, |reason| {
        // The model's free prose may write the tag with or without the surrounding brackets, and
        // with either the hyphenated (`loaded-at-runtime`) or spaced (`loaded at runtime`) form.
        let lower = reason.to_ascii_lowercase();
        let reason_claims_loaded =
            lower.contains("loaded-at-runtime") || lower.contains("loaded at runtime");
        (reason_claims_loaded && !evidence_has_loaded).then(|| {
            Verdict::Uncertain(
                "model asserted a [reachability: loaded-at-runtime] exploitation tag that no CVE \
                 in the evidence carries (fabricated reachability tag)"
                    .to_string(),
            )
        })
    })
}

/// Whether a runtime behavior CORROBORATES an exploit — the engine's single shared
/// "alarming-now" definition ([`crate::engine::observe::alarm_class::is_alarming_now`]), NOT a
/// new one: an `Alert` ([`Behavior::is_alert`]), a notable shell/package-manager
/// exec, OR an alarming file write (sensitive-path drop-and-execute / config tamper,
/// ). Sharing that one predicate with the corroboration and quarantine paths keeps the
/// alarm sources from drifting apart. Benign
/// `NetworkConnection`/`FileRead`/`LibraryLoaded`/`SecretRead` and benign writes (an app's own
/// `/data`/`/tmp`/logs) — a workload's own observed activity — are NOT corroborating and so
/// must never anchor an `exploitable` (the watcher-server false breach: three benign
/// connections to its own DB/metrics were read as a live signal).
fn corroborating_behavior(behavior: &Behavior) -> bool {
    crate::engine::observe::alarm_class::is_alarming_now(behavior)
}

/// Zero-anchor safety net (the symmetric backstop to [`guard_fabricated_cve`]): a 1B judge
/// fabricated an `Exploitable` verdict for the internet-facing `watcher-server` with NO
/// exploitation evidence at all — no CVE was shown, no exposed secret was baked in, and the
/// only runtime behavior was three benign `NetworkConnection`s to its own DB/metrics. It got
/// there by (a) treating benign network connections as a live signal and (b) conflating
/// reaching a `secret/…` objective with an exposed secret in the image. The correct verdict
/// is `refuted`: reachability is not a breach.
///
/// This guard DOWNGRADES an `Exploitable` verdict to `Refuted` ONLY when ALL THREE
/// exploitation anchors are absent:
/// - the CVE evidence list is empty (no CVE was shown to the model), AND
/// - there is no exposed-secret finding for the entry (`has_exposed_secret == false`), AND
/// - no observed behavior is [`corroborating_behavior`] (no alert, no notable exec).
///
/// Be conservative: if ANY anchor is present — a CVE in the list (even
/// reachability:not-observed), an exposed secret, or a corroborating behavior — the model's
/// (debatable) call stands untouched. Those are the model's calls to make, not this guard's
/// to override; this is purely the zero-anchor net. Like the fabrication guard it only ever
/// acts on `Exploitable`, leaving every other verdict alone, and the entry is re-judged next
/// pass.
pub(crate) fn guard_unsupported_exploitable(
    verdict: Verdict,
    cves: &[String],
    behaviors: &[Behavior],
    has_exposed_secret: bool,
) -> Verdict {
    guard_exploitable(verdict, |_reason| {
        let has_cve = !cves.is_empty();
        let has_corroborating = behaviors.iter().any(corroborating_behavior);
        let any_anchor = has_cve || has_exposed_secret || has_corroborating;
        (!any_anchor).then(|| {
            Verdict::Refuted(
                "no exploitation evidence present (no CVE, no exposed secret, no runtime alert) \
                 — reachability is not a breach"
                    .to_string(),
            )
        })
    })
}

/// Wrap an untrusted value in a fence and strip the characters that could close it
/// or inject prompt structure (ADR-0011 — closes the prompt-injection finding). The
/// values come from cluster objects and third-party feeds, so they are data, never
/// instructions.
pub(crate) fn fence(value: &str) -> String {
    format!("<<<{}>>>", sanitize(value).trim())
}

// `sanitize` now lives in the shared `engine::redact` module (ADR-0031), so the
// adjudication prompt and the sanctioned egress paths share ONE implementation. Re-exported
// here so `guards::sanitize` — and every `super::guards::sanitize` importer plus `fence`
// below — resolves unchanged.
pub(crate) use crate::engine::redact::sanitize;

/// Fence each item separately, one per line, so nothing in one item reads as qualifying its
/// neighbors. Untrusted text cannot fake an extra item: `sanitize` strips both the fence
/// characters and newlines.
pub(crate) fn fence_list(values: &[String]) -> String {
    if values.is_empty() {
        return "<<<(none)>>>".into();
    }
    values
        .iter()
        .map(|value| fence(value))
        .collect::<Vec<_>>()
        .join("\n      ")
}

/// — how the entry reaches an objective, derived from the objective node's
/// incoming proof edges. This is the AUTHORIZATION signal that lets the model judge
/// authorization rather than mere identity/breadth (fixing the ArgoCD false positive):
/// `[RBAC-GRANTED]` and `[MOUNTED]` access is authorized-by-design and refuted however
/// broad; only `[NETWORK]` reach into a *different* tenant is unauthorized lateral
/// movement. A secret is reached only via a pod-spec mount (`CanRead`, same-namespace by
/// Kubernetes rule, so the workload's own) or an RBAC grant (`CanDo`); a workload or host
/// objective is reached over the network. Unknown/structural ⇒ NETWORK (conservative: it
/// is not an authorization grant).
///
/// — the tag is DETERMINISTIC: a secret reachable BOTH by mount and by RBAC grant
/// used to flip between `MOUNTED` and `RBAC-GRANTED` depending on which incoming edge the
/// graph traversal happened to visit first (HashMap/insertion order), which churned the
/// prompt hash and forced a bogus verdict-cache re-judge. We do NOT drop either signal
/// (both are real): we scan ALL incoming edges — no early return — and emit every
/// applicable tag in a fixed precedence order (`MOUNTED` then `RBAC-GRANTED`), so the same
/// reachability yields the same tag string every pass regardless of traversal order. Since
/// `NETWORK` is the default when no authorization edge is present, it never co-occurs with
/// the others.
pub(crate) fn objective_reach(graph: &SecurityGraph, objective: &NodeKey) -> &'static str {
    let Some(idx) = graph.index_of(objective) else {
        return "NETWORK";
    };
    let g = graph.inner();
    let mut mounted = false;
    let mut rbac = false;
    for edge in g.edges_directed(idx, petgraph::Direction::Incoming) {
        match &edge.weight().relation {
            // A pod-spec mount is the strongest "own" signal (same namespace by k8s rule).
            Relation::CanRead => mounted = true,
            Relation::CanDo { .. } => rbac = true,
            _ => {}
        }
    }
    match (mounted, rbac) {
        (true, true) => "MOUNTED+RBAC-GRANTED",
        (true, false) => "MOUNTED",
        (false, true) => "RBAC-GRANTED",
        (false, false) => "NETWORK",
    }
}

/// — whether an objective sits in the SAME namespace as the entry. The model
/// cannot reliably infer namespace-equality from raw keys (granite4:1b-h misread a
/// same-namespace DB as cross-tenant and falsely promoted it), so we state it explicitly:
/// `same-ns` (the entry's own tenant — a [NETWORK] reach here is normal app topology) vs
/// `cross-ns` (a different tenant — a [NETWORK] reach here is unauthorized lateral
/// movement). Cluster-scoped objectives (host) have no namespace ⇒ `cross-ns`.
/// The namespace seam itself is owned by [`NodeKey::namespace`] (one parser, all consumers).
pub(crate) fn ns_marker(entry: &NodeKey, objective: &NodeKey) -> &'static str {
    match (entry.namespace(), objective.namespace()) {
        (Some(a), Some(b)) if a == b => "same-ns",
        _ => "cross-ns",
    }
}
