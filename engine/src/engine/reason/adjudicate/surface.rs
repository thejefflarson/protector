//! The delta-aware adjudication surface (ADR-0023): "the state is the context, the
//! delta is the question." A [`JudgedSurface`] is the projection of an entry's judged evidence
//! into sorted key-sets — reachable objectives (with their reach tags), running CVEs, exposed
//! secrets, static posture, and observed runtime behavior. It is derived from the SAME rendered
//! evidence lines that go into the full-state prompt (no second source of truth, per the ADR),
//! so a change the model would see in the prompt is exactly a change the surface records.
//!
//! On a DECISIVE verdict the surface is snapshotted as the entry's BASELINE (stored on
//! `VerdictEntry`). The re-judge gate then compares the CURRENT surface against that baseline:
//!
//! - an ADDITIVE delta (any category gained an element) ⇒ re-judge, and the added elements are
//!   surfaced to the model as the "Changes since the last decisive verdict" section so the call
//!   is a focused delta-judgment rather than a from-scratch re-derivation of the world;
//! - a PURELY SUBTRACTIVE delta (elements only removed — a pod vanished, a peer aged out) ⇒ NO
//!   fresh model call: the prior decisive verdict holds, its supporting surface only shrank, and
//!   removal is de-escalated by the existing recency/reversion path (ADR-0009), never a
//!   re-judge. This stops the ephemeral-churn ping-pong at its root.
//!
//! CORRECTNESS (non-negotiable, security-relevant): the full current state ALWAYS stays in the
//! prompt — the delta only DIRECTS attention, it never REPLACES the state. And the gate fails
//! toward re-judging: a modified element (a CVE whose CVSS escalated, an objective whose reach tag
//! changed) has a new key, so it counts as an addition ⇒ re-judge.
//!
//! Two things are NOT additions (ADR-0045): a context fact that differs only in a generated name
//! or number, and a context fact that aged out and came back while the entry stayed refuted.
//! Possible exploitation evidence gets neither allowance.

use std::collections::{BTreeMap, BTreeSet};

use super::fact::Fact;

type Facts = BTreeMap<String, Fact>;

/// One entry's judged surface: the facts the re-judge gate diffs across passes, by category and
/// keyed by [`Fact::key`]. Each fact holds the exact line the prompt carries, so what the gate
/// calls new is what the model is shown as new.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JudgedSurface {
    objectives: Facts,
    cves: Facts,
    secrets: Facts,
    posture: Facts,
    behaviors: Facts,
    /// Evidence on the workloads along the entry's proven paths. Without this category a change
    /// two hops in would reach the prompt but never trigger the re-judge that reads it.
    downstream: Facts,
    /// Keys of context facts judged earlier and since aged out.
    remembered: BTreeSet<String>,
}

impl JudgedSurface {
    /// Project the surface from the facts behind the prompt's own evidence lines.
    pub(super) fn from_facts(
        objectives: impl IntoIterator<Item = Fact>,
        cves: impl IntoIterator<Item = Fact>,
        secrets: impl IntoIterator<Item = Fact>,
        posture: impl IntoIterator<Item = Fact>,
        behaviors: impl IntoIterator<Item = Fact>,
        downstream: impl IntoIterator<Item = Fact>,
    ) -> Self {
        fn keyed(facts: impl IntoIterator<Item = Fact>) -> Facts {
            facts.into_iter().map(|f| (f.key.clone(), f)).collect()
        }
        Self {
            objectives: keyed(objectives),
            cves: keyed(cves),
            secrets: keyed(secrets),
            posture: keyed(posture),
            behaviors: keyed(behaviors),
            downstream: keyed(downstream),
            remembered: BTreeSet::new(),
        }
    }

    /// This surface, judged right after `earlier`, with the memory it inherits. Context facts from
    /// a refuted surface are remembered. Facts on a surface judged to be under attack are not: each
    /// must re-judge if it returns. Facts that attack verdict never saw stay remembered.
    #[must_use]
    pub fn following(
        mut self,
        refuted: bool,
        earlier: &JudgedSurface,
        earlier_refuted: bool,
    ) -> Self {
        self.remembered = earlier.remembered.clone();
        if earlier_refuted {
            self.remembered.extend(earlier.context_keys().cloned());
        }
        if !refuted {
            let suspect: BTreeSet<String> = self.context_keys().cloned().collect();
            self.remembered.retain(|key| !suspect.contains(key));
        }
        self
    }

    fn context_keys(&self) -> impl Iterator<Item = &String> {
        [
            &self.objectives,
            &self.posture,
            &self.behaviors,
            &self.downstream,
        ]
        .into_iter()
        .flat_map(|facts| facts.values())
        .filter(|f| f.routine)
        .map(|f| &f.key)
    }

    /// The ADDITIVE delta — facts in `self` (current) that `baseline` (the surface at this entry's
    /// last decisive verdict) neither holds nor remembers. With NO baseline (first judgment) this
    /// is empty: the re-judge is driven by "no decisive baseline exists yet" in the gate.
    pub(super) fn additions_since(&self, baseline: Option<&JudgedSurface>) -> ChangesSince {
        let Some(base) = baseline else {
            return ChangesSince::default();
        };
        let diff = |current: &Facts, old: &Facts| {
            let new: BTreeSet<String> = current
                .values()
                .filter(|f| !old.contains_key(&f.key))
                .filter(|f| !(f.routine && base.remembered.contains(&f.key)))
                .map(|f| f.line.clone())
                .collect();
            new.into_iter().collect::<Vec<String>>()
        };
        ChangesSince {
            objectives: diff(&self.objectives, &base.objectives),
            cves: diff(&self.cves, &base.cves),
            secrets: diff(&self.secrets, &base.secrets),
            posture: diff(&self.posture, &base.posture),
            behaviors: diff(&self.behaviors, &base.behaviors),
            downstream: diff(&self.downstream, &base.downstream),
        }
    }
}

/// The additions since a baseline (ADR-0023) — what became NEWLY present on the entry's surface,
/// grouped by category so the "Changes since the last decisive verdict" prompt section can name
/// each. Empty ⇒ nothing was added (purely subtractive or unchanged), which the gate reads as
/// "the prior decisive verdict still holds."
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangesSince {
    objectives: Vec<String>,
    cves: Vec<String>,
    secrets: Vec<String>,
    posture: Vec<String>,
    behaviors: Vec<String>,
    /// Downstream-workload evidence additions — a newly-appeared CVE/secret/behavior
    /// on a workload on the entry's proven paths, or a workload newly on those paths.
    downstream: Vec<String>,
}

impl ChangesSince {
    /// Whether nothing was added since the baseline — the gate's "purely subtractive / unchanged"
    /// signal. When true (and a decisive baseline exists) the prior verdict holds with no fresh
    /// model call.
    pub(super) fn is_empty(&self) -> bool {
        self.objectives.is_empty()
            && self.cves.is_empty()
            && self.secrets.is_empty()
            && self.posture.is_empty()
            && self.behaviors.is_empty()
            && self.downstream.is_empty()
    }

    /// The additions as labeled prompt lines, in a fixed category order (each category's lines
    /// are already sorted — they come from a `BTreeSet` difference). The caller fences the result
    /// like all other untrusted evidence; an empty result fences to `(none)`.
    pub(super) fn rendered_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push = |label: &str, lines: &[String]| {
            for line in lines {
                // Objective lines carry a leading "  - " list marker; drop it so the addition
                // reads as one flat, labeled item. Other categories have no such prefix.
                out.push(format!("{label}: {}", line.trim_start_matches([' ', '-'])));
            }
        };
        push("newly-reachable objective", &self.objectives);
        push("newly-running CVE", &self.cves);
        push("newly-exposed secret", &self.secrets);
        push("new static-posture finding", &self.posture);
        push("newly-observed runtime behavior", &self.behaviors);
        push("new downstream-workload evidence", &self.downstream);
        out
    }
}
