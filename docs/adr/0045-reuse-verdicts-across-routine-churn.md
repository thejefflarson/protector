# 0045. Reuse verdicts across routine churn

- Status: Accepted
- Date: 2027-01-02
- Narrows: [0023](0023-delta-aware-adjudication.md) (delta-aware adjudication)

## Context

ADR-0023 re-judges an entry when something is *added* to its surface, and holds the prior verdict
when something is only removed. In production on 2027-01-02, four consecutive passes over 12 entries
made 35 model calls where a quiet cluster should make almost none. Every call that finished returned
"refuted". Each prompt lists what was new, and the triggers were not new evidence:

- **Evidence ageing out read as an addition.** A downstream pod going quiet gained a
  "no evidence observed" line, which the baseline lacked.
- **Known behavior returning read as an addition.** A judgment replaced the baseline with what was
  visible at that moment, so a health check that had aged out was new when it came back.
- **Generated names read as additions.** Process ids (`/proc/73349/loginuid`), Postgres file
  numbers, CI-runner secrets and pod suffixes differ every time.
- **The free-text budget read as an addition.** A line shortened in one pass and whole in the next
  was compared as two different lines. The same flaw could also hide a new behavior behind an
  already-shortened line of its kind.

Each call takes minutes on the CPU-only model, and calls that queue past the timeout give no verdict.

## Decision

The re-judge gate compares **facts**, each with a key, instead of rendered lines.

1. **Context facts** are those the prompt already tells the model are never a breach by themselves:
   reachable objectives, posture findings, a hop's presence on the path, and ordinary connections,
   file writes, execs and library loads. Their keys mask Kubernetes-generated suffixes, numbers and
   temp-file names.
2. **Context facts are remembered.** While an entry stays refuted, its baseline keeps the keys of
   context facts that have aged out, so their return is not new.
3. **Possible exploitation evidence gets neither allowance.** An alert, a notable exec, a sensitive
   write, a secret read, a privilege change, a ptrace attach, a module load, an anonymous-inode
   exec, a contact with cloud metadata or the API server, a loaded CVE and a baked-in secret are
   compared exactly. If one disappears and returns after a later judgment, it is judged again.
4. **The prompt does not change.** The model still reads the full current state with exact names.

Nothing is remembered from an entry judged to be under attack, and restarting the engine forgets
everything.

## Consequences

- ADR-0023 said every newly reachable object is new surface to evaluate. That now holds for each new
  *kind* of object: a fresh CI runner's secret, under the same generated name pattern, namespace and
  reach as one already judged, does not trigger a call.
- An ordinary file write that differs from a judged one only by a number does not trigger a call.
  Executing that file does, because exec paths are compared exactly.
- A combination of context facts never seen together does not trigger a call if each was judged
  before. Evidence that would turn the combination into a breach still does.
- A name that only looks generated, such as `app-https` (five letters, no vowels), is masked too. The
  cost is one skipped call for a context fact; it still appears in the next prompt.
