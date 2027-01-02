//! One element of a [`super::surface::JudgedSurface`]: the line the model reads, and the key the
//! re-judge gate compares (ADR-0045).
//!
//! The two differ because a line carries values that change without the evidence changing — a
//! process id, a Postgres file number, a pod's generated suffix. The key masks those, so the gate
//! asks "is this a new KIND of thing?" while the model still reads the exact text.

use crate::engine::graph::Behavior;
use crate::engine::observe::alarm_class::is_alarming_now;
use crate::engine::observe::peer_class::is_cloud_metadata;

/// The characters Kubernetes draws generated name suffixes from. It omits vowels, so an ordinary
/// word almost never consists only of these.
const GENERATED_ALPHABET: &str = "bcdfghjklmnpqrstvwxz2456789";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fact {
    /// What the re-judge gate compares.
    pub key: String,
    /// What the model reads if this fact is new.
    pub line: String,
    /// Whether the fact stays known after it ages out. True only for facts that are context;
    /// anything that could itself be exploitation evidence is false, so its return re-judges.
    pub routine: bool,
}

impl Fact {
    /// A fact that could itself be exploitation evidence: compared exactly, never remembered.
    pub fn evidence(line: impl Into<String>) -> Self {
        let line = line.into();
        Self {
            key: line.clone(),
            line,
            routine: false,
        }
    }

    /// A context fact, compared by `key` and remembered once judged.
    pub fn context(key: impl Into<String>, line: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            line: line.into(),
            routine: true,
        }
    }

    /// The fact behind one observed behavior. The key comes from the typed behavior, not from
    /// `line`: the free-text budget can shorten a line, which would otherwise make a known
    /// behavior look new, or hide a new one behind an already-shortened line.
    pub fn behavior(behavior: &Behavior, line: String) -> Self {
        if !is_routine(behavior) {
            return Self {
                key: behavior.summary(),
                line,
                routine: false,
            };
        }
        let key = match behavior {
            Behavior::NetworkConnection { peer, .. } => {
                format!("connects to {}", stable_peer(peer))
            }
            Behavior::FileWrite { path } => format!("wrote file {}", stable_path(path)),
            other => other.summary(),
        };
        Self::context(key, line)
    }

    /// This fact as observed on downstream workload `node`. A live signal keeps the exact pod, so
    /// the same alert on a sibling replica is new; everything else is shared by the replicas.
    pub fn on_node(&self, node: &str) -> Self {
        let owner = if self.routine {
            stable_name(node)
        } else {
            node.to_string()
        };
        Self {
            key: format!("{owner}: {}", self.key),
            line: format!("{node}: {}", self.line),
            routine: self.routine,
        }
    }
}

/// The sorted, deduped lines behind `facts` — what the prompt interpolates.
pub(crate) fn lines(facts: &[Fact]) -> Vec<String> {
    let mut out: Vec<String> = facts.iter().map(|f| f.line.clone()).collect();
    out.sort();
    out.dedup();
    out
}

/// Whether a behavior is ordinary activity rather than a possible live signal. Anything not listed
/// (a privilege change, a ptrace attach, a module load, a secret read) is a possible signal.
///
/// Contact with the API server is ordinary here although it corroborates a foothold elsewhere:
/// controllers and node agents reconnect all day, and the prompt tells the model that outbound
/// connections are normal activity. A workload's first contact is still new.
fn is_routine(behavior: &Behavior) -> bool {
    let ordinary_kind = match behavior {
        Behavior::NetworkConnection { peer, .. } => !is_cloud_metadata(peer),
        Behavior::ProcessExec { exe_anon_inode, .. } => !exe_anon_inode,
        Behavior::FileWrite { .. }
        | Behavior::LibraryLoaded { .. }
        | Behavior::ImageLinkage { .. } => true,
        _ => false,
    };
    ordinary_kind && !is_alarming_now(behavior)
}

/// Mask the generated parts of an object name or node key:
/// `secret/dev/web-runners-g2v45-runner-xp46h` → `secret/dev/web-runners-*-runner-*`. Only the
/// last `/` segment is masked, so namespace and kind always compare exactly.
pub(crate) fn stable_name(name: &str) -> String {
    let (scope, object) = match name.rfind('/') {
        Some(i) => name.split_at(i + 1),
        None => ("", name),
    };
    let masked: Vec<&str> = object
        .split('-')
        .enumerate()
        .map(|(i, part)| {
            if i > 0 && is_generated(part) {
                "*"
            } else {
                part
            }
        })
        .collect();
    format!("{scope}{}", masked.join("-"))
}

/// A five-character random suffix, an 8–10 character pod-template hash, or a CronJob's
/// scheduled-time stamp.
fn is_generated(part: &str) -> bool {
    let scheduled_time = part.len() >= 8 && part.bytes().all(|b| b.is_ascii_digit());
    let random =
        matches!(part.len(), 5 | 8..=10) && part.chars().all(|c| GENERATED_ALPHABET.contains(c));
    scheduled_time || random
}

/// A resolved cluster peer (`ns/pod:port (ip)`) without its address or generated suffixes. An
/// unresolved `ip:port` has neither, so it stays exact.
fn stable_peer(peer: &str) -> String {
    let label = peer.split(" (").next().unwrap_or(peer);
    match label.rsplit_once(':') {
        Some((name, port)) => format!("{}:{port}", stable_name(name)),
        None => stable_name(label),
    }
}

/// Mask the numbers and temp-file names in a written path: `/proc/73349/loginuid` →
/// `/proc/#/loginuid`, `objects/pack/tmp_pack_KhPHbE` → `objects/pack/tmp*`. Git ref names are
/// chosen by whoever pushes, so every ref of one kind is the same fact.
fn stable_path(path: &str) -> String {
    if let Some((dir, _name)) = split_git_ref(path) {
        return format!("{}/*", stable_segments(dir));
    }
    stable_segments(path)
}

/// Split `<repo>.git/refs/heads/<name>` before the ref name. A path containing `..` is left whole:
/// git forbids it in ref names, and it could point at a file outside `refs`.
fn split_git_ref(path: &str) -> Option<(&str, &str)> {
    if path.contains("..") {
        return None;
    }
    ["/refs/heads/", "/refs/remotes/", "/refs/tags/"]
        .iter()
        .find_map(|refs| {
            let at = path.find(&format!(".git{refs}"))? + ".git".len() + refs.len();
            Some((&path[..at - 1], &path[at..]))
        })
}

fn stable_segments(path: &str) -> String {
    path.split('/')
        .map(stable_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn stable_segment(segment: &str) -> String {
    if segment.starts_with("tmp") && segment.len() > 3 {
        return "tmp*".to_string();
    }
    if let Some((stem, _random)) = segment
        .strip_suffix(".tmp")
        .and_then(|rest| rest.rsplit_once('.'))
    {
        return format!("{stem}.*.tmp");
    }
    let mut out = String::with_capacity(segment.len());
    let mut token = String::new();
    for c in segment.chars() {
        if c.is_ascii_alphanumeric() {
            token.push(c);
        } else {
            push_token(&mut out, &mut token);
            out.push(c);
        }
    }
    push_token(&mut out, &mut token);
    out
}

/// Append `token`, masked when it is a number or a hex id.
fn push_token(out: &mut String, token: &mut String) {
    let numeric =
        token.bytes().any(|b| b.is_ascii_digit()) && token.bytes().all(|b| b.is_ascii_hexdigit());
    out.push_str(if numeric { "#" } else { token });
    token.clear();
}

#[cfg(test)]
#[path = "fact_tests.rs"]
mod tests;
