//! Which changes force a fresh judgment (ADR-0045), driven through the real prompt build and the
//! verdict store's baseline. The routine cases reproduce triggers seen in production.

use std::time::SystemTime;

use super::super::*;
use crate::engine::graph::attack::{AttackRef, EXPLOIT_PUBLIC_FACING};
use crate::engine::graph::{
    Behavior, Exposure, Node, NodeKey, Provenance, RuntimeSignal, SecurityGraph, Workload,
};
use crate::engine::observe::asn::AsnDb;
use crate::engine::state::VerdictStore;

const ENTRY: &str = "web-75d6d6d649-qkjpt";

fn write(path: &str) -> Behavior {
    Behavior::FileWrite { path: path.into() }
}

fn exec(path: &str) -> Behavior {
    Behavior::ProcessExec {
        path: path.into(),
        exe_anon_inode: false,
    }
}

fn connect(peer: &str) -> Behavior {
    Behavior::NetworkConnection {
        peer: peer.into(),
        internet: false,
    }
}

fn pod_key(name: &str) -> NodeKey {
    NodeKey(format!("workload/app/Pod/{name}"))
}

/// One pass: what the entry and each downstream pod were seen doing, and the secrets in reach.
#[derive(Default, Clone)]
struct Pass {
    entry: Vec<Behavior>,
    downstream: Vec<(&'static str, Vec<Behavior>)>,
    secrets: Vec<&'static str>,
}

fn providers() -> AsnDb {
    AsnDb::parse(
        "140.82.112.0\t140.82.127.255\t36459\tUS\tGitHub\n13.32.0.0\t13.35.255.255\t16509\tUS\tAmazon\n",
    )
}

impl Pass {
    fn build(&self, baseline: Option<&JudgedSurface>) -> DeltaBuild {
        let mut graph = SecurityGraph::new();
        let pods = std::iter::once((ENTRY, &self.entry))
            .chain(self.downstream.iter().map(|(name, seen)| (*name, seen)));
        for (name, behaviors) in pods {
            graph.upsert_node(Node::Workload(Workload {
                namespace: "app".into(),
                name: name.into(),
                kind: "Pod".into(),
                labels: Default::default(),
                meshed: false,
                exposure: Exposure::Internal,
                runtime: behaviors
                    .iter()
                    .map(|b| RuntimeSignal {
                        behavior: b.clone(),
                        provenance: Provenance::new("test", SystemTime::UNIX_EPOCH),
                    })
                    .collect(),
                persistent: false,
                misconfigs: vec![],
                rbac_findings: vec![],
            }));
        }
        let objectives: Vec<(NodeKey, AttackRef)> = self
            .secrets
            .iter()
            .map(|s| (NodeKey(format!("secret/dev/{s}")), EXPLOIT_PUBLIC_FACING))
            .collect();
        let downstream: Vec<NodeKey> = self.downstream.iter().map(|(n, _)| pod_key(n)).collect();
        build_delta_prompt_asn(
            &pod_key(ENTRY),
            &objectives,
            &graph,
            &providers(),
            baseline,
            &downstream,
        )
    }
}

/// Judge each pass in turn with its verdict, then report whether `last` needs a model call.
fn rejudges_after(judged: &[(Verdict, Pass)], last: &Pass) -> bool {
    let store = VerdictStore::new();
    let baseline = || store.baseline_for(ENTRY).map(|b| b.surface);
    for (verdict, pass) in judged {
        let build = pass.build(baseline().as_ref());
        store.set_baseline(ENTRY, build.surface, verdict.clone());
    }
    last.build(baseline().as_ref()).additive
}

/// As [`rejudges_after`], with every pass but the last given the same `verdict`.
fn last_pass_rejudges(verdict: Verdict, passes: &[Pass]) -> bool {
    let (last, judged) = passes.split_last().expect("at least one pass");
    let judged: Vec<_> = judged
        .iter()
        .map(|pass| (verdict.clone(), pass.clone()))
        .collect();
    rejudges_after(&judged, last)
}

fn refuted() -> Verdict {
    Verdict::Refuted("no evidence".into())
}

fn on_entry(behaviors: &[Behavior]) -> Pass {
    Pass {
        entry: behaviors.to_vec(),
        ..Default::default()
    }
}

fn on_downstream(pods: &[(&'static str, Vec<Behavior>)]) -> Pass {
    Pass {
        downstream: pods.to_vec(),
        ..Default::default()
    }
}

#[test]
fn a_downstream_pod_going_quiet_reuses_the_verdict() {
    let scrape = connect("app/collector-2tx7s:4318 (10.42.5.6)");
    let active = on_downstream(&[("collector-2tx7s", vec![scrape])]);
    let quiet = on_downstream(&[("collector-2tx7s", vec![])]);
    assert!(!last_pass_rejudges(refuted(), &[active, quiet]));
}

#[test]
fn routine_behavior_returning_after_another_judgment_reuses_the_verdict() {
    let health = connect("app/web-75d6d6d649-qkjpt:8080 (10.42.6.144)");
    let passes = [
        on_entry(std::slice::from_ref(&health)),
        on_entry(&[exec("/app/migrate")]),
        on_entry(&[exec("/app/report")]),
        on_entry(&[health]),
    ];
    assert!(!last_pass_rejudges(refuted(), &passes));
}

#[test]
fn a_known_file_with_a_new_number_reuses_the_verdict() {
    let before = on_downstream(&[("db-0", vec![write("/dev/shm/PostgreSQL.2984193112")])]);
    let after = on_downstream(&[("db-0", vec![write("/dev/shm/PostgreSQL.77263732")])]);
    assert!(!last_pass_rejudges(refuted(), &[before, after]));
}

#[test]
fn a_replacement_ci_runner_secret_reuses_the_verdict() {
    let pass = |secret| Pass {
        secrets: vec![secret],
        ..Default::default()
    };
    let passes = [
        pass("goat-runners-g2v45-runner-xp46h"),
        pass("goat-runners-g2v45-runner-62stt"),
    ];
    assert!(!last_pass_rejudges(refuted(), &passes));
}

#[test]
fn a_replacement_replica_reuses_the_verdict() {
    let before = on_downstream(&[("collector-2tx7s", vec![])]);
    let after = on_downstream(&[("collector-vgjgp", vec![])]);
    assert!(!last_pass_rejudges(refuted(), &[before, after]));
}

#[test]
fn a_line_regaining_its_text_from_the_budget_reuses_the_verdict() {
    let long = |i: u8| {
        write(&format!(
            "/data/{}/{}",
            char::from(b'g' + i),
            "x".repeat(100)
        ))
    };
    let all: Vec<Behavior> = (0..18).map(long).collect();
    let crowded = on_entry(&all);
    assert!(
        crowded
            .build(None)
            .prompt
            .contains("free-text budget exhausted")
    );
    for i in 0..18 {
        assert!(!last_pass_rejudges(
            refuted(),
            &[crowded.clone(), on_entry(&all[i..=i])]
        ));
    }
}

#[test]
fn a_new_kind_of_object_or_behavior_rejudges() {
    let quiet = Pass {
        secrets: vec!["app-config"],
        ..Default::default()
    };
    let changes = [
        Pass {
            secrets: vec!["app-config", "payroll-db"],
            ..Default::default()
        },
        Pass {
            entry: vec![write("/data/new-file")],
            ..quiet.clone()
        },
        Pass {
            downstream: vec![("db-0", vec![])],
            ..quiet.clone()
        },
    ];
    for change in changes {
        assert!(last_pass_rejudges(refuted(), &[quiet.clone(), change]));
    }
}

#[test]
fn a_new_behavior_past_the_text_budget_still_rejudges() {
    let long = |i: u8| {
        write(&format!(
            "/data/{}/{}",
            char::from(b'g' + i),
            "x".repeat(100)
        ))
    };
    let before: Vec<Behavior> = (0..17).map(long).collect();
    let after: Vec<Behavior> = (0..18).map(long).collect();
    assert!(last_pass_rejudges(
        refuted(),
        &[on_entry(&before), on_entry(&after)]
    ));
}

#[test]
fn a_live_signal_returning_rejudges() {
    for signal in [
        Behavior::Alert {
            rule: "reverse shell".into(),
        },
        exec("/bin/bash"),
        write("/etc/cron.d/job"),
        Behavior::PtraceAttach,
    ] {
        let seen = on_entry(std::slice::from_ref(&signal));
        let quiet = on_entry(&[exec("/app/report")]);
        assert!(
            last_pass_rejudges(refuted(), &[seen.clone(), quiet, seen]),
            "{signal:?}"
        );
    }
}

#[test]
fn an_alert_on_a_sibling_replica_rejudges() {
    let alert = Behavior::Alert {
        rule: "reverse shell".into(),
    };
    let first = on_downstream(&[("web-2tx7s", vec![alert.clone()]), ("web-vgjgp", vec![])]);
    let second = on_downstream(&[("web-2tx7s", vec![]), ("web-vgjgp", vec![alert])]);
    assert!(last_pass_rejudges(refuted(), &[first, second]));
}

#[test]
fn nothing_is_remembered_from_an_attack_verdict() {
    let passes = [
        on_entry(&[write("/data/payload")]),
        on_entry(&[exec("/app/report")]),
        on_entry(&[write("/data/payload")]),
    ];
    assert!(last_pass_rejudges(Verdict::Confirmed, &passes));
    assert!(!last_pass_rejudges(refuted(), &passes));
}

#[test]
fn a_false_alarm_forgets_only_the_facts_it_judged() {
    let health = on_entry(&[connect("app/web-75d6d6d649-qkjpt:8080 (10.42.6.144)")]);
    let suspect = on_entry(&[write("/data/payload")]);
    let report = on_entry(&[exec("/app/report")]);
    let judged = [
        (refuted(), suspect.clone()),
        (refuted(), health.clone()),
        (Verdict::Exploitable("false alarm".into()), suspect.clone()),
        (refuted(), report),
    ];
    assert!(!rejudges_after(&judged, &health));
    assert!(rejudges_after(&judged, &suspect));
}

#[test]
fn only_the_first_api_server_contact_rejudges() {
    let quiet = on_downstream(&[("collector-2tx7s", vec![exec("/app/report")])]);
    let contact =
        |pod| on_downstream(&[(pod, vec![connect("default/kubernetes:443 (10.43.0.1)")])]);
    let first = contact("collector-2tx7s");
    assert!(last_pass_rejudges(
        refuted(),
        &[quiet.clone(), first.clone()]
    ));
    for returning in ["collector-2tx7s", "collector-vgjgp"] {
        let passes = [first.clone(), quiet.clone(), contact(returning)];
        assert!(!last_pass_rejudges(refuted(), &passes), "{returning}");
    }
}

#[test]
fn a_write_to_another_git_branch_reuses_the_verdict() {
    let before = on_entry(&[write("/clones/1.git/refs/heads/tsan-runtime.lock")]);
    let after = on_entry(&[write(
        "/clones/2.git/refs/heads/issue-631-balloon-rock.lock",
    )]);
    assert!(!last_pass_rejudges(refuted(), &[before, after]));
}

#[test]
fn the_model_still_reads_exact_names() {
    let pass = Pass {
        entry: vec![write("/proc/73349/loginuid")],
        downstream: vec![("collector-2tx7s", vec![])],
        secrets: vec!["goat-runners-g2v45-runner-xp46h"],
    };
    let prompt = pass.build(None).prompt;
    for exact in [
        "/proc/73349/loginuid",
        "collector-2tx7s",
        "goat-runners-g2v45-runner-xp46h",
    ] {
        assert!(prompt.contains(exact), "{exact}");
    }
}

fn egress(peers: &[&str]) -> Pass {
    let seen: Vec<Behavior> = peers
        .iter()
        .map(|peer| Behavior::NetworkConnection {
            peer: (*peer).into(),
            internet: true,
        })
        .collect();
    on_entry(&seen)
}

#[test]
fn only_a_new_internet_provider_rejudges() {
    let (github, github_rotated) = ("140.82.112.5:443", "140.82.127.200:443");
    let amazon = "13.32.0.10:443";
    let both = egress(&[github, amazon]);
    assert!(!last_pass_rejudges(
        refuted(),
        &[both.clone(), egress(&[github_rotated])]
    ));
    assert!(!last_pass_rejudges(
        refuted(),
        &[both.clone(), egress(&[github]), both.clone()]
    ));
    assert!(last_pass_rejudges(refuted(), &[egress(&[github]), both]));
}

#[test]
fn cloud_metadata_contact_returning_rejudges() {
    let metadata = egress(&["169.254.169.254:80"]);
    let quiet = on_entry(&[exec("/app/report")]);
    assert!(last_pass_rejudges(
        refuted(),
        &[metadata.clone(), quiet, metadata]
    ));
}
