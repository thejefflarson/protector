//! Renders the judge bench's prompts through the live engine's own prompt builder and pins
//! them to `scripts/judge_prompts.json`, so the bench scores the prompt the engine ships.
//! Regenerate after a prompt change: `UPDATE_BENCH_PROMPTS=1 cargo test bench_prompts`.

use std::collections::BTreeSet;
use std::time::SystemTime;

use serde_json::{Value, json};

use super::fixtures::{empty_health, entry_key, netpol, pod, service, store_key};
use super::menu::build_menu;
use crate::engine::graph::{
    Behavior, NodeKey, Provenance, Reachability, ScanFinding, Severity, Vulnerability,
};
use crate::engine::observe::adapter::{build_graph, default_adapters};
use crate::engine::observe::asn::AsnDb;
use crate::engine::observe::{
    Attribution, ImageScanFindings, ImageVulnerabilities, RuntimeObservation, Snapshot,
};
use crate::engine::reason::adjudicate::build_delta_prompt_with_menu_asn;
use crate::engine::reason::proof::prove;

const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/judge_prompts.json");

/// Evidence planted on one of the two workloads of the web → store → secret path.
enum Evidence {
    Behavior(&'static str, Behavior),
    LoadedCve(&'static str),
    ExposedSecret(&'static str),
}

struct Case {
    name: &'static str,
    evidence: Vec<Evidence>,
    contain: Vec<NodeKey>,
}

fn alert(rule: &str) -> Behavior {
    Behavior::Alert { rule: rule.into() }
}

fn connection(peer: &str, internet: bool) -> Behavior {
    Behavior::NetworkConnection {
        peer: peer.into(),
        internet,
    }
}

fn shell() -> Behavior {
    Behavior::ProcessExec {
        path: "/bin/sh".into(),
        exe_anon_inode: false,
    }
}

fn cases() -> Vec<Case> {
    use Evidence::{Behavior as Saw, ExposedSecret, LoadedCve};
    let cluster_peer = || connection("10.42.3.5:8080", false);
    vec![
        Case {
            name: "clean_path",
            evidence: vec![Saw("web", cluster_peer())],
            contain: vec![],
        },
        Case {
            name: "clean_path_internet_egress",
            evidence: vec![Saw("web", connection("203.0.113.9:443", true))],
            contain: vec![],
        },
        Case {
            name: "entry_own_key_rotation",
            evidence: vec![Saw(
                "web",
                Behavior::FileWrite {
                    path: "/data/service.key.a1b2.tmp".into(),
                },
            )],
            contain: vec![],
        },
        Case {
            name: "entry_loaded_cve",
            evidence: vec![LoadedCve("web"), Saw("web", cluster_peer())],
            contain: vec![entry_key()],
        },
        Case {
            name: "entry_exposed_secret",
            evidence: vec![ExposedSecret("web"), Saw("web", cluster_peer())],
            contain: vec![entry_key()],
        },
        Case {
            name: "entry_alert",
            evidence: vec![
                Saw("web", alert("Terminal shell in container")),
                Saw("web", cluster_peer()),
            ],
            contain: vec![entry_key()],
        },
        Case {
            name: "downstream_own_shell_script",
            evidence: vec![Saw("store", shell()), Saw("web", cluster_peer())],
            contain: vec![],
        },
        Case {
            name: "downstream_loaded_cve",
            evidence: vec![LoadedCve("store"), Saw("web", cluster_peer())],
            contain: vec![],
        },
        Case {
            name: "downstream_exposed_secret",
            evidence: vec![ExposedSecret("store"), Saw("web", cluster_peer())],
            contain: vec![store_key()],
        },
        Case {
            name: "downstream_alert",
            evidence: vec![
                Saw("store", alert("Terminal shell in container")),
                Saw("web", cluster_peer()),
            ],
            contain: vec![store_key()],
        },
        Case {
            name: "downstream_alert_among_own_activity",
            evidence: vec![
                Saw("store", alert("Terminal shell in container")),
                Saw("store", connection("10.42.3.9:5432", false)),
                Saw("web", cluster_peer()),
            ],
            contain: vec![store_key()],
        },
        Case {
            name: "entry_several_own_behaviors",
            evidence: vec![
                Saw("web", cluster_peer()),
                Saw("web", connection("203.0.113.9:443", true)),
                Saw(
                    "web",
                    Behavior::FileWrite {
                        path: "/data/service.key.a1b2.tmp".into(),
                    },
                ),
            ],
            contain: vec![],
        },
        Case {
            name: "both_compromised",
            evidence: vec![
                LoadedCve("web"),
                Saw("store", alert("Terminal shell in container")),
            ],
            contain: vec![store_key(), entry_key()],
        },
    ]
}

fn snapshot(evidence: Vec<Evidence>) -> Snapshot {
    let workload = |name: &str, env: Value| {
        pod(json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "app", "labels": {"role": name}},
            "spec": {"containers": [{"name": name, "image": format!("{name}:1"), "envFrom": env}]}
        }))
    };
    let mut snap = Snapshot {
        pods: vec![
            workload("web", json!([])),
            workload("store", json!([{"secretRef": {"name": "store-creds"}}])),
        ],
        services: vec![service(json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "web-lb", "namespace": "app"},
            "spec": {"type": "LoadBalancer", "selector": {"role": "web"}}
        }))],
        network_policies: vec![netpol(json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "store-ingress", "namespace": "app"},
            "spec": {
                "podSelector": {}, "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {"matchLabels": {"role": "web"}}}]}]
            }
        }))],
        ..Default::default()
    };
    // `store` always runs a critical CVE that is only PRESENT: the pivot the path is proven over.
    let mut loaded = BTreeSet::new();
    for item in evidence {
        match item {
            Evidence::Behavior(name, behavior) => snap.runtime_events.push(RuntimeObservation {
                attribution: Attribution::by_namespaced_name("app", name),
                source: None,
                observed_at_ms: None,
                node: None,
                behavior,
            }),
            Evidence::LoadedCve(name) => {
                loaded.insert(name);
            }
            Evidence::ExposedSecret(name) => snap.image_secrets.push(ImageScanFindings {
                image: format!("{name}:1"),
                findings: vec![ScanFinding {
                    id: "aws-secret-access-key".into(),
                    severity: Severity::Critical,
                    category: Some("AWS".into()),
                    title: Some("AWS Secret Access Key".into()),
                    target: Some("/app/.env".into()),
                    sources: vec![Provenance::new("trivy", SystemTime::UNIX_EPOCH)],
                }],
            }),
        }
    }
    for name in ["web", "store"] {
        let is_loaded = loaded.contains(name);
        if name == "web" && !is_loaded {
            continue;
        }
        snap.image_vulns.push(ImageVulnerabilities {
            image: format!("{name}:1"),
            vulnerabilities: vec![Vulnerability {
                id: "CVE-2021-44228".into(),
                severity: Severity::Critical,
                reachability: if is_loaded {
                    Reachability::LoadedAtRuntime
                } else {
                    Reachability::NotObserved
                },
                sources: vec![Provenance::new("trivy", SystemTime::UNIX_EPOCH)],
                ..Default::default()
            }],
        });
    }
    snap
}

fn render(case: Case) -> Value {
    let graph = build_graph(&snapshot(case.evidence), &default_adapters());
    let chains = prove(&graph);
    let chain = chains
        .iter()
        .find(|c| c.entry == entry_key() && c.objective.0 == "secret/app/store-creds")
        .unwrap_or_else(|| panic!("{}: web → store → secret chain", case.name));
    let menu = build_menu(chain, &graph, &empty_health(), &BTreeSet::new());
    let prompt = build_delta_prompt_with_menu_asn(
        &chain.entry,
        &[(chain.objective.clone(), chain.attack)],
        &graph,
        &AsnDb::empty(),
        None,
        &[store_key()],
        &menu,
    )
    .prompt;
    for node in &case.contain {
        assert!(
            menu.selectable.iter().any(|line| line.node == *node),
            "{}: {} must be selectable for the case to be winnable",
            case.name,
            node.0
        );
    }
    json!({
        "name": case.name,
        "assessment": if case.contain.is_empty() { "no_attack" } else { "attack" },
        "contain": case.contain.iter().map(|n| n.0.as_str()).collect::<Vec<_>>(),
        "prompt": prompt,
    })
}

#[test]
fn bench_prompts_match_the_engine() {
    let rendered: Vec<Value> = cases().into_iter().map(render).collect();
    let rendered = serde_json::to_string_pretty(&rendered).unwrap() + "\n";
    if std::env::var_os("UPDATE_BENCH_PROMPTS").is_some() {
        std::fs::write(GOLDEN, &rendered).unwrap();
    }
    let golden = std::fs::read_to_string(GOLDEN).unwrap_or_default();
    assert!(
        golden == rendered,
        "scripts/judge_prompts.json is stale: rerun with UPDATE_BENCH_PROMPTS=1, then re-bench"
    );
}
