//! Key tests for [`super::Fact`]: what the re-judge gate treats as the same fact, and what it must
//! keep distinct.

use super::*;
use crate::engine::graph::SecretReadSource;

fn key(behavior: Behavior) -> String {
    Fact::behavior(&behavior, "line".into()).key
}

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

#[test]
fn generated_name_parts_are_masked() {
    for (name, expected) in [
        (
            "secret/dev/goat-runners-g2v45-runner-xp46h",
            "secret/dev/goat-runners-*-runner-*",
        ),
        (
            "workload/metrics/Pod/agent-collector-2tx7s",
            "workload/metrics/Pod/agent-collector-*",
        ),
        (
            "workload/context/Pod/context-75d6d6d649-qkjpt",
            "workload/context/Pod/context-*-*",
        ),
        (
            "workload/data/Pod/backup-watchdog-etcd-29980603-lgj27",
            "workload/data/Pod/backup-watchdog-etcd-*-*",
        ),
    ] {
        assert_eq!(stable_name(name), expected);
    }
}

#[test]
fn chosen_names_and_namespaces_are_kept() {
    for name in [
        "secret/context/context-config",
        "workload/context/Pod/context-db-0",
        "workload/analytics/Pod/murmurify-postgres-17-0",
        "secret/team-xp46h/session-key",
        "identity/argocd/argocd-server",
    ] {
        assert_eq!(stable_name(name), name);
    }
}

#[test]
fn write_paths_mask_numbers_and_temp_names() {
    for (a, b) in [
        ("/proc/73349/loginuid", "/proc/13639/loginuid"),
        (
            "/4002/task/4002/attr/apparmor/exec",
            "/20509/task/20509/attr/apparmor/exec",
        ),
        (
            "/dev/shm/PostgreSQL.77263732",
            "/dev/shm/PostgreSQL.2984193112",
        ),
        (
            "/data/pg_wal/0000002900000010000000A3",
            "/data/pg_wal/000000200000090700000025",
        ),
        ("/data/base/17304/17368", "/data/base/17304/374420"),
        (
            "/clones/1.git/objects/pack/tmp_pack_KhPHbE",
            "/clones/2.git/objects/pack/tmp_pack_Zq81xx",
        ),
        ("/keys/service.key.aB3x.tmp", "/keys/service.key.Qr9z.tmp"),
        (
            "/clones/907275657.git/refs/heads/tsan-runtime.lock",
            "/clones/1487850053.git/refs/heads/feature/issue-631.lock",
        ),
        ("/src/.git/refs/tags/v1", "/src/.git/refs/tags/release"),
    ] {
        assert_eq!(key(write(a)), key(write(b)), "{a} vs {b}");
    }
}

#[test]
fn different_files_keep_different_keys() {
    for (a, b) in [
        ("/data/config.yaml", "/data/users.yaml"),
        ("/data/base/1", "/srv/base/1"),
        ("/data/checkpoint.tmp", "/data/other.tmp"),
        ("/a.git/refs/heads/x", "/a.git/refs/tags/x"),
        ("/a.git/refs/heads/x", "/a.git/hooks/post-receive"),
        (
            "/a.git/refs/heads/x",
            "/a.git/refs/heads/../../hooks/post-receive",
        ),
        ("/data/refs/heads/x", "/data/refs/heads/y"),
    ] {
        assert_ne!(key(write(a)), key(write(b)), "{a} vs {b}");
    }
}

#[test]
fn peers_ignore_address_and_replica_but_not_port_or_namespace() {
    let base = key(connect("metrics/agent-collector-2tx7s:4318 (10.42.5.6)"));
    assert_eq!(
        base,
        key(connect("metrics/agent-collector-vgjgp:4318 (10.42.3.146)"))
    );
    assert_ne!(
        base,
        key(connect("metrics/agent-collector-2tx7s:22 (10.42.5.6)"))
    );
    assert_ne!(
        base,
        key(connect("other/agent-collector-2tx7s:4318 (10.42.5.6)"))
    );
    assert_ne!(key(connect("10.42.5.6:80")), key(connect("10.42.5.7:80")));
}

#[test]
fn exec_paths_are_compared_exactly() {
    assert_ne!(key(exec("/tmp/1234")), key(exec("/tmp/5678")));
}

#[test]
fn possible_attack_signals_are_never_routine() {
    let signals = [
        Behavior::Alert {
            rule: "reverse shell".into(),
        },
        exec("/bin/bash"),
        exec("/usr/bin/apt"),
        Behavior::ProcessExec {
            path: "/app/server".into(),
            exe_anon_inode: true,
        },
        write("/etc/cron.d/1234"),
        write("/usr/bin/tool"),
        write("/root/.ssh/authorized_keys"),
        connect("169.254.169.254:80"),
        Behavior::SecretRead {
            secret: "/etc/shadow".into(),
            source: SecretReadSource::HostPath,
        },
        Behavior::FileRead {
            path: "/run/x".into(),
        },
        Behavior::PrivilegeChange {
            from_uid: 1000,
            to_uid: 0,
        },
        Behavior::PtraceAttach,
        Behavior::ModuleLoad,
    ];
    for signal in signals {
        let fact = Fact::behavior(&signal, "line".into());
        assert!(!fact.routine, "{signal:?}");
        assert_eq!(fact.key, signal.summary(), "compared exactly");
    }
}

#[test]
fn ordinary_activity_is_routine() {
    for behavior in [
        write("/data/x"),
        exec("/app/server"),
        connect("app/db-0:5432 (10.42.0.9)"),
        connect("default/kubernetes:443 (10.43.0.1)"),
        Behavior::LibraryLoaded {
            name: "libssl.so.3".into(),
        },
        Behavior::ImageLinkage {
            static_linkage: true,
        },
    ] {
        assert!(
            Fact::behavior(&behavior, "line".into()).routine,
            "{behavior:?}"
        );
    }
}

#[test]
fn a_signal_on_a_sibling_replica_is_a_different_fact() {
    let shell = Fact::behavior(&exec("/bin/bash"), "shell".into());
    let app = Fact::behavior(&exec("/app/server"), "app".into());
    let (a, b) = ("workload/app/Pod/web-2tx7s", "workload/app/Pod/web-vgjgp");
    assert_ne!(shell.on_node(a).key, shell.on_node(b).key);
    assert_eq!(app.on_node(a).key, app.on_node(b).key);
}
