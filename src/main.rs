#![forbid(unsafe_code)]
//! SigmaOS-crun — OCI runtime manager CLI (crun/runc backend).
//!
//! Commands:
//!   info                        show runtime binary + state root
//!   spec [dir]                  create bundle with default config.json
//!   validate <bundle>           parse config.json + check rootfs
//!   show <bundle>               dump parsed spec summary
//!   list                        list containers (runc list)
//!   state <id>                  raw `runc state` JSON
//!   create <id> <bundle>        create container
//!   start <id>                  start created container
//!   kill <id> [SIG]             send signal (default TERM)
//!   stop <id> [secs]            TERM, wait, then KILL (default 10s)
//!   delete <id>                 delete stopped container
//!   pause <id> / resume <id>    cgroup freezer ops
//!
//! Env: SIGMAOS_OCI_RUNTIME, SIGMAOS_OCI_ROOT.

use std::path::Path;
use std::process::ExitCode;

use crun::{
    container_state, create_bundle, lifecycle, list_containers, runtime_bin, state_root, stop,
    Bundle, Op,
};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-crun: {msg}");
    ExitCode::from(1)
}

fn usage() -> ExitCode {
    eprintln!("usage: sigmaos-crun <info|spec|validate|show|list|state|create|start|kill|stop|delete|pause|resume> ...");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "info" => {
            println!(
                "runtime: {}",
                runtime_bin().unwrap_or_else(|| "NONE".into())
            );
            println!("state root: {}", state_root().display());
            ExitCode::SUCCESS
        }
        "spec" => {
            let dir = args.get(1).map(String::as_str).unwrap_or(".");
            match create_bundle(dir) {
                Ok(b) => {
                    println!("created bundle {}", b.dir.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "validate" => {
            let Some(d) = args.get(1) else { return usage() };
            match Bundle::open(d).and_then(|b| b.validate()) {
                Ok(problems) => {
                    if problems.is_empty() {
                        println!("OK");
                        ExitCode::SUCCESS
                    } else {
                        for p in problems {
                            println!("problem: {p}");
                        }
                        ExitCode::from(1)
                    }
                }
                Err(e) => fail(e),
            }
        }
        "show" => {
            let Some(d) = args.get(1) else { return usage() };
            match Bundle::open(d).and_then(|b| b.spec()) {
                Ok(s) => {
                    println!("ociVersion: {}", s.oci_version);
                    println!("args: {}", s.process.args.join(" "));
                    println!("cwd: {}", s.process.cwd);
                    println!("uid/gid: {}/{}", s.process.user.uid, s.process.user.gid);
                    println!("root: {} (ro={})", s.root.path, s.root.readonly);
                    println!("mounts: {}", s.mounts.len());
                    if let Some(l) = &s.linux {
                        println!("namespaces: {}", l.namespaces.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "list" => match list_containers() {
            Ok(cs) => {
                if cs.is_empty() {
                    println!("no containers");
                } else {
                    println!("{:<16} {:<8} {:<10} BUNDLE", "ID", "PID", "STATUS");
                    for c in cs {
                        println!("{:<16} {:<8} {:<10} {}", c.id, c.pid, c.status, c.bundle);
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "state" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            match container_state(id) {
                Ok(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "create" => {
            let (Some(id), Some(b)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            match lifecycle(Op::Create, id, Some(Path::new(b)), None) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "start" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            match lifecycle(Op::Start, id, None, None) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "kill" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            let sig = args.get(2).map(String::as_str).unwrap_or("TERM");
            match lifecycle(Op::Kill, id, None, Some(sig)) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "stop" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            let t = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);
            match stop(id, t) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e),
            }
        }
        "delete" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            match lifecycle(Op::Delete, id, None, None) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "pause" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            match lifecycle(Op::Pause, id, None, None) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        "resume" => {
            let Some(id) = args.get(1) else {
                return usage();
            };
            match lifecycle(Op::Resume, id, None, None) {
                Ok(s) => {
                    if !s.is_empty() {
                        println!("{s}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => usage(),
    }
}
