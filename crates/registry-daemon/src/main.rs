use registry_core::decl::{check_path, default_decl_dir};
use registry_daemon::server;
use std::path::PathBuf;
fn main() {
    if let Err(e) = run() {
        eprintln!("albox-registry: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), String> {
    let mut a = std::env::args().skip(1);
    match a.next().as_deref() {
        Some("check") => {
            let mut allow = false;
            let mut apps = None;
            let mut dir = None;
            while let Some(x) = a.next() {
                match x.as_str() {
                    "--allow-nonroot-owner" => allow = true,
                    "--apps-root" => {
                        apps = Some(PathBuf::from(a.next().ok_or("missing apps root")?))
                    }
                    _ => dir = Some(PathBuf::from(x)),
                }
            }
            let d = dir.ok_or("check requires directory")?;
            check_path(&d, allow, apps.as_deref()).map_err(|e| e.to_string())?;
            println!("REGISTRY_DECL_VALIDATION PASS");
            Ok(())
        }
        Some("serve") => {
            let mut cfg = server::Config {
                decl_dir: default_decl_dir(),
                db: "/mnt/data/albox/registry/registry.db".into(),
                bus: "/run/albox/ipc-broker.sock".into(),
                allow_nonroot_owner: false,
            };
            while let Some(x) = a.next() {
                let v = PathBuf::from(a.next().ok_or(format!("missing value for {x}"))?);
                match x.as_str() {
                    "--decl-dir" => cfg.decl_dir = v,
                    "--db" => cfg.db = v,
                    "--bus" => cfg.bus = v,
                    _ => return Err(format!("unknown option {x}")),
                }
            }
            server::serve(cfg)
        }
        Some(x) => Err(format!("unknown command {x}")),
        None => Err("expected serve or check".into()),
    }
}
