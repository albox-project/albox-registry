use registry_core::decl::{check_path, default_decl_dir};
use registry_daemon::server;
use std::path::{Path, PathBuf};

fn resolve_broker_uid(path: &Path) -> Result<u32, String> {
    albox_ipc::broker::read_broker_uid(path, 0).map_err(|e| format!("broker uid: {e}"))
}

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
            let mut decl_dir = default_decl_dir();
            let mut db: PathBuf = "/mnt/data/albox/registry/registry.db".into();
            let mut bus: PathBuf = "/run/albox/ipc-broker.sock".into();
            while let Some(x) = a.next() {
                let v = PathBuf::from(a.next().ok_or(format!("missing value for {x}"))?);
                match x.as_str() {
                    "--decl-dir" => decl_dir = v,
                    "--db" => db = v,
                    "--bus" => bus = v,
                    _ => return Err(format!("unknown option {x}")),
                }
            }
            let broker_uid =
                resolve_broker_uid(Path::new(albox_ipc::broker::BROKER_UID_FILE))?;
            let cfg = server::Config {
                decl_dir,
                db,
                bus,
                allow_nonroot_owner: false,
                broker_uid,
            };
            server::serve(cfg)
        }
        Some(x) => Err(format!("unknown command {x}")),
        None => Err("expected serve or check".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_broker_uid;
    use std::path::Path;

    #[test]
    fn missing_broker_uid_file_fails_closed() {
        let err = resolve_broker_uid(Path::new("/nonexistent/albox-ipc-broker/broker-uid"))
            .unwrap_err();
        assert!(err.starts_with("broker uid: "), "unexpected error: {err}");
    }
}
