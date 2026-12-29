use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    albox_ipc_codegen::generate(
        &manifest_dir.join("files/albox-ipc/com.albox.system.registry.interface.toml"),
    )
    .unwrap();
}
