//! The identity manifests that the image installs for the broker.

use std::path::Path;

#[test]
fn identity_manifests_name_the_installed_programs() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../files/albox-ipc");
    let mut manifests: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".toml") && !name.ends_with(".acl.toml"))
        .collect();
    manifests.sort_unstable();
    assert_eq!(manifests, ["com.albox.system.registry.toml"]);

    let text = include_str!("../../../files/albox-ipc/com.albox.system.registry.toml");
    let identity: toml::Table = toml::from_str(text).unwrap();
    let mut keys: Vec<&str> = identity.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["exe", "id", "uid"]);
    assert_eq!(identity["id"].as_str(), Some("com.albox.system.registry"));
    assert_eq!(identity["uid"].as_integer(), Some(1506));
    assert_eq!(identity["exe"].as_str(), Some("/usr/bin/albox-registry"));
}
