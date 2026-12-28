//! The identity manifests that the image installs for the broker.

#[test]
fn identity_manifests_name_the_installed_programs() {
    let cases = [
        (
            "com.albox.system.registry",
            include_str!("../../../files/albox-ipc/com.albox.system.registry.toml"),
            "/usr/bin/albox-registry",
        ),
        (
            "com.albox.system.alboxregctl",
            include_str!("../../../files/albox-ipc/com.albox.system.alboxregctl.toml"),
            "/usr/bin/alboxregctl",
        ),
    ];
    for (stem, text, exe) in cases {
        let identity: toml::Table = toml::from_str(text).unwrap();
        let mut keys: Vec<&str> = identity.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["exe", "id", "uid"], "{stem}");
        assert_eq!(identity["id"].as_str(), Some(stem));
        assert_eq!(identity["uid"].as_integer(), Some(1501), "{stem}");
        assert_eq!(identity["exe"].as_str(), Some(exe), "{stem}");
    }
}
