use regex::Regex;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Property {
    pub r#type: String,
    #[serde(default = "persistent")]
    pub persistence: String,
    pub default: toml::Value,
    #[serde(default)]
    pub allowed: Allowed,
    #[serde(default = "app")]
    pub write_access: String,
}
fn persistent() -> String {
    "persistent".into()
}
fn app() -> String {
    "app".into()
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    pub values: Option<Vec<String>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub pattern: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    pub owner: Option<String>,
    pub properties: BTreeMap<String, Property>,
}
#[derive(Debug, Clone)]
pub struct Declaration {
    pub key: String,
    pub owner: String,
    pub property: Property,
}
#[derive(Debug, Clone, Default)]
pub struct DeclarationSet {
    pub items: BTreeMap<String, Declaration>,
}
#[derive(Debug)]
pub struct DeclError(pub String);
impl std::fmt::Display for DeclError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "registry_bad_declaration: {}", self.0)
    }
}
impl std::error::Error for DeclError {}
impl Property {
    pub fn type_tag(&self) -> &str {
        &self.r#type
    }
    pub fn json_default(&self) -> serde_json::Value {
        toml_json(&self.default)
    }
    pub fn validate(&self, v: &serde_json::Value) -> bool {
        let t = match self.r#type.as_str() {
            "string" => v.is_string(),
            "int" => v.as_i64().is_some(),
            "bool" => v.is_boolean(),
            "enum" => v.as_str().is_some_and(|s| {
                self.allowed
                    .values
                    .as_ref()
                    .is_some_and(|a| a.iter().any(|x| x == s))
            }),
            _ => false,
        };
        if !t {
            return false;
        }
        match self.r#type.as_str() {
            "int" => v.as_i64().is_some_and(|n| {
                self.allowed.min.is_none_or(|m| n >= m) && self.allowed.max.is_none_or(|m| n <= m)
            }),
            "string" => self.allowed.pattern.as_ref().is_none_or(|p| {
                Regex::new(p).is_ok_and(|r| r.is_match(v.as_str().unwrap_or_default()))
            }),
            _ => true,
        }
    }
}
fn toml_json(v: &toml::Value) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}
fn bad(s: impl Into<String>) -> DeclError {
    DeclError(s.into())
}
pub fn validate_declarations(
    dir: &Path,
    allow_nonroot_owner: bool,
) -> Result<DeclarationSet, DeclError> {
    let parent = dir.parent().unwrap_or(Path::new("/"));
    for p in [parent, dir] {
        let m = fs::symlink_metadata(p).map_err(|e| bad(format!("{}: {e}", p.display())))?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(bad("directory is not a real directory"));
        }
        if !allow_nonroot_owner && (m.uid() != 0 || m.mode() & 0o022 != 0) {
            return Err(bad("directory owner or mode"));
        }
    }
    let owner_re = Regex::new(r"^[a-z][a-z0-9_]{0,31}$").unwrap();
    let name_re = owner_re.clone();
    let mut out = DeclarationSet::default();
    let entries = fs::read_dir(dir).map_err(|e| bad(e.to_string()))?;
    for ent in entries {
        let ent = ent.map_err(|e| bad(e.to_string()))?;
        let path = ent.path();
        let ft = ent.file_type().map_err(|e| bad(e.to_string()))?;
        if ft.is_symlink()
            || !ft.is_file()
            || path.extension().and_then(|x| x.to_str()) != Some("toml")
        {
            return Err(bad(format!("invalid entry {}", path.display())));
        }
        let owner = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| bad("invalid filename"))?;
        if !owner_re.is_match(owner) {
            return Err(bad("invalid owner filename"));
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        let f = opts.open(&path).map_err(|e| bad(e.to_string()))?;
        let md = f.metadata().map_err(|e| bad(e.to_string()))?;
        if !md.is_file() || (!allow_nonroot_owner && (md.uid() != 0 || md.mode() & 0o7022 != 0)) {
            return Err(bad("declaration file owner or mode"));
        }
        let mut text = String::new();
        let mut reader = f;
        reader
            .read_to_string(&mut text)
            .map_err(|e| bad(e.to_string()))?;
        let parsed: File = toml::from_str(&text).map_err(|e| bad(e.to_string()))?;
        if parsed.owner.as_deref().is_some_and(|x| x != owner) {
            return Err(bad("cross-owner declaration"));
        }
        for (name, property) in parsed.properties {
            if !name_re.is_match(&name) {
                return Err(bad("invalid property name"));
            }
            let key = format!("{owner}.{name}");
            if key.len() > 64 || out.items.contains_key(&key) {
                return Err(bad("duplicate or overlong key"));
            }
            if !["string", "int", "bool", "enum"].contains(&property.r#type.as_str())
                || !["persistent", "temporary"].contains(&property.persistence.as_str())
                || !["root", "app"].contains(&property.write_access.as_str())
            {
                return Err(bad("invalid property schema"));
            }
            if (property.r#type != "enum" && property.allowed.values.is_some())
                || (property.r#type != "int"
                    && (property.allowed.min.is_some() || property.allowed.max.is_some()))
                || (property.r#type != "string" && property.allowed.pattern.is_some())
                || (property.r#type == "enum"
                    && property.allowed.values.as_ref().is_none_or(Vec::is_empty))
                || (property.r#type == "int"
                    && property
                        .allowed
                        .min
                        .zip(property.allowed.max)
                        .is_some_and(|(a, b)| a > b))
                || (property.r#type == "string"
                    && property
                        .allowed
                        .pattern
                        .as_ref()
                        .is_some_and(|p| Regex::new(p).is_err()))
            {
                return Err(bad("invalid allowed values"));
            }
            if !property.validate(&property.json_default()) {
                return Err(bad(format!("default outside allowed for {key}")));
            }
            out.items.insert(
                key.clone(),
                Declaration {
                    key,
                    owner: owner.into(),
                    property,
                },
            );
        }
    }
    Ok(out)
}
pub fn check_path(dir: &Path, allow_nonroot: bool) -> Result<(), DeclError> {
    validate_declarations(dir, allow_nonroot).map(|_| ())
}
pub fn default_decl_dir() -> PathBuf {
    PathBuf::from("/etc/albox-preference")
}
