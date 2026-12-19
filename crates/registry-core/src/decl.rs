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
    #[serde(default)]
    pub write: Vec<String>,
    pub read: String,
    #[serde(default)]
    pub read_access: Vec<String>,
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default)]
    pub breaking_change: bool,
}
fn persistent() -> String {
    "persistent".into()
}
fn one() -> u32 {
    1
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    pub values: Option<Vec<String>>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub pattern: Option<String>,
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
        serde_json::to_value(&self.default).unwrap_or(serde_json::Value::Null)
    }
    pub fn coerce(&self, v: serde_json::Value) -> Option<serde_json::Value> {
        let v = if let Some(s) = v.as_str() {
            match self.r#type.as_str() {
                "int" => serde_json::json!(s.parse::<i64>().ok()?),
                "bool" => match s {
                    "true" => serde_json::json!(true),
                    "false" => serde_json::json!(false),
                    _ => return None,
                },
                "string" | "enum" => v,
                _ => return None,
            }
        } else {
            v
        };
        self.validate(&v).then_some(v)
    }
    pub fn validate(&self, v: &serde_json::Value) -> bool {
        let typed = match self.r#type.as_str() {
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
        if !typed {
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
    let field_re = Regex::new(r"^[a-z][a-z0-9_]{0,31}\.[a-z][a-z0-9_]{0,31}$").unwrap();
    let mut out = DeclarationSet::default();
    for ent in fs::read_dir(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))? {
        let ent = ent.map_err(|e| bad(e.to_string()))?;
        let path = ent.path();
        let ft = ent
            .file_type()
            .map_err(|e| bad(format!("{}: {e}", path.display())))?;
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
            return Err(bad(format!("{}: invalid owner filename", path.display())));
        }
        let result = (|| {
            let mut opts = fs::OpenOptions::new();
            opts.read(true).custom_flags(libc::O_NOFOLLOW);
            let f = opts.open(&path).map_err(|e| e.to_string())?;
            let md = f.metadata().map_err(|e| e.to_string())?;
            if !md.is_file() || (!allow_nonroot_owner && (md.uid() != 0 || md.mode() & 0o7022 != 0))
            {
                return Err("declaration file owner or mode".into());
            }
            let mut text = String::new();
            let mut f = f;
            f.read_to_string(&mut text).map_err(|e| e.to_string())?;
            let raw: toml::value::Table = toml::from_str(&text).map_err(|e| e.to_string())?;
            let mut props = BTreeMap::new();
            for (field, val) in raw {
                if !field_re.is_match(&field) {
                    return Err(format!("invalid property key {field}"));
                }
                let p: Property = val.try_into().map_err(|e: toml::de::Error| e.to_string())?;
                props.insert(field, p);
            }
            Ok(props)
        })()
        .map_err(|e: String| bad(format!("{}: {e}", path.display())))?;
        for (field, p) in result {
            let key = format!("{owner}.{field}");
            if key.len() > 64 || out.items.contains_key(&key) {
                return Err(bad(format!(
                    "{}: duplicate or overlong key",
                    path.display()
                )));
            }
            if !["string", "int", "bool", "enum"].contains(&p.r#type.as_str())
                || !["persistent", "temporary"].contains(&p.persistence.as_str())
                || !matches!(p.read.as_str(), "public" | "private")
                || p.version == 0
                || (!p.read_access.is_empty() && p.read == "public")
                || p.write
                    .iter()
                    .chain(p.read_access.iter())
                    .any(|id| !valid_id(id) || id == "root")
            {
                return Err(bad(format!("{}: invalid property schema", path.display())));
            }
            if (p.r#type != "enum" && p.allowed.values.is_some())
                || (p.r#type != "int" && (p.allowed.min.is_some() || p.allowed.max.is_some()))
                || (p.r#type != "string" && p.allowed.pattern.is_some())
                || (p.r#type == "enum" && p.allowed.values.as_ref().is_none_or(Vec::is_empty))
                || (p.r#type == "int"
                    && p.allowed.min.zip(p.allowed.max).is_some_and(|(a, b)| a > b))
                || (p.r#type == "string"
                    && p.allowed
                        .pattern
                        .as_ref()
                        .is_some_and(|x| Regex::new(x).is_err()))
                || !p.validate(&p.json_default())
            {
                return Err(bad(format!(
                    "{}: invalid allowed values or default",
                    path.display()
                )));
            }
            out.items.insert(
                key.clone(),
                Declaration {
                    key,
                    owner: owner.into(),
                    property: p,
                },
            );
        }
    }
    Ok(out)
}
fn valid_id(id: &str) -> bool {
    if id.len() > 64 {
        return false;
    }
    let Some((prefix, n)) = id.rsplit_once('.') else {
        return false;
    };
    (prefix == "com.albox.app" || prefix == "com.albox.system")
        && !n.is_empty()
        && n.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
pub fn check_installed_apps(set: &DeclarationSet, apps_root: &Path) -> Result<(), DeclError> {
    for d in set.items.values() {
        for id in d.property.write.iter().chain(d.property.read_access.iter()) {
            if id.starts_with("com.albox.app.") {
                let p = apps_root.join(id).join("app.toml");
                let m =
                    fs::symlink_metadata(&p).map_err(|e| bad(format!("{}: {e}", p.display())))?;
                if !m.is_file() || m.file_type().is_symlink() {
                    return Err(bad(format!(
                        "{}: app.toml is not a regular file",
                        p.display()
                    )));
                }
            }
        }
    }
    Ok(())
}
pub fn check_path(dir: &Path, allow: bool, apps_root: Option<&Path>) -> Result<(), DeclError> {
    let d = validate_declarations(dir, allow)?;
    if let Some(root) = apps_root {
        check_installed_apps(&d, root)?
    }
    Ok(())
}
pub fn default_decl_dir() -> PathBuf {
    PathBuf::from("/etc/albox-preference")
}
