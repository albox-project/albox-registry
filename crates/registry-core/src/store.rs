use crate::decl::{DeclarationSet, Property};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct Entry {
    pub value: Value,
    pub revision: u64,
    pub type_tag: String,
}
#[derive(Debug, Clone)]
pub struct StoreError {
    pub code: &'static str,
    pub message: String,
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
fn err(code: &'static str, e: impl ToString) -> StoreError {
    StoreError {
        code,
        message: e.to_string(),
    }
}
fn map_err(e: rusqlite::Error) -> StoreError {
    match &e {
        rusqlite::Error::SqliteFailure(x, _)
            if matches!(
                x.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            err("registry_locked", e)
        }
        rusqlite::Error::SqliteFailure(x, _)
            if matches!(
                x.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ) =>
        {
            err("registry_corrupt", e)
        }
        _ => err("registry_corrupt", e),
    }
}
pub trait BootIdReader {
    fn boot_id(&self) -> Result<String, String>;
}
pub struct SystemBootId;
impl BootIdReader for SystemBootId {
    fn boot_id(&self) -> Result<String, String> {
        let x = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
        let s = x.trim();
        if s.is_empty() {
            Err("empty boot id".into())
        } else {
            Ok(s.into())
        }
    }
}
pub struct RegistryStore {
    conn: Connection,
    pub mismatch: HashMap<String, bool>,
    pub epoch: u64,
}
impl RegistryStore {
    pub fn open(path: &Path, decls: &DeclarationSet) -> Result<Self, StoreError> {
        Self::open_with_boot(path, decls, &SystemBootId)
    }
    pub fn open_with_boot(
        path: &Path,
        decls: &DeclarationSet,
        boot: &impl BootIdReader,
    ) -> Result<Self, StoreError> {
        let boot_id = boot.boot_id().map_err(|e| err("registry_corrupt", e))?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| err("registry_corrupt", e))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| err("registry_corrupt", e))?;
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(map_err)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| err("registry_corrupt", e))?;
        conn.busy_timeout(std::time::Duration::from_millis(500))
            .map_err(map_err)?;
        if existed && path.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            let check: String = conn
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .map_err(map_err)?;
            if check != "ok" {
                return Err(err("registry_corrupt", check));
            }
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(map_err)?;
            let has_tables: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table')",
                    [],
                    |r| r.get(0),
                )
                .map_err(map_err)?;
            let nonempty = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name IN ('meta','prefs'))",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(map_err)?;
            if has_tables && !nonempty {
                return Err(err("registry_corrupt", "schema mismatch"));
            }
            if nonempty && version != 1 {
                return Err(err(
                    "registry_corrupt",
                    format!("unsupported user_version {version}"),
                ));
            }
            if nonempty {
                let tables=conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('meta','prefs')",[],|r|r.get::<_,i64>(0)).map_err(map_err)?;
                if tables != 2 {
                    return Err(err("registry_corrupt", "schema mismatch"));
                }
            }
        }
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")
            .map_err(map_err)?;
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS prefs(key TEXT PRIMARY KEY,type_tag TEXT NOT NULL,value_json TEXT NOT NULL,revision INTEGER NOT NULL,updated_at INTEGER NOT NULL); PRAGMA user_version=1;").map_err(map_err)?;
        let columns: Vec<String> = {
            let mut q = tx.prepare("PRAGMA table_info(prefs)").map_err(map_err)?;
            let rows = q
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(map_err)?;
            let values = rows.collect::<Result<Vec<_>, _>>().map_err(map_err)?;
            drop(q);
            values
        };
        let has_version = columns.iter().any(|name| name == "version");
        if !has_version {
            tx.execute_batch("ALTER TABLE prefs ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
                .map_err(map_err)?;
        }
        let old_boot: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='boot_id'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(map_err)?;
        let old_epoch: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='event_epoch'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(map_err)?;
        let epoch = old_epoch
            .as_deref()
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|e| err("registry_corrupt", e))?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| err("registry_corrupt", "event epoch overflow"))?;
        let new_boot = old_boot.as_deref() != Some(boot_id.as_str());
        let now = now();
        let mut mismatch = HashMap::new();
        for (key, d) in &decls.items {
            let p = &d.property;
            let row: Option<(String, String, i64, u32)> = tx
                .query_row(
                    "SELECT type_tag,value_json,revision,version FROM prefs WHERE key=?1",
                    [key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(map_err)?;
            match row {
                None => {
                    tx.execute("INSERT INTO prefs(key,type_tag,value_json,revision,updated_at,version) VALUES(?1,?2,?3,1,?4,?5)",params![key,p.type_tag(),p.json_default().to_string(),now,p.version]).map_err(map_err)?;
                }
                Some((_tag, _json, rev, _version)) if p.persistence == "temporary" && new_boot => {
                    tx.execute("UPDATE prefs SET type_tag=?2,value_json=?3,revision=?4,updated_at=?5,version=?6 WHERE key=?1",params![key,p.type_tag(),p.json_default().to_string(),rev+1,now,p.version]).map_err(map_err)?;
                }
                Some((tag, json, rev, version)) => {
                    if p.version > version && p.breaking_change {
                        tx.execute("UPDATE prefs SET type_tag=?2,value_json=?3,revision=?4,updated_at=?5,version=?6 WHERE key=?1",params![key,p.type_tag(),p.json_default().to_string(),rev+1,now,p.version]).map_err(map_err)?;
                        continue;
                    }
                    if p.version != version {
                        tx.execute(
                            "UPDATE prefs SET version=?2 WHERE key=?1",
                            params![key, p.version],
                        )
                        .map_err(map_err)?;
                    }
                    let parsed = serde_json::from_str::<Value>(&json);
                    if tag != p.type_tag()
                        || match parsed.as_ref() {
                            Ok(v) => !p.validate(v),
                            Err(_) => true,
                        }
                    {
                        mismatch.insert(key.clone(), true);
                    }
                }
            }
        }
        tx.execute("INSERT INTO meta(key,value) VALUES('event_epoch',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[epoch.to_string()]).map_err(map_err)?;
        if new_boot {
            tx.execute("INSERT INTO meta(key,value) VALUES('boot_id',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[boot_id]).map_err(map_err)?;
        }
        tx.commit().map_err(map_err)?;
        Ok(Self {
            conn,
            mismatch,
            epoch,
        })
    }
    pub fn get(&self, key: &str, p: &Property) -> Result<Entry, StoreError> {
        if self.mismatch.contains_key(key) {
            return Err(err("registry_type_mismatch", key));
        }
        let row: Option<(String, String, i64)> = self
            .conn
            .query_row(
                "SELECT type_tag,value_json,revision FROM prefs WHERE key=?1",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(map_err)?;
        let (tag, json, rev) = row.ok_or_else(|| err("unknown_key", key))?;
        let value: Value =
            serde_json::from_str(&json).map_err(|_| err("registry_type_mismatch", key))?;
        if tag != p.type_tag() || !p.validate(&value) {
            return Err(err("registry_type_mismatch", key));
        }
        Ok(Entry {
            value,
            revision: rev as u64,
            type_tag: tag,
        })
    }
    pub fn set(
        &mut self,
        key: &str,
        p: &Property,
        value: Value,
        root: bool,
    ) -> Result<Entry, StoreError> {
        if !p.validate(&value) {
            return Err(err("invalid_value", key));
        }
        if self.mismatch.contains_key(key) && !root {
            return Err(err("registry_type_mismatch", key));
        }
        let old: Option<i64> = self
            .conn
            .query_row("SELECT revision FROM prefs WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(map_err)?;
        let revision = old.unwrap_or(0) as u64 + 1;
        self.conn.execute("INSERT INTO prefs(key,type_tag,value_json,revision,updated_at,version) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(key) DO UPDATE SET type_tag=excluded.type_tag,value_json=excluded.value_json,revision=excluded.revision,updated_at=excluded.updated_at,version=excluded.version",params![key,p.type_tag(),value.to_string(),revision,now(),p.version]).map_err(map_err)?;
        self.mismatch.remove(key);
        Ok(Entry {
            value,
            revision,
            type_tag: p.type_tag().into(),
        })
    }
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
