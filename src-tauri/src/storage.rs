use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::models::{AppSettings, CredsStatus, Subscription, WdttServer};

const APP_DIR_NAME: &str = "TurnplusWin";
const SERVERS_FILE: &str = "servers.json";
const SUBSCRIPTIONS_FILE: &str = "subscriptions.json";
const SETTINGS_FILE: &str = "settings.json";
const DEVICE_ID_FILE: &str = "device_id.txt";
const CREDS_CACHE_FILE: &str = "creds_cache.bin";
const CREDS_META_FILE: &str = "creds_meta.json";

#[derive(Debug, Clone)]
pub struct Storage {
    root: PathBuf,
}

impl Storage {
    pub fn new() -> Result<Self, String> {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|p| {
                    let mut pb = PathBuf::from(p);
                    pb.push("AppData");
                    pb.push("Roaming");
                    pb
                })
            })
            .unwrap_or_else(|| PathBuf::from("."));

        let root = base.join(APP_DIR_NAME);
        fs::create_dir_all(&root)
            .map_err(|e| format!("Не удалось создать папку данных {}: {e}", root.display()))?;

        Ok(Self { root })
    }

    pub fn data_dir(&self) -> &Path {
        &self.root
    }

    pub fn creds_cache_path(&self) -> PathBuf {
        self.root.join(CREDS_CACHE_FILE)
    }

    pub fn creds_cache_exists(&self) -> bool {
        fs::metadata(self.creds_cache_path())
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
    }

    pub fn load_or_create_device_id(&self) -> String {
        let path = self.root.join(DEVICE_ID_FILE);
        if let Ok(text) = fs::read_to_string(&path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let id = Uuid::new_v4().to_string();
        let _ = write_atomic_bytes(&path, id.as_bytes());
        id
    }

    pub fn load_servers(&self) -> Vec<WdttServer> {
        read_json(&self.root.join(SERVERS_FILE)).unwrap_or_default()
    }

    pub fn save_servers(&self, servers: &[WdttServer]) -> Result<(), String> {
        write_json_atomic(&self.root.join(SERVERS_FILE), servers)
    }

    pub fn load_subscriptions(&self) -> Vec<Subscription> {
        read_json(&self.root.join(SUBSCRIPTIONS_FILE)).unwrap_or_default()
    }

    pub fn save_subscriptions(&self, subs: &[Subscription]) -> Result<(), String> {
        write_json_atomic(&self.root.join(SUBSCRIPTIONS_FILE), subs)
    }

    pub fn load_settings(&self) -> AppSettings {
        read_json::<AppSettings>(&self.root.join(SETTINGS_FILE))
            .unwrap_or_default()
            .normalized()
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        write_json_atomic(&self.root.join(SETTINGS_FILE), settings)
    }

    pub fn load_creds_meta(&self) -> CredsStatus {
        let mut status: CredsStatus =
            read_json(&self.root.join(CREDS_META_FILE)).unwrap_or_default();
        status.refreshing = false;
        if !self.creds_cache_exists() {
            status.sets = 0;
            status.min_expires_at_ms = 0;
        }
        status
    }

    pub fn save_creds_meta(&self, status: &CredsStatus) -> Result<(), String> {
        write_json_atomic(&self.root.join(CREDS_META_FILE), status)
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("Ошибка сериализации JSON: {e}"))?;
    write_atomic_bytes(path, json.as_bytes())
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать каталог {}: {e}", parent.display()))?;
    }
    let tmp_name = format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data"),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, bytes)
        .map_err(|e| format!("Не удалось записать временный файл {}: {e}", tmp_path.display()))?;

    if let Err(first_err) = fs::rename(&tmp_path, path) {
        // Fallback if target file cannot be replaced directly
        let _ = fs::remove_file(path);
        if let Err(second_err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Не удалось сохранить файл {}: {first_err}; {second_err}",
                path.display()
            ));
        }
    }
    Ok(())
}
