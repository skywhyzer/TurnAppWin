use serde::{Deserialize, Serialize};

pub const DEFAULT_DTLS_PORT: u16 = 56000;
pub const DEFAULT_DIRECT_PORT: u16 = 56002;
pub const DEFAULT_RAW_PORT: u16 = 56003;
pub const DEFAULT_LISTEN_PORT: u16 = 9000;
pub const DEFAULT_SOCKS_PORT: u16 = 1080;
pub const DEFAULT_WORKERS_PER_HASH: u8 = 9;
pub const DEFAULT_MTU: u16 = 1280;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WdttServer {
    pub id: String,
    pub name: String,
    pub peer: String,
    #[serde(default = "default_workers")]
    pub workers_per_hash: u8,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub diag_key: String,
    #[serde(default)]
    pub raw_port: u16,
    #[serde(default)]
    pub direct_port: u16,
    #[serde(default)]
    pub no_dtls: bool,
    #[serde(default)]
    pub subscription_id: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub country_code: String,
}

fn default_workers() -> u8 {
    DEFAULT_WORKERS_PER_HASH
}

fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub last_updated_ms: i64,
    #[serde(default)]
    pub server_count: usize,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Whitelist bypass mode ("Белые списки"):
/// - `Auto`: passes `-bs-auto` (probes direct first, falls back to TURN)
/// - `On`: forces TURN (no `-bs-auto`, no `-direct-only`)
/// - `Off`: passes `-direct-only` (direct only, no TURN)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BsMode {
    Auto,
    On,
    Off,
}

impl Default for BsMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// `"wintun"` or `"socks"`
    pub connection_mode: String,
    pub bs_mode: BsMode,
    pub mtu: u16,
    /// Number of tunnel workers (1..=27, default 9)
    pub workers: u8,
    /// `"video"` or `"audio"`
    pub obfs_mode: String,
    /// `"yandex"`, `"system"`, or `"cloudflare"`
    pub go_dns: String,
    /// `"udp"` or `"tcp"`
    pub turn_transport: String,
    pub socks_port: u16,
    pub minimize_to_tray: bool,
    pub selected_server_id: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            connection_mode: "wintun".to_string(),
            bs_mode: BsMode::Auto,
            mtu: DEFAULT_MTU,
            workers: DEFAULT_WORKERS_PER_HASH,
            obfs_mode: "video".to_string(),
            go_dns: "yandex".to_string(),
            turn_transport: "udp".to_string(),
            socks_port: DEFAULT_SOCKS_PORT,
            minimize_to_tray: true,
            selected_server_id: None,
        }
    }
}

impl AppSettings {
    pub fn normalized(mut self) -> Self {
        self.connection_mode = if self.connection_mode.trim().eq_ignore_ascii_case("socks") {
            "socks".to_string()
        } else {
            "wintun".to_string()
        };
        if self.mtu < 576 || self.mtu > 9000 {
            self.mtu = DEFAULT_MTU;
        }
        if self.workers == 0 {
            self.workers = DEFAULT_WORKERS_PER_HASH;
        } else if self.workers > 27 {
            self.workers = 27;
        }
        self.obfs_mode = if self.obfs_mode.trim().eq_ignore_ascii_case("audio") {
            "audio".to_string()
        } else {
            "video".to_string()
        };
        self.go_dns = match self.go_dns.trim().to_ascii_lowercase().as_str() {
            "system" => "system".to_string(),
            "cloudflare" => "cloudflare".to_string(),
            _ => "yandex".to_string(),
        };
        self.turn_transport = match self.turn_transport.trim().to_ascii_lowercase().as_str() {
            "tcp" | "tls" => "tcp".to_string(),
            _ => "udp".to_string(),
        };
        if self.socks_port == 0 {
            self.socks_port = DEFAULT_SOCKS_PORT;
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum ConnectionState {
    Idle,
    Connecting {
        step: String,
    },
    Connected {
        route_mode: String,
        connected_at_ms: i64,
    },
    Failed {
        message: String,
    },
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::Idle
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TunnelStats {
    pub active_workers: Option<u32>,
    pub up_mb: f64,
    pub down_mb: f64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredsStatus {
    pub sets: u32,
    pub min_expires_at_ms: i64,
    pub saved_at_ms: i64,
    pub source: String,
    pub refreshing: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl CredsStatus {
    /// Returns true if credentials exist and have at least 60 seconds left before expiry.
    pub fn is_fresh(&self, now_ms: i64) -> bool {
        self.sets > 0 && self.min_expires_at_ms > now_ms + 60_000
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts_ms: i64,
    /// `"info"`, `"warn"`, or `"error"`
    pub level: String,
    /// `"app"`, `"engine"`, `"creds"`, `"subscription"`, `"ping"`
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportResult {
    pub added: usize,
    pub updated: usize,
    pub total: usize,
    pub subscription: Option<Subscription>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResultDto {
    pub server_id: String,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagCheck {
    pub id: String,
    pub title: String,
    /// `"running"` | `"ok"` | `"warn"` | `"fail"`
    pub status: String,
    pub detail: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagReport {
    pub checks: Vec<DiagCheck>,
    pub summary: String,
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSnapshot {
    pub is_elevated: bool,
    pub engine_version: String,
    pub engine_found: bool,
    pub device_id: String,
    pub servers: Vec<WdttServer>,
    pub selected_server_id: Option<String>,
    pub subscriptions: Vec<Subscription>,
    pub settings: AppSettings,
    pub connection_state: ConnectionState,
    pub stats: TunnelStats,
    pub creds: CredsStatus,
    pub logs: Vec<LogEntry>,
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}
