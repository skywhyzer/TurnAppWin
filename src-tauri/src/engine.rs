use regex::Regex;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};

use crate::models::{
    now_ms, AppSettings, BsMode, ConnectionState, CredsStatus, DiagCheck, DiagReport, LogEntry,
    PingResultDto, Subscription, TunnelStats, WdttServer, DEFAULT_DIRECT_PORT, DEFAULT_DTLS_PORT,
    DEFAULT_LISTEN_PORT, DEFAULT_RAW_PORT,
};
use crate::parsers::{ensure_peer_port, with_peer_port};
use crate::storage::Storage;

pub const WINTUN_ADAPTER_NAME: &str = "Turnplus Tunnel";
pub const MAX_LOG_ENTRIES: usize = 500;
const GRACEFUL_STOP_TIMEOUT_SECS: u64 = 4;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const EVENT_STATE_CHANGED: &str = "state-changed";
pub const EVENT_STATS_UPDATED: &str = "stats-updated";
pub const EVENT_LOG_ADDED: &str = "log-added";
pub const EVENT_CREDS_UPDATED: &str = "creds-updated";
pub const EVENT_SERVER_PING_UPDATED: &str = "server-ping-updated";
pub const EVENT_DIAG_PROGRESS: &str = "diag-progress";

struct RunningProcess {
    session_id: u64,
    stdin: AsyncMutex<Option<ChildStdin>>,
    stop_tx: AsyncMutex<Option<oneshot::Sender<()>>>,
    exited_rx: watch::Receiver<bool>,
}

pub struct AppState {
    pub storage: Storage,
    pub device_id: String,
    pub servers: Mutex<Vec<WdttServer>>,
    pub subscriptions: Mutex<Vec<Subscription>>,
    pub settings: Mutex<AppSettings>,
    pub connection_state: Mutex<ConnectionState>,
    pub stats: Mutex<TunnelStats>,
    pub creds: Mutex<CredsStatus>,
    pub logs: Mutex<VecDeque<LogEntry>>,
    pub engine_version: Mutex<String>,
    pub engine_path_override: Mutex<Option<PathBuf>>,
    next_session_id: AtomicU64,
    active_session_id: AtomicU64,
    running: AsyncMutex<Option<Arc<RunningProcess>>>,
    creds_refresh_lock: AsyncMutex<()>,
}

impl AppState {
    pub fn new(storage: Storage) -> Self {
        let device_id = storage.load_or_create_device_id();
        let servers = storage.load_servers();
        let subscriptions = storage.load_subscriptions();
        let settings = storage.load_settings();
        let creds = storage.load_creds_meta();

        Self {
            storage,
            device_id,
            servers: Mutex::new(servers),
            subscriptions: Mutex::new(subscriptions),
            settings: Mutex::new(settings),
            connection_state: Mutex::new(ConnectionState::Idle),
            stats: Mutex::new(TunnelStats::default()),
            creds: Mutex::new(creds),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            engine_version: Mutex::new(String::new()),
            engine_path_override: Mutex::new(None),
            next_session_id: AtomicU64::new(1),
            active_session_id: AtomicU64::new(0),
            running: AsyncMutex::new(None),
            creds_refresh_lock: AsyncMutex::new(()),
        }
    }

    pub fn push_log(&self, app: &AppHandle, level: &str, source: &str, message: impl Into<String>) {
        let entry = LogEntry {
            ts_ms: now_ms(),
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
        };
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        let _ = app.emit(EVENT_LOG_ADDED, &entry);
    }

    pub fn set_connection_state(&self, app: &AppHandle, state: ConnectionState) {
        if let Ok(mut guard) = self.connection_state.lock() {
            if *guard == state {
                return;
            }
            *guard = state.clone();
        }
        let _ = app.emit(EVENT_STATE_CHANGED, &state);
    }

    pub fn set_stats(&self, app: &AppHandle, stats: TunnelStats) {
        if let Ok(mut guard) = self.stats.lock() {
            *guard = stats.clone();
        }
        let _ = app.emit(EVENT_STATS_UPDATED, &stats);
    }

    pub fn set_creds(&self, app: &AppHandle, creds: CredsStatus, persist: bool) {
        if let Ok(mut guard) = self.creds.lock() {
            *guard = creds.clone();
        }
        if persist {
            let _ = self.storage.save_creds_meta(&creds);
        }
        let _ = app.emit(EVENT_CREDS_UPDATED, &creds);
    }

    pub fn is_connected_or_connecting(&self) -> bool {
        self.connection_state
            .lock()
            .map(|s| {
                matches!(
                    *s,
                    ConnectionState::Connecting { .. } | ConnectionState::Connected { .. }
                )
            })
            .unwrap_or(false)
    }

    pub fn resolve_engine_path(&self, app: &AppHandle) -> Option<PathBuf> {
        if let Ok(guard) = self.engine_path_override.lock() {
            if let Some(p) = guard.as_ref() {
                if p.is_file() {
                    return Some(p.clone());
                }
            }
        }

        let mut candidates: Vec<PathBuf> = Vec::new();

        // 1. Next to current executable and under resources/engine/
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                candidates.push(exe_dir.join("turnplus-engine.exe"));
                candidates.push(exe_dir.join("resources").join("engine").join("turnplus-engine.exe"));
                candidates.push(exe_dir.join("engine").join("turnplus-engine.exe"));
            }
        }

        // 2. Tauri resource directory
        if let Ok(res_dir) = app.path().resource_dir() {
            candidates.push(res_dir.join("resources").join("engine").join("turnplus-engine.exe"));
            candidates.push(res_dir.join("engine").join("turnplus-engine.exe"));
            candidates.push(res_dir.join("turnplus-engine.exe"));
        }

        // 3. Dev paths (cwd / CARGO_MANIFEST_DIR)
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("src-tauri").join("resources").join("engine").join("turnplus-engine.exe"));
            candidates.push(cwd.join("resources").join("engine").join("turnplus-engine.exe"));
        }
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        candidates.push(
            manifest_dir
                .join("resources")
                .join("engine")
                .join("turnplus-engine.exe"),
        );

        for path in candidates {
            if path.is_file() {
                return Some(path);
            }
        }
        None
    }

    /// Probes engine version via `-version` (best-effort, 2s timeout).
    pub async fn probe_engine_version(&self, app: &AppHandle) -> String {
        let Some(engine_path) = self.resolve_engine_path(app) else {
            return String::new();
        };

        let mut cmd = build_hidden_command(&engine_path);
        cmd.arg("-version")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let Ok(child) = cmd.spawn() else {
            return String::new();
        };

        let output = match tokio::time::timeout(Duration::from_secs(2), child.wait_with_output()).await {
            Ok(Ok(out)) => out,
            _ => return String::new(),
        };

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in combined.lines() {
            if let Some(EngineEvent::EngineVersion(ver)) = parse_engine_line(line) {
                if let Ok(mut guard) = self.engine_version.lock() {
                    *guard = ver.clone();
                }
                return ver;
            }
        }
        String::new()
    }

    /// Refreshes local autonomous TURN credentials using `-refresh-creds`.
    pub async fn refresh_creds(&self, app: &AppHandle) -> Result<CredsStatus, String> {
        let _guard = self.creds_refresh_lock.lock().await;

        let engine_path = self.resolve_engine_path(app).ok_or_else(|| {
            "Не найден turnplus-engine.exe. Проверьте установку приложения.".to_string()
        })?;

        let go_dns = self
            .settings
            .lock()
            .map(|s| s.go_dns.clone())
            .unwrap_or_else(|_| "yandex".to_string());
        let cache_path = self.storage.creds_cache_path();

        // Mark refreshing = true
        let prev = self.creds.lock().map(|c| c.clone()).unwrap_or_default();
        let mut starting = prev.clone();
        starting.refreshing = true;
        starting.last_error = None;
        self.set_creds(app, starting, false);

        self.push_log(app, "info", "creds", "Обновление автономных TURN-кредов...");

        let args = vec![
            "-refresh-creds".to_string(),
            "-device-id".to_string(),
            self.device_id.clone(),
            "-go-dns".to_string(),
            go_dns,
            "-vk-creds-cache".to_string(),
            cache_path.to_string_lossy().into_owned(),
        ];

        let mut cmd = build_hidden_command(&engine_path);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd.spawn().map_err(|e| {
            let msg = format!("Не удалось запустить обновление кредов: {e}");
            let mut failed = prev.clone();
            failed.refreshing = false;
            failed.last_error = Some(msg.clone());
            self.set_creds(app, failed, false);
            msg
        })?;

        let output = match tokio::time::timeout(Duration::from_secs(90), child.wait_with_output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let msg = format!("Ошибка выполнения -refresh-creds: {e}");
                let mut failed = prev.clone();
                failed.refreshing = false;
                failed.last_error = Some(msg.clone());
                self.set_creds(app, failed, false);
                return Err(msg);
            }
            Err(_) => {
                let msg = "Таймаут обновления TURN-кредов (90 с)".to_string();
                let mut failed = prev.clone();
                failed.refreshing = false;
                failed.last_error = Some(msg.clone());
                self.set_creds(app, failed, false);
                return Err(msg);
            }
        };

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let mut parsed_creds: Option<CredsStatus> = None;
        let mut creds_err: Option<String> = None;

        for line in combined.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match parse_engine_line(trimmed) {
                Some(EngineEvent::CredsState {
                    status,
                    sets,
                    min_expires_at_ms,
                    saved_at_ms,
                    source,
                    error_text,
                }) => {
                    if status.eq_ignore_ascii_case("ok") {
                        parsed_creds = Some(CredsStatus {
                            sets,
                            min_expires_at_ms,
                            saved_at_ms,
                            source,
                            refreshing: false,
                            last_error: None,
                        });
                    } else {
                        creds_err = Some(
                            error_text
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "Не удалось получить TURN-креды".to_string()),
                        );
                    }
                }
                Some(EngineEvent::EngineVersion(ver)) => {
                    if let Ok(mut guard) = self.engine_version.lock() {
                        *guard = ver;
                    }
                }
                _ => {
                    self.push_log(app, level_of_line(trimmed), "creds", trimmed);
                }
            }
        }

        if let Some(status) = parsed_creds {
            self.push_log(
                app,
                "info",
                "creds",
                format!(
                    "TURN-креды обновлены (наборов: {}, источник: {})",
                    status.sets,
                    if status.source.is_empty() { "local" } else { &status.source }
                ),
            );
            self.set_creds(app, status.clone(), true);
            return Ok(status);
        }

        let err_msg = creds_err.unwrap_or_else(|| {
            format!(
                "Обновление кредов завершилось с кодом {:?}",
                output.status.code()
            )
        });
        self.push_log(app, "error", "creds", &err_msg);
        let mut failed = prev;
        failed.refreshing = false;
        failed.last_error = Some(err_msg.clone());
        self.set_creds(app, failed, false);
        Err(err_msg)
    }

    /// Connects to the given server using current AppSettings.
    pub async fn connect(self: &Arc<Self>, app: &AppHandle, server_id: &str) -> Result<(), String> {
        self.connect_with_bs_override(app, server_id, None).await
    }

    /// Connects to the given server, optionally overriding `bs_mode` for this session
    /// (used for automatic `ROUTE_FALLBACK` from direct to TURN).
    pub fn connect_with_bs_override<'a>(
        self: &'a Arc<Self>,
        app: &'a AppHandle,
        server_id: &'a str,
        bs_override: Option<BsMode>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
        // Disconnect any existing session first
        if self.running.lock().await.is_some() {
            self.disconnect(app).await;
        }

        let server = self
            .servers
            .lock()
            .map_err(|_| "Ошибка доступа к списку серверов".to_string())?
            .iter()
            .find(|s| s.id == server_id)
            .cloned()
            .ok_or_else(|| "Сервер не найден".to_string())?;

        let mut settings = self
            .settings
            .lock()
            .map(|s| s.clone().normalized())
            .unwrap_or_default();
        if let Some(forced_bs) = bs_override {
            settings.bs_mode = forced_bs;
        }

        // Persist selected server id
        {
            if let Ok(mut guard) = self.settings.lock() {
                guard.selected_server_id = Some(server.id.clone());
                let _ = self.storage.save_settings(&guard);
            }
        }

        let engine_path = self.resolve_engine_path(app).ok_or_else(|| {
            let msg = "Не найден turnplus-engine.exe".to_string();
            self.set_connection_state(app, ConnectionState::Failed { message: msg.clone() });
            msg
        })?;

        self.set_stats(app, TunnelStats::default());
        self.set_connection_state(
            app,
            ConnectionState::Connecting {
                step: "Подготовка подключения...".to_string(),
            },
        );

        // Auto-refresh creds before connecting in Auto or On mode if cache is missing or stale
        if matches!(settings.bs_mode, BsMode::Auto | BsMode::On) {
            let need_refresh = {
                let cache_ok = self.storage.creds_cache_exists();
                let meta_fresh = self
                    .creds
                    .lock()
                    .map(|c| c.is_fresh(now_ms()))
                    .unwrap_or(false);
                !cache_ok || !meta_fresh
            };

            if need_refresh {
                self.set_connection_state(
                    app,
                    ConnectionState::Connecting {
                        step: "Обновление TURN-кредов...".to_string(),
                    },
                );
                if let Err(err) = self.refresh_creds(app).await {
                    if settings.bs_mode == BsMode::On {
                        let msg = format!("Не удалось обновить TURN-креды: {err}");
                        self.set_connection_state(
                            app,
                            ConnectionState::Failed {
                                message: msg.clone(),
                            },
                        );
                        return Err(msg);
                    }
                    self.push_log(
                        app,
                        "warn",
                        "creds",
                        format!("Не удалось обновить креды заранее (режим Авто продолжит с прямым маршрутом): {err}"),
                    );
                }
            }
        }

        let cache_path = self.storage.creds_cache_path();
        let args = build_connect_args(&server, &settings, &self.device_id, &cache_path);

        self.push_log(
            app,
            "info",
            "app",
            format!("Запуск движка: {}", describe_args_masked(&args)),
        );

        self.set_connection_state(
            app,
            ConnectionState::Connecting {
                step: if settings.connection_mode == "wintun" {
                    "Поднятие туннеля WinTUN...".to_string()
                } else {
                    format!("Запуск SOCKS5 (127.0.0.1:{})...", settings.socks_port)
                },
            },
        );

        let mut cmd = build_hidden_command(&engine_path);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            let msg = format!("Не удалось запустить turnplus-engine.exe: {e}");
            self.push_log(app, "error", "app", &msg);
            self.set_connection_state(
                app,
                ConnectionState::Failed {
                    message: msg.clone(),
                },
            );
            msg
        })?;

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        self.active_session_id.store(session_id, Ordering::SeqCst);

        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (exited_tx, exited_rx) = watch::channel(false);

        let proc_handle = Arc::new(RunningProcess {
            session_id,
            stdin: AsyncMutex::new(stdin),
            stop_tx: AsyncMutex::new(Some(stop_tx)),
            exited_rx,
        });

        {
            let mut running = self.running.lock().await;
            *running = Some(proc_handle);
        }

        let conn_mode = settings.connection_mode.clone();
        let default_route = match settings.bs_mode {
            BsMode::Off => "direct".to_string(),
            BsMode::On => "turn".to_string(),
            BsMode::Auto => "auto".to_string(),
        };

        // Shared mutable route hint and fallback flag for this session
        let route_hint = Arc::new(Mutex::new(default_route));
        let fallback_to_turn = Arc::new(AtomicBool::new(false));
        let server_id_owned = server.id.clone();

        // Spawn stdout reader (lossy UTF-8 so CP866/non-UTF-8 lines never kill the reader)
        if let Some(out) = stdout {
            let state_arc = Arc::clone(self);
            let app_clone = app.clone();
            let conn_mode_clone = conn_mode.clone();
            let route_hint_clone = Arc::clone(&route_hint);
            let fallback_clone = Arc::clone(&fallback_to_turn);
            tokio::spawn(async move {
                let mut reader = BufReader::new(out);
                let mut buf = Vec::with_capacity(512);
                loop {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {
                            let line = String::from_utf8_lossy(&buf);
                            state_arc.handle_engine_output_line(
                                &app_clone,
                                session_id,
                                &conn_mode_clone,
                                &route_hint_clone,
                                &fallback_clone,
                                &line,
                            );
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        // Spawn stderr reader (lossy UTF-8 so CP866 output from route.exe/netsh never kills stats/logs)
        if let Some(err) = stderr {
            let state_arc = Arc::clone(self);
            let app_clone = app.clone();
            let conn_mode_clone = conn_mode.clone();
            let route_hint_clone = Arc::clone(&route_hint);
            let fallback_clone = Arc::clone(&fallback_to_turn);
            tokio::spawn(async move {
                let mut reader = BufReader::new(err);
                let mut buf = Vec::with_capacity(512);
                loop {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {
                            let line = String::from_utf8_lossy(&buf);
                            state_arc.handle_engine_output_line(
                                &app_clone,
                                session_id,
                                &conn_mode_clone,
                                &route_hint_clone,
                                &fallback_clone,
                                &line,
                            );
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        // Spawn supervisor task
        let state_arc = Arc::clone(self);
        let app_clone = app.clone();
        let fallback_for_supervisor = Arc::clone(&fallback_to_turn);
        tokio::spawn(async move {
            let mut user_stopped = false;
            let exit_status = tokio::select! {
                res = child.wait() => res.ok(),
                _ = &mut stop_rx => {
                    user_stopped = true;
                    match tokio::time::timeout(Duration::from_secs(GRACEFUL_STOP_TIMEOUT_SECS), child.wait()).await {
                        Ok(res) => res.ok(),
                        Err(_) => {
                            state_arc.push_log(&app_clone, "warn", "app", "Движок не завершился за 4 с, принудительная остановка...");
                            let _ = child.kill().await;
                            child.wait().await.ok()
                        }
                    }
                }
            };

            let _ = exited_tx.send(true);

            // Clear running handle if it still belongs to this session
            {
                let mut guard = state_arc.running.lock().await;
                if guard.as_ref().map(|p| p.session_id) == Some(session_id) {
                    *guard = None;
                }
            }

            if state_arc.active_session_id.load(Ordering::SeqCst) == session_id {
                state_arc.set_stats(&app_clone, TunnelStats::default());
                if user_stopped {
                    state_arc.push_log(&app_clone, "info", "app", "Подключение остановлено");
                    state_arc.set_connection_state(&app_clone, ConnectionState::Idle);
                } else if fallback_for_supervisor.load(Ordering::SeqCst) {
                    state_arc.push_log(
                        &app_clone,
                        "warn",
                        "app",
                        "Прямой маршрут потерян — автоматическое переподключение через TURN...",
                    );
                    state_arc.set_connection_state(
                        &app_clone,
                        ConnectionState::Connecting {
                            step: "Переподключение через TURN...".to_string(),
                        },
                    );
                    let reconnect_state = Arc::clone(&state_arc);
                    let reconnect_app = app_clone.clone();
                    let reconnect_server = server_id_owned.clone();
                    tokio::spawn(async move {
                        let _ = reconnect_state
                            .connect_with_bs_override(
                                &reconnect_app,
                                &reconnect_server,
                                Some(BsMode::On),
                            )
                            .await;
                    });
                } else {
                    let already_failed = state_arc
                        .connection_state
                        .lock()
                        .map(|s| matches!(*s, ConnectionState::Failed { .. }))
                        .unwrap_or(false);
                    if !already_failed {
                        let code = exit_status.and_then(|s| s.code());
                        let msg = match code {
                            Some(0) => {
                                state_arc.push_log(&app_clone, "info", "app", "Движок завершил работу");
                                state_arc.set_connection_state(&app_clone, ConnectionState::Idle);
                                return;
                            }
                            Some(5) => "Требуются права администратора (UAC) для WinTUN".to_string(),
                            Some(6) => "Отсутствует wintun.dll рядом с turnplus-engine.exe".to_string(),
                            Some(7) => "Не удалось настроить сетевой адаптер или маршруты WinTUN".to_string(),
                            Some(c) => format!("Движок завершился с ошибкой (код {c})"),
                            None => "Процесс движка был прерван".to_string(),
                        };
                        state_arc.push_log(&app_clone, "error", "app", &msg);
                        state_arc.set_connection_state(&app_clone, ConnectionState::Failed { message: msg });
                    }
                }
            }
        });

        Ok(())
        })
    }

    fn handle_engine_output_line(
        &self,
        app: &AppHandle,
        session_id: u64,
        conn_mode: &str,
        route_hint: &Arc<Mutex<String>>,
        fallback_to_turn: &Arc<AtomicBool>,
        raw_line: &str,
    ) {
        if self.active_session_id.load(Ordering::SeqCst) != session_id {
            return;
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return;
        }

        let Some(event) = parse_engine_line(trimmed) else {
            return;
        };

        match event {
            EngineEvent::EngineVersion(ver) => {
                if let Ok(mut guard) = self.engine_version.lock() {
                    *guard = ver.clone();
                }
                self.push_log(app, "info", "engine", format!("Версия движка: {ver}"));
            }
            EngineEvent::RoutesApplied { if_name, mtu } => {
                let route_mode = route_hint
                    .lock()
                    .map(|r| r.clone())
                    .unwrap_or_else(|_| "direct".to_string());
                self.push_log(
                    app,
                    "info",
                    "engine",
                    format!("Туннель WinTUN поднят (интерфейс: {if_name}, MTU: {mtu})"),
                );
                let connected_at = self.current_connected_at().unwrap_or_else(now_ms);
                self.set_connection_state(
                    app,
                    ConnectionState::Connected {
                        route_mode,
                        connected_at_ms: connected_at,
                    },
                );
            }
            EngineEvent::RouteMode { mode, detail } => {
                if let Ok(mut r) = route_hint.lock() {
                    *r = mode.clone();
                }
                self.push_log(
                    app,
                    "info",
                    "engine",
                    if detail.is_empty() {
                        format!("Активный маршрут: {mode}")
                    } else {
                        format!("Активный маршрут: {mode} ({detail})")
                    },
                );
                let current_connected = self.current_connected_at();
                if let Some(ts) = current_connected {
                    self.set_connection_state(
                        app,
                        ConnectionState::Connected {
                            route_mode: mode,
                            connected_at_ms: ts,
                        },
                    );
                } else if conn_mode == "socks" {
                    self.set_connection_state(
                        app,
                        ConnectionState::Connected {
                            route_mode: mode,
                            connected_at_ms: now_ms(),
                        },
                    );
                } else {
                    self.set_connection_state(
                        app,
                        ConnectionState::Connecting {
                            step: format!("Маршрут {mode}, настройка WinTUN..."),
                        },
                    );
                }
            }
            EngineEvent::RouteFallback { mode, reason } => {
                if mode.eq_ignore_ascii_case("turn") {
                    fallback_to_turn.store(true, Ordering::SeqCst);
                }
                if let Ok(mut r) = route_hint.lock() {
                    *r = mode.clone();
                }
                self.push_log(
                    app,
                    "warn",
                    "engine",
                    format!("Переключение маршрута на {mode}: {reason}"),
                );
                if let Some(ts) = self.current_connected_at() {
                    self.set_connection_state(
                        app,
                        ConnectionState::Connected {
                            route_mode: mode,
                            connected_at_ms: ts,
                        },
                    );
                }
            }
            EngineEvent::CredsState {
                status,
                sets,
                min_expires_at_ms,
                saved_at_ms,
                source,
                error_text,
            } => {
                if status.eq_ignore_ascii_case("ok") {
                    let cs = CredsStatus {
                        sets,
                        min_expires_at_ms,
                        saved_at_ms,
                        source,
                        refreshing: false,
                        last_error: None,
                    };
                    self.set_creds(app, cs, true);
                } else if let Some(err) = error_text {
                    let mut cs = self.creds.lock().map(|c| c.clone()).unwrap_or_default();
                    cs.refreshing = false;
                    cs.last_error = Some(err.clone());
                    self.set_creds(app, cs, false);
                    self.push_log(app, "warn", "creds", err);
                }
            }
            EngineEvent::Stats(stats) => {
                self.set_stats(app, stats);
                if conn_mode == "socks" && self.current_connected_at().is_none() {
                    let route_mode = route_hint
                        .lock()
                        .map(|r| r.clone())
                        .unwrap_or_else(|_| "direct".to_string());
                    self.set_connection_state(
                        app,
                        ConnectionState::Connected {
                            route_mode,
                            connected_at_ms: now_ms(),
                        },
                    );
                }
            }
            EngineEvent::TunnelSetupFailed(msg) => {
                let full = format!("Ошибка настройки туннеля: {msg}");
                self.push_log(app, "error", "engine", &full);
                self.set_connection_state(app, ConnectionState::Failed { message: full });
            }
            EngineEvent::ElevationRequired => {
                let msg = "Требуются права администратора (UAC) для режима WinTUN".to_string();
                self.push_log(app, "error", "engine", &msg);
                self.set_connection_state(app, ConnectionState::Failed { message: msg });
            }
            EngineEvent::WintunMissing(path) => {
                let msg = format!("Не найден wintun.dll ({path})");
                self.push_log(app, "error", "engine", &msg);
                self.set_connection_state(app, ConnectionState::Failed { message: msg });
            }
            EngineEvent::Failure(msg) => {
                self.push_log(app, "error", "engine", &msg);
                self.set_connection_state(app, ConnectionState::Failed { message: msg });
            }
            EngineEvent::RoutesCleanupFailed(msg) => {
                self.push_log(
                    app,
                    "warn",
                    "engine",
                    format!("Не удалось очистить маршруты: {msg}"),
                );
            }
            EngineEvent::PingResult(_) | EngineEvent::PingError(_) => {}
            EngineEvent::LogLine { text, level } => {
                self.push_log(app, level, "engine", text);
            }
        }
    }

    fn current_connected_at(&self) -> Option<i64> {
        self.connection_state.lock().ok().and_then(|s| match *s {
            ConnectionState::Connected {
                connected_at_ms, ..
            } => Some(connected_at_ms),
            _ => None,
        })
    }

    /// Gracefully stops the running engine (`STOP\n` -> wait up to 4s -> kill).
    pub async fn disconnect(&self, app: &AppHandle) {
        let proc_opt = {
            let mut guard = self.running.lock().await;
            guard.take()
        };

        if let Some(proc) = proc_opt {
            self.push_log(app, "info", "app", "Остановка движка (STOP)...");
            // 1. Send STOP\n to stdin and close it
            {
                let mut stdin_guard = proc.stdin.lock().await;
                if let Some(mut stdin) = stdin_guard.take() {
                    let _ = stdin.write_all(b"STOP\n").await;
                    let _ = stdin.flush().await;
                    let _ = stdin.shutdown().await;
                }
            }
            // 2. Signal supervisor to wait up to 4s then kill
            {
                let mut tx_guard = proc.stop_tx.lock().await;
                if let Some(tx) = tx_guard.take() {
                    let _ = tx.send(());
                }
            }
            // 3. Wait for exit confirmation
            let mut rx = proc.exited_rx.clone();
            let _ = tokio::time::timeout(
                Duration::from_secs(GRACEFUL_STOP_TIMEOUT_SECS + 1),
                rx.wait_for(|&done| done),
            )
            .await;
        }

        self.set_stats(app, TunnelStats::default());
        self.set_connection_state(app, ConnectionState::Idle);
    }

    /// One-shot server ping (`-ping-only`, never passes `-vk` or `-mode`).
    pub async fn ping_server(&self, app: &AppHandle, server_id: &str) -> Result<PingResultDto, String> {
        let server = self
            .servers
            .lock()
            .map_err(|_| "Ошибка доступа к серверам".to_string())?
            .iter()
            .find(|s| s.id == server_id)
            .cloned()
            .ok_or_else(|| "Сервер не найден".to_string())?;

        let engine_path = self
            .resolve_engine_path(app)
            .ok_or_else(|| "Не найден turnplus-engine.exe".to_string())?;

        let settings = self
            .settings
            .lock()
            .map(|s| s.clone().normalized())
            .unwrap_or_default();
        let cache_path = self.storage.creds_cache_path();

        let args = build_ping_args(&server, &settings, &self.device_id, &cache_path);
        let mut cmd = build_hidden_command(&engine_path);
        cmd.args(&args)
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = cmd
            .spawn()
            .map_err(|e| format!("Не удалось запустить пинг: {e}"))?;

        let output = match tokio::time::timeout(Duration::from_secs(15), child.wait_with_output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                let err_msg = format!("Ошибка пинга: {e}");
                self.update_server_ping(&server.id, None, Some(err_msg.clone()));
                let dto = PingResultDto {
                    server_id: server.id,
                    latency_ms: None,
                    error: Some(err_msg),
                };
                let _ = app.emit(EVENT_SERVER_PING_UPDATED, &dto);
                return Ok(dto);
            }
            Err(_) => {
                let err_msg = "Таймаут проверки (15 с)".to_string();
                self.update_server_ping(&server.id, None, Some(err_msg.clone()));
                let dto = PingResultDto {
                    server_id: server.id,
                    latency_ms: None,
                    error: Some(err_msg),
                };
                let _ = app.emit(EVENT_SERVER_PING_UPDATED, &dto);
                return Ok(dto);
            }
        };

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let mut latency: Option<u64> = None;
        let mut error: Option<String> = None;

        for line in combined.lines() {
            match parse_engine_line(line) {
                Some(EngineEvent::PingResult(ms)) => {
                    latency = Some(ms);
                    error = None;
                    break;
                }
                Some(EngineEvent::PingError(msg)) => {
                    error = Some(msg);
                }
                _ => {}
            }
        }

        if latency.is_none() && error.is_none() {
            error = Some(format!(
                "Нет ответа от сервера (код {:?})",
                output.status.code()
            ));
        }

        self.update_server_ping(&server.id, latency, error.clone());
        let dto = PingResultDto {
            server_id: server.id,
            latency_ms: latency,
            error,
        };
        let _ = app.emit(EVENT_SERVER_PING_UPDATED, &dto);
        Ok(dto)
    }

    fn update_server_ping(&self, server_id: &str, latency_ms: Option<u64>, error: Option<String>) {
        if let Ok(mut servers) = self.servers.lock() {
            if let Some(s) = servers.iter_mut().find(|s| s.id == server_id) {
                s.latency_ms = latency_ms;
                s.last_error = error;
            }
            let _ = self.storage.save_servers(&servers);
        }
    }

    /// Runs comprehensive diagnostics across elevation, engine, local TURN creds, and selected server.
    pub async fn run_diagnostics(
        &self,
        app: &AppHandle,
        server_id: Option<String>,
    ) -> Result<DiagReport, String> {
        let total_start = Instant::now();
        let mut checks: Vec<DiagCheck> = Vec::new();
        let mut diag_summary: Option<String> = None;

        let settings = self
            .settings
            .lock()
            .map(|s| s.clone().normalized())
            .unwrap_or_default();

        // 1. Elevation check
        {
            let step_start = Instant::now();
            emit_diag_progress(
                app,
                "elevation",
                "Права администратора",
                "running",
                "Проверка прав процесса...",
                0,
            );
            let elevated = crate::elevation::is_elevated();
            let (status, detail) = if elevated {
                (
                    "ok".to_string(),
                    "Запущено с правами администратора (WinTUN доступен)".to_string(),
                )
            } else if settings.connection_mode == "wintun" {
                (
                    "warn".to_string(),
                    "Нет прав администратора — для режима WinTUN потребуется перезапуск с правами администратора".to_string(),
                )
            } else {
                (
                    "warn".to_string(),
                    "Запущено без прав администратора (режим SOCKS5 работает без прав)".to_string(),
                )
            };
            let check = DiagCheck {
                id: "elevation".to_string(),
                title: "Права администратора".to_string(),
                status,
                detail,
                duration_ms: step_start.elapsed().as_millis() as u64,
            };
            let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
            checks.push(check);
        }

        // 2. Engine + version + wintun.dll check
        let engine_path = {
            let step_start = Instant::now();
            emit_diag_progress(
                app,
                "engine",
                "Движок и WinTUN",
                "running",
                "Поиск turnplus-engine.exe и wintun.dll...",
                0,
            );
            let resolved = self.resolve_engine_path(app);
            let check = match &resolved {
                None => DiagCheck {
                    id: "engine".to_string(),
                    title: "Движок и WinTUN".to_string(),
                    status: "fail".to_string(),
                    detail: "Не найден turnplus-engine.exe".to_string(),
                    duration_ms: step_start.elapsed().as_millis() as u64,
                },
                Some(ep) => {
                    let existing_ver = self
                        .engine_version
                        .lock()
                        .map(|v| v.clone())
                        .unwrap_or_default();
                    let ver = if existing_ver.is_empty() {
                        self.probe_engine_version(app).await
                    } else {
                        existing_ver
                    };
                    let wintun_ok = ep
                        .parent()
                        .map(|dir| dir.join("wintun.dll").is_file())
                        .unwrap_or(false);
                    let ver_label = if ver.is_empty() {
                        "версия неизвестна".to_string()
                    } else {
                        format!("v{ver}")
                    };
                    let (status, detail) = if wintun_ok {
                        (
                            "ok".to_string(),
                            format!("turnplus-engine.exe ({ver_label}), wintun.dll найден"),
                        )
                    } else if settings.connection_mode == "wintun" {
                        (
                            "fail".to_string(),
                            format!("turnplus-engine.exe ({ver_label}), отсутствует wintun.dll рядом с движком"),
                        )
                    } else {
                        (
                            "warn".to_string(),
                            format!("turnplus-engine.exe ({ver_label}), отсутствует wintun.dll (WinTUN недоступен)"),
                        )
                    };
                    DiagCheck {
                        id: "engine".to_string(),
                        title: "Движок и WinTUN".to_string(),
                        status,
                        detail,
                        duration_ms: step_start.elapsed().as_millis() as u64,
                    }
                }
            };
            let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
            checks.push(check);
            resolved
        };

        // 3. Local TURN credentials check
        let cache_path = self.storage.creds_cache_path();
        {
            let step_start = Instant::now();
            emit_diag_progress(
                app,
                "creds",
                "Локальные TURN-креды",
                "running",
                "Проверка кэша TURN-кредов...",
                0,
            );
            let check = if !self.storage.creds_cache_exists() {
                DiagCheck {
                    id: "creds".to_string(),
                    title: "Локальные TURN-креды".to_string(),
                    status: "warn".to_string(),
                    detail: "Кэш кредов пуст — нажмите Обновить".to_string(),
                    duration_ms: step_start.elapsed().as_millis() as u64,
                }
            } else if let Some(ref ep) = engine_path {
                let args = vec![
                    "-check-creds".to_string(),
                    "-device-id".to_string(),
                    normalized_device_id(&self.device_id),
                    "-go-dns".to_string(),
                    settings.go_dns.clone(),
                    "-vk-creds-cache".to_string(),
                    cache_path.to_string_lossy().into_owned(),
                    "-turn-transport".to_string(),
                    settings.turn_transport.clone(),
                ];
                let mut cmd = build_hidden_command(ep);
                cmd.args(&args)
                    .kill_on_drop(true)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                let (status, detail) = match cmd.spawn() {
                    Err(e) => (
                        "fail".to_string(),
                        format!("Не удалось запустить проверку кредов: {e}"),
                    ),
                    Ok(child) => match tokio::time::timeout(
                        Duration::from_secs(15),
                        child.wait_with_output(),
                    )
                    .await
                    {
                        Err(_) => (
                            "fail".to_string(),
                            "Таймаут проверки TURN-кредов (15 с)".to_string(),
                        ),
                        Ok(Err(e)) => (
                            "fail".to_string(),
                            format!("Ошибка выполнения -check-creds: {e}"),
                        ),
                        Ok(Ok(out)) => {
                            let combined = format!(
                                "{}\n{}",
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                            parse_creds_check_output(&combined, out.status.code())
                        }
                    },
                };

                DiagCheck {
                    id: "creds".to_string(),
                    title: "Локальные TURN-креды".to_string(),
                    status,
                    detail,
                    duration_ms: step_start.elapsed().as_millis() as u64,
                }
            } else {
                DiagCheck {
                    id: "creds".to_string(),
                    title: "Локальные TURN-креды".to_string(),
                    status: "fail".to_string(),
                    detail: "Кэш найден, но отсутствует turnplus-engine.exe".to_string(),
                    duration_ms: step_start.elapsed().as_millis() as u64,
                }
            };
            let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
            checks.push(check);
        }

        // 4. Selected server check (-diag)
        let target_id = server_id.or_else(|| settings.selected_server_id.clone());
        if let Some(sid) = target_id {
            let server_opt = self
                .servers
                .lock()
                .ok()
                .and_then(|list| list.iter().find(|s| s.id == sid).cloned());

            if let Some(server) = server_opt {
                if settings.bs_mode != BsMode::On {
                    let bs_start = Instant::now();
                    emit_diag_progress(
                        app,
                        "bs_mode",
                        "Режим белых списков",
                        "running",
                        "Проверка выбранного режима маршрутизации...",
                        0,
                    );
                    let bs_detail = match settings.bs_mode {
                        BsMode::Auto => "Режим Авто: проверяется прямой маршрут с откатом на TURN",
                        BsMode::Off => "Режим Выкл: прямое подключение без TURN",
                        BsMode::On => "Режим Вкл: принудительно через TURN",
                    };
                    let bs_check = DiagCheck {
                        id: "bs_mode".to_string(),
                        title: "Режим белых списков".to_string(),
                        status: "ok".to_string(),
                        detail: bs_detail.to_string(),
                        duration_ms: bs_start.elapsed().as_millis() as u64,
                    };
                    let _ = app.emit(EVENT_DIAG_PROGRESS, &bs_check);
                    checks.push(bs_check);
                }

                let srv_start = Instant::now();
                let srv_title = format!("Сервер: {}", server.name);
                emit_diag_progress(
                    app,
                    "server",
                    &srv_title,
                    "running",
                    &format!("Диагностика канала до {}...", server.name),
                    0,
                );

                if let Some(ref ep) = engine_path {
                    let args = build_diag_args(&server, &settings, &self.device_id, &cache_path);
                    let mut cmd = build_hidden_command(ep);
                    cmd.args(&args)
                        .kill_on_drop(true)
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());

                    match cmd.spawn() {
                        Err(e) => {
                            let check = DiagCheck {
                                id: "server".to_string(),
                                title: srv_title,
                                status: "fail".to_string(),
                                detail: format!("Не удалось запустить диагностику: {e}"),
                                duration_ms: srv_start.elapsed().as_millis() as u64,
                            };
                            let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
                            checks.push(check);
                        }
                        Ok(child) => match tokio::time::timeout(
                            Duration::from_secs(25),
                            child.wait_with_output(),
                        )
                        .await
                        {
                            Err(_) => {
                                let check = DiagCheck {
                                    id: "server".to_string(),
                                    title: srv_title,
                                    status: "fail".to_string(),
                                    detail: "Таймаут диагностики сервера (25 с)".to_string(),
                                    duration_ms: srv_start.elapsed().as_millis() as u64,
                                };
                                let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
                                checks.push(check);
                            }
                            Ok(Err(e)) => {
                                let check = DiagCheck {
                                    id: "server".to_string(),
                                    title: srv_title,
                                    status: "fail".to_string(),
                                    detail: format!("Ошибка выполнения -diag: {e}"),
                                    duration_ms: srv_start.elapsed().as_millis() as u64,
                                };
                                let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
                                checks.push(check);
                            }
                            Ok(Ok(out)) => {
                                let elapsed = srv_start.elapsed().as_millis() as u64;
                                let combined = format!(
                                    "{}\n{}",
                                    String::from_utf8_lossy(&out.stdout),
                                    String::from_utf8_lossy(&out.stderr)
                                );
                                let parsed = parse_diag_output(&combined, elapsed);
                                if let Some(s) = parsed.summary {
                                    diag_summary = Some(s);
                                }

                                if !parsed.checks.is_empty() {
                                    let agg_status = if parsed
                                        .checks
                                        .iter()
                                        .any(|c| c.status == "fail")
                                    {
                                        "fail"
                                    } else if parsed.checks.iter().any(|c| c.status == "warn") {
                                        "warn"
                                    } else {
                                        "ok"
                                    };
                                    let agg_detail = diag_summary.clone().unwrap_or_else(|| {
                                        format!("Выполнено проверок: {}", parsed.checks.len())
                                    });
                                    let srv_check = DiagCheck {
                                        id: "server".to_string(),
                                        title: srv_title,
                                        status: agg_status.to_string(),
                                        detail: agg_detail,
                                        duration_ms: elapsed,
                                    };
                                    let _ = app.emit(EVENT_DIAG_PROGRESS, &srv_check);
                                    checks.push(srv_check);

                                    for sub in parsed.checks {
                                        let _ = app.emit(EVENT_DIAG_PROGRESS, &sub);
                                        checks.push(sub);
                                    }
                                } else {
                                    let (status, detail) = fallback_diag_status(
                                        &combined,
                                        parsed.direct_scan.as_deref(),
                                        parsed.creds_unavailable.as_deref(),
                                        diag_summary.as_deref(),
                                        out.status.success(),
                                        out.status.code(),
                                    );
                                    let srv_check = DiagCheck {
                                        id: "server".to_string(),
                                        title: srv_title,
                                        status,
                                        detail,
                                        duration_ms: elapsed,
                                    };
                                    let _ = app.emit(EVENT_DIAG_PROGRESS, &srv_check);
                                    checks.push(srv_check);
                                }
                            }
                        },
                    }
                } else {
                    let check = DiagCheck {
                        id: "server".to_string(),
                        title: srv_title,
                        status: "fail".to_string(),
                        detail: "Не найден turnplus-engine.exe".to_string(),
                        duration_ms: srv_start.elapsed().as_millis() as u64,
                    };
                    let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
                    checks.push(check);
                }
            } else {
                let step_start = Instant::now();
                emit_diag_progress(
                    app,
                    "server",
                    "Сервер",
                    "running",
                    "Поиск выбранного сервера...",
                    0,
                );
                let check = DiagCheck {
                    id: "server".to_string(),
                    title: "Сервер".to_string(),
                    status: "fail".to_string(),
                    detail: format!("Выбранный сервер ({sid}) не найден"),
                    duration_ms: step_start.elapsed().as_millis() as u64,
                };
                let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
                checks.push(check);
            }
        } else {
            let step_start = Instant::now();
            emit_diag_progress(
                app,
                "server",
                "Сервер",
                "running",
                "Проверка выбранного сервера...",
                0,
            );
            let check = DiagCheck {
                id: "server".to_string(),
                title: "Сервер".to_string(),
                status: "warn".to_string(),
                detail: "Сервер не выбран — диагностика канала пропущена".to_string(),
                duration_ms: step_start.elapsed().as_millis() as u64,
            };
            let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
            checks.push(check);
        }

        let passed = checks.iter().filter(|c| c.status == "ok").count();
        let warnings = checks.iter().filter(|c| c.status == "warn").count();
        let failed = checks.iter().filter(|c| c.status == "fail").count();
        let total_ms = total_start.elapsed().as_millis() as u64;

        let summary = diag_summary.unwrap_or_else(|| {
            if failed == 0 && warnings == 0 {
                "Все проверки пройдены успешно".to_string()
            } else if failed == 0 {
                format!("Проверок: {}, предупреждений: {warnings}", checks.len())
            } else {
                format!("Обнаружены проблемы: ошибок — {failed}, предупреждений — {warnings}")
            }
        });

        Ok(DiagReport {
            checks,
            summary,
            passed,
            warnings,
            failed,
            total_ms,
        })
    }
}

// ---------------------------------------------------------------------------
// Command-line builders (NEVER passes -vk!)
// ---------------------------------------------------------------------------

fn build_hidden_command(engine_path: &Path) -> Command {
    let mut cmd = Command::new(engine_path);
    if let Some(dir) = engine_path.parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn build_connect_args(
    server: &WdttServer,
    settings: &AppSettings,
    device_id: &str,
    creds_cache_path: &Path,
) -> Vec<String> {
    let mut args = Vec::with_capacity(32);

    let diag_ports = build_diag_ports(server);
    let peer = effective_peer(server);
    let workers = if settings.workers > 0 {
        settings.workers.clamp(1, 27)
    } else {
        server.workers_per_hash.clamp(1, 27)
    };
    let listen_port = if server.listen_port > 0 {
        server.listen_port
    } else {
        DEFAULT_LISTEN_PORT
    };

    args.push("-peer".to_string());
    args.push(peer);

    args.push("-n".to_string());
    args.push(workers.to_string());

    args.push("-listen".to_string());
    args.push(format!("127.0.0.1:{listen_port}"));

    // IMPORTANT: Never pass -vk! Always use autonomous creds cache.
    args.push("-vk-creds-cache".to_string());
    args.push(creds_cache_path.to_string_lossy().into_owned());

    args.push("-device-id".to_string());
    args.push(if device_id.trim().is_empty() {
        "unknown".to_string()
    } else {
        device_id.trim().to_string()
    });

    args.push("-password".to_string());
    args.push(server.password.clone());

    args.push("-go-dns".to_string());
    args.push(settings.go_dns.clone());

    args.push("-obfs".to_string());
    args.push(settings.obfs_mode.clone());

    args.push("-turn-transport".to_string());
    args.push(settings.turn_transport.clone());

    args.push("-diag-ports".to_string());
    args.push(diag_ports);

    if server.no_dtls {
        args.push("-notls".to_string());
    }

    // Whitelist bypass mode ("Белые списки")
    match settings.bs_mode {
        BsMode::Auto => args.push("-bs-auto".to_string()),
        BsMode::Off => args.push("-direct-only".to_string()),
        BsMode::On => {
            // Forced TURN: neither -bs-auto nor -direct-only
        }
    }

    // Connection mode
    if settings.connection_mode == "socks" {
        args.push("-mode".to_string());
        args.push("socks".to_string());
        args.push("-socks".to_string());
        args.push(format!("127.0.0.1:{}", settings.socks_port));
    } else {
        args.push("-mode".to_string());
        args.push("wintun".to_string());
        args.push("-wintun-name".to_string());
        args.push(WINTUN_ADAPTER_NAME.to_string());
        if settings.mtu > 0 {
            args.push("-wintun-mtu".to_string());
            args.push(settings.mtu.to_string());
        }
    }

    args
}

pub fn build_ping_args(
    server: &WdttServer,
    settings: &AppSettings,
    device_id: &str,
    creds_cache_path: &Path,
) -> Vec<String> {
    let mut args = vec![
        "-ping-only".to_string(),
        "-peer".to_string(),
        effective_peer(server),
        "-device-id".to_string(),
        if device_id.trim().is_empty() {
            "unknown".to_string()
        } else {
            device_id.trim().to_string()
        },
        "-password".to_string(),
        server.password.clone(),
        "-vk-creds-cache".to_string(),
        creds_cache_path.to_string_lossy().into_owned(),
        "-go-dns".to_string(),
        settings.go_dns.clone(),
        "-obfs".to_string(),
        settings.obfs_mode.clone(),
        "-turn-transport".to_string(),
        settings.turn_transport.clone(),
        "-diag-ports".to_string(),
        build_diag_ports(server),
    ];

    if server.no_dtls {
        args.push("-notls".to_string());
    }

    match settings.bs_mode {
        BsMode::Auto => args.push("-bs-auto".to_string()),
        BsMode::Off => args.push("-direct-only".to_string()),
        BsMode::On => {}
    }

    args
}

pub fn build_diag_args(
    server: &WdttServer,
    settings: &AppSettings,
    device_id: &str,
    creds_cache_path: &Path,
) -> Vec<String> {
    let mut args = vec![
        "-diag".to_string(),
        "-peer".to_string(),
        effective_peer(server),
        "-password".to_string(),
        server.password.clone(),
        "-device-id".to_string(),
        normalized_device_id(device_id),
        "-go-dns".to_string(),
        settings.go_dns.clone(),
        "-obfs".to_string(),
        settings.obfs_mode.clone(),
        "-turn-transport".to_string(),
        settings.turn_transport.clone(),
        "-vk-creds-cache".to_string(),
        creds_cache_path.to_string_lossy().into_owned(),
        "-diag-ports".to_string(),
        build_diag_ports(server),
    ];

    if server.no_dtls {
        args.push("-notls".to_string());
    }

    let dk = server.diag_key.trim();
    if !dk.is_empty() {
        args.push("-diag-key".to_string());
        args.push(dk.to_string());
    }

    args
}

fn normalized_device_id(device_id: &str) -> String {
    let trimmed = device_id.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

fn emit_diag_progress(
    app: &AppHandle,
    id: &str,
    title: &str,
    status: &str,
    detail: &str,
    duration_ms: u64,
) {
    let check = DiagCheck {
        id: id.to_string(),
        title: title.to_string(),
        status: status.to_string(),
        detail: detail.to_string(),
        duration_ms,
    };
    let _ = app.emit(EVENT_DIAG_PROGRESS, &check);
}

fn parse_creds_check_output(combined: &str, exit_code: Option<i32>) -> (String, String) {
    for line in combined.lines() {
        if let Some(payload) = payload_after(line.trim(), "CREDS_CHECK|") {
            let parts: Vec<&str> = payload.splitn(5, '|').collect();
            let raw_status = parts.first().copied().unwrap_or("").trim();
            let sets = parts
                .get(1)
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let turn_ms = parts
                .get(3)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(-1);
            let detail = parts.get(4).copied().unwrap_or("").trim();

            if raw_status.eq_ignore_ascii_case("ok") {
                let msg = if turn_ms >= 0 {
                    format!(
                        "Наборов: {sets}, TURN Allocate: {turn_ms} мс{}",
                        if detail.is_empty() {
                            String::new()
                        } else {
                            format!(" ({detail})")
                        }
                    )
                } else if detail.is_empty() {
                    format!("Наборов: {sets}, проверка успешна")
                } else {
                    format!("Наборов: {sets} ({detail})")
                };
                return ("ok".to_string(), msg);
            }
            if raw_status.eq_ignore_ascii_case("empty") {
                return (
                    "warn".to_string(),
                    if detail.is_empty() {
                        "Кэш кредов пуст — нажмите Обновить".to_string()
                    } else {
                        detail.to_string()
                    },
                );
            }
            let msg = if detail.is_empty() {
                format!("Ошибка проверки TURN-кредов (наборов: {sets})")
            } else {
                format!("Ошибка TURN-кредов (наборов: {sets}): {detail}")
            };
            return ("fail".to_string(), msg);
        }
    }

    let last_line = combined
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let detail = if last_line.is_empty() {
        format!("Проверка кредов завершилась с кодом {exit_code:?}")
    } else {
        last_line.to_string()
    };
    ("fail".to_string(), detail)
}

struct ParsedDiagOutput {
    checks: Vec<DiagCheck>,
    summary: Option<String>,
    direct_scan: Option<String>,
    creds_unavailable: Option<String>,
}

fn parse_diag_output(combined: &str, elapsed_ms: u64) -> ParsedDiagOutput {
    let mut checks = Vec::new();
    let mut summary: Option<String> = None;
    let mut direct_scan: Option<String> = None;
    let mut creds_unavailable: Option<String> = None;

    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(payload) = payload_after(trimmed, "DIRECT_SCAN|") {
            direct_scan = Some(payload.trim().to_string());
        }
        if let Some(payload) = payload_after(trimmed, "CREDS_UNAVAILABLE|") {
            creds_unavailable = Some(payload.trim().to_string());
        }

        let Some(after_diag) = payload_after(trimmed, "[ДИАГ]") else {
            continue;
        };
        let msg = after_diag.trim();
        if msg.is_empty() || msg.starts_with('═') || msg.starts_with('–') {
            continue;
        }

        if let Some(rest) = msg.strip_prefix("Итог:") {
            let s = rest.trim();
            if !s.is_empty() {
                summary = Some(s.to_string());
            }
            continue;
        }

        let (status, body) = if let Some(rest) = msg.strip_prefix('✓') {
            ("ok", rest.trim())
        } else if let Some(rest) = msg.strip_prefix('✗') {
            ("fail", rest.trim())
        } else if let Some(rest) = msg.strip_prefix('!') {
            ("warn", rest.trim())
        } else if msg.to_lowercase().contains("предупрежд") {
            ("warn", msg)
        } else {
            continue;
        };

        let (title, detail) = if let Some((t, d)) = body.split_once(':') {
            (t.trim().to_string(), d.trim().to_string())
        } else {
            ("Диагностика сервера".to_string(), body.to_string())
        };

        let idx = checks.len();
        checks.push(DiagCheck {
            id: format!("server_diag_{idx}"),
            title,
            status: status.to_string(),
            detail,
            duration_ms: elapsed_ms,
        });
    }

    ParsedDiagOutput {
        checks,
        summary,
        direct_scan,
        creds_unavailable,
    }
}

fn fallback_diag_status(
    combined: &str,
    direct_scan: Option<&str>,
    creds_unavailable: Option<&str>,
    summary: Option<&str>,
    success: bool,
    exit_code: Option<i32>,
) -> (String, String) {
    if let Some(scan) = direct_scan {
        let has_ok = scan.contains("ok(");
        let status = if has_ok { "ok" } else { "warn" };
        return (status.to_string(), format!("Прямое сканирование: {scan}"));
    }
    if let Some(creds_err) = creds_unavailable {
        return (
            "fail".to_string(),
            format!("Нет рабочих TURN-кредов: {creds_err}"),
        );
    }
    if success {
        return (
            "ok".to_string(),
            summary
                .unwrap_or("Диагностика сервера завершена успешно")
                .to_string(),
        );
    }
    let last_line = combined
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let detail = if last_line.is_empty() {
        format!("Диагностика завершилась с кодом {exit_code:?}")
    } else {
        format!("Код {exit_code:?}: {last_line}")
    };
    ("fail".to_string(), detail)
}

fn build_diag_ports(server: &WdttServer) -> String {
    let direct = if server.direct_port > 0 {
        server.direct_port
    } else {
        DEFAULT_DIRECT_PORT
    };
    let raw = if server.raw_port > 0 {
        server.raw_port
    } else {
        DEFAULT_RAW_PORT
    };
    format!("dtls={DEFAULT_DTLS_PORT},direct={direct},raw={raw}")
}

fn effective_peer(server: &WdttServer) -> String {
    let peer = server.peer.trim();
    if peer.is_empty() {
        return String::new();
    }
    if server.no_dtls {
        let direct = if server.direct_port > 0 {
            server.direct_port
        } else {
            DEFAULT_DIRECT_PORT
        };
        with_peer_port(peer, direct)
    } else {
        ensure_peer_port(peer, DEFAULT_DTLS_PORT)
    }
}

fn describe_args_masked(args: &[String]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for arg in args {
        if mask_next {
            out.push("***".to_string());
            mask_next = false;
            continue;
        }
        out.push(arg.clone());
        mask_next = matches!(
            arg.as_str(),
            "-password"
                | "-diag-key"
                | "-socks-pass"
                | "-vk-creds-token"
                | "-vk-creds-key"
                | "-vk-creds-cache-key"
        );
    }
    out.join(" ")
}

// ---------------------------------------------------------------------------
// Output protocol parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum EngineEvent {
    EngineVersion(String),
    RoutesApplied {
        if_name: String,
        mtu: u16,
    },
    RouteMode {
        mode: String,
        detail: String,
    },
    RouteFallback {
        mode: String,
        reason: String,
    },
    CredsState {
        status: String,
        sets: u32,
        min_expires_at_ms: i64,
        saved_at_ms: i64,
        source: String,
        error_text: Option<String>,
    },
    Stats(TunnelStats),
    PingResult(u64),
    PingError(String),
    TunnelSetupFailed(String),
    RoutesCleanupFailed(String),
    ElevationRequired,
    WintunMissing(String),
    Failure(String),
    LogLine {
        text: String,
        level: &'static str,
    },
}

pub fn parse_engine_line(line: &str) -> Option<EngineEvent> {
    let text = line.trim();
    if text.is_empty() {
        return None;
    }

    if let Some(stats) = parse_stats_line(text) {
        return Some(EngineEvent::Stats(stats));
    }

    if let Some(payload) = payload_after(text, "ENGINE_VERSION|") {
        return Some(EngineEvent::EngineVersion(payload.trim().to_string()));
    }
    if let Some(payload) = payload_after(text, "ROUTES_APPLIED|") {
        let (if_name, mtu) = parse_routes_applied(payload);
        return Some(EngineEvent::RoutesApplied { if_name, mtu });
    }
    if let Some(payload) = payload_after(text, "ROUTE_MODE|") {
        let (mode, detail) = parse_two_pipe_parts(payload);
        return Some(EngineEvent::RouteMode { mode, detail });
    }
    if let Some(payload) = payload_after(text, "ROUTE_FALLBACK|") {
        let (mode, reason) = parse_two_pipe_parts(payload);
        return Some(EngineEvent::RouteFallback { mode, reason });
    }
    if let Some(payload) = payload_after(text, "CREDS_STATE|") {
        return Some(parse_creds_state(payload));
    }
    if let Some(payload) = payload_after(text, "PING_RESULT|") {
        if let Ok(ms) = payload.trim().parse::<u64>() {
            return Some(EngineEvent::PingResult(ms));
        }
        return Some(EngineEvent::PingError(text.to_string()));
    }
    if let Some(payload) = payload_after(text, "PING_ERROR|") {
        return Some(EngineEvent::PingError(payload.trim().to_string()));
    }
    if let Some(payload) = payload_after(text, "ROUTES_CLEANUP_FAILED|") {
        return Some(EngineEvent::RoutesCleanupFailed(payload.trim().to_string()));
    }
    if let Some(payload) = payload_after(text, "TUNNEL_SETUP_FAILED|") {
        return Some(EngineEvent::TunnelSetupFailed(payload.trim().to_string()));
    }
    if let Some(payload) = payload_after(text, "WINTUN_MISSING|") {
        return Some(EngineEvent::WintunMissing(payload.trim().to_string()));
    }
    if text.contains("ELEVATION_REQUIRED") {
        return Some(EngineEvent::ElevationRequired);
    }
    if text.contains("FATAL_AUTH") {
        return Some(EngineEvent::Failure(text.to_string()));
    }
    if text.contains("Все звонки в пуле оказались нерабочими") {
        return Some(EngineEvent::Failure(
            "Не удалось получить рабочие TURN-креды. Нажмите «Обновить» в блоке кредов.".to_string(),
        ));
    }

    Some(EngineEvent::LogLine {
        level: level_of_line(text),
        text: text.to_string(),
    })
}

fn payload_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let idx = text.find(marker)?;
    Some(&text[idx + marker.len()..])
}

fn parse_two_pipe_parts(payload: &str) -> (String, String) {
    let mut parts = payload.splitn(2, '|');
    let first = parts.next().unwrap_or("").trim().to_string();
    let second = parts.next().unwrap_or("").trim().to_string();
    (first, second)
}

fn parse_routes_applied(payload: &str) -> (String, u16) {
    let parts: Vec<&str> = payload
        .split('|')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut if_name = String::new();
    let mut mtu: u16 = 0;

    for part in &parts {
        if let Some((k, v)) = part.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "if" | "ifname" | "name" | "adapter" => if_name = v.trim().to_string(),
                "mtu" => mtu = v.trim().parse::<u16>().unwrap_or(0),
                _ => {}
            }
        }
    }
    if if_name.is_empty() && !parts.is_empty() {
        if_name = parts[0].to_string();
    }
    if mtu == 0 && parts.len() > 1 {
        mtu = parts[1].parse::<u16>().unwrap_or(0);
    }
    (if_name, mtu)
}

fn parse_creds_state(payload: &str) -> EngineEvent {
    let parts: Vec<&str> = payload.split('|').map(str::trim).collect();
    let status = parts
        .first()
        .copied()
        .filter(|s| !s.is_empty())
        .unwrap_or("error")
        .to_string();

    if !status.eq_ignore_ascii_case("ok") {
        let err = parts
            .get(1..)
            .map(|slice| slice.join(" | ").trim().to_string())
            .filter(|s| !s.is_empty());
        return EngineEvent::CredsState {
            status,
            sets: 0,
            min_expires_at_ms: 0,
            saved_at_ms: 0,
            source: String::new(),
            error_text: err,
        };
    }

    let sets = parts
        .get(1)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let min_exp_sec = parts
        .get(2)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let saved_at_sec = parts
        .get(3)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let source = parts.get(4).copied().unwrap_or("").to_string();

    EngineEvent::CredsState {
        status,
        sets,
        min_expires_at_ms: if min_exp_sec > 0 { min_exp_sec * 1000 } else { 0 },
        saved_at_ms: if saved_at_sec > 0 { saved_at_sec * 1000 } else { 0 },
        source,
        error_text: None,
    }
}

fn parse_stats_line(text: &str) -> Option<TunnelStats> {
    let marker = "[СТАТИСТИКА]";
    let idx = text.find(marker)?;
    let summary = text[idx + marker.len()..].trim().to_string();

    static RE_ACTIVE: OnceLock<Regex> = OnceLock::new();
    static RE_DOWN: OnceLock<Regex> = OnceLock::new();
    static RE_UP: OnceLock<Regex> = OnceLock::new();

    let re_active = RE_ACTIVE.get_or_init(|| Regex::new(r"Активных:\s*(\d+)").unwrap());
    let re_down = RE_DOWN.get_or_init(|| Regex::new(r"↓\s*([0-9]+(?:[.,][0-9]+)?)").unwrap());
    let re_up = RE_UP.get_or_init(|| Regex::new(r"↑\s*([0-9]+(?:[.,][0-9]+)?)").unwrap());

    let active_workers = re_active
        .captures(&summary)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u32>().ok());
    let down_mb = re_down
        .captures(&summary)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().replace(',', ".").parse::<f64>().ok())
        .unwrap_or(0.0);
    let up_mb = re_up
        .captures(&summary)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().replace(',', ".").parse::<f64>().ok())
        .unwrap_or(0.0);

    Some(TunnelStats {
        active_workers,
        up_mb,
        down_mb,
        summary,
    })
}

pub fn level_of_line(text: &str) -> &'static str {
    let lower = text.to_lowercase();
    if ["ошибк", "fatal", "denied", "не удалось", "refused", "exception"]
        .iter()
        .any(|k| lower.contains(k))
    {
        return "error";
    }
    if ["timeout", "таймаут", "warning", "warn", "retry", "деград"]
        .iter()
        .any(|k| lower.contains(k))
    {
        return "warn";
    }
    "info"
}
