pub mod elevation;
pub mod engine;
pub mod models;
pub mod parsers;
pub mod storage;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use url::Url;
use uuid::Uuid;

use crate::engine::{AppState, EVENT_SERVER_PING_UPDATED};
use crate::models::{
    now_ms, AppSettings, AppSnapshot, CredsStatus, DiagReport, ImportResult, PingResultDto,
    Subscription, WdttServer,
};
use crate::parsers::{parse_import_content, resolve_profile_title, DEFAULT_SUBSCRIPTION_NAME};
use crate::storage::Storage;

const SUBSCRIPTION_USER_AGENT: &str = "TURNPLUS/0.1.0";
const SUBSCRIPTION_TIMEOUT_SECS: u64 = 20;
const SUBSCRIPTION_MAX_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Tauri IPC Commands
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_state(app: AppHandle, state: State<'_, Arc<AppState>>) -> AppSnapshot {
    let servers = state.servers.lock().map(|g| g.clone()).unwrap_or_default();
    let subscriptions = state
        .subscriptions
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let settings = state.settings.lock().map(|g| g.clone()).unwrap_or_default();
    let selected_server_id = settings
        .selected_server_id
        .clone()
        .filter(|id| servers.iter().any(|s| &s.id == id))
        .or_else(|| servers.first().map(|s| s.id.clone()));
    let connection_state = state
        .connection_state
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let stats = state.stats.lock().map(|g| g.clone()).unwrap_or_default();
    let creds = state.creds.lock().map(|g| g.clone()).unwrap_or_default();
    let logs = state
        .logs
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();
    let engine_version = state
        .engine_version
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let engine_found = state.resolve_engine_path(&app).is_some();

    AppSnapshot {
        is_elevated: elevation::is_elevated(),
        engine_version,
        engine_found,
        device_id: state.device_id.clone(),
        servers,
        selected_server_id,
        subscriptions,
        settings,
        connection_state,
        stats,
        creds,
        logs,
    }
}

#[tauri::command]
fn check_elevation() -> bool {
    elevation::is_elevated()
}

#[tauri::command]
async fn relaunch_as_admin(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.disconnect(&app).await;
    elevation::relaunch_as_admin()?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn connect(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    server_id: String,
) -> Result<(), String> {
    let arc = state.inner().clone();
    arc.connect(&app, &server_id).await
}

#[tauri::command]
async fn disconnect(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.disconnect(&app).await;
    Ok(())
}

#[tauri::command]
fn select_server(
    state: State<'_, Arc<AppState>>,
    server_id: Option<String>,
) -> Result<(), String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Ошибка доступа к настройкам".to_string())?;
    settings.selected_server_id = server_id;
    state.storage.save_settings(&settings)
}

#[tauri::command]
fn update_settings(
    state: State<'_, Arc<AppState>>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let normalized = settings.normalized();
    {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "Ошибка доступа к настройкам".to_string())?;
        *guard = normalized.clone();
        state.storage.save_settings(&guard)?;
    }
    Ok(normalized)
}

#[tauri::command]
async fn refresh_creds(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<CredsStatus, String> {
    state.refresh_creds(&app).await
}

#[tauri::command]
fn import_text(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    content: String,
) -> Result<ImportResult, String> {
    let parsed = parse_import_content(&content)?;
    let (added, updated) = merge_servers(&state, parsed.servers, None)?;
    let total = added + updated;
    state.push_log(
        &app,
        "info",
        "subscription",
        format!("Импортировано серверов: {total} (новых: {added}, обновлено: {updated})"),
    );
    Ok(ImportResult {
        added,
        updated,
        total,
        subscription: None,
    })
}

#[tauri::command]
fn delete_server(state: State<'_, Arc<AppState>>, server_id: String) -> Result<(), String> {
    let mut servers = state
        .servers
        .lock()
        .map_err(|_| "Ошибка доступа к серверам".to_string())?;
    servers.retain(|s| s.id != server_id);
    state.storage.save_servers(&servers)?;

    if let Ok(mut settings) = state.settings.lock() {
        if settings.selected_server_id.as_deref() == Some(server_id.as_str()) {
            settings.selected_server_id = servers.first().map(|s| s.id.clone());
            let _ = state.storage.save_settings(&settings);
        }
    }
    Ok(())
}

#[tauri::command]
async fn ping_server(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    server_id: String,
) -> Result<PingResultDto, String> {
    state.ping_server(&app, &server_id).await
}

#[tauri::command]
async fn ping_all_servers(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<PingResultDto>, String> {
    let ids: Vec<String> = state
        .servers
        .lock()
        .map(|g| g.iter().map(|s| s.id.clone()).collect())
        .unwrap_or_default();

    let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let state_arc = state.inner().clone();
    let mut handles = Vec::with_capacity(ids.len());

    for id in ids {
        let sem = semaphore.clone();
        let st = state_arc.clone();
        let app_handle = app.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            match st.ping_server(&app_handle, &id).await {
                Ok(dto) => dto,
                Err(err) => {
                    let dto = PingResultDto {
                        server_id: id,
                        latency_ms: None,
                        error: Some(err),
                    };
                    let _ = app_handle.emit(EVENT_SERVER_PING_UPDATED, &dto);
                    dto
                }
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(dto) = handle.await {
            results.push(dto);
        }
    }
    Ok(results)
}

#[tauri::command]
async fn run_diagnostics(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    server_id: Option<String>,
) -> Result<DiagReport, String> {
    state.run_diagnostics(&app, server_id).await
}

#[tauri::command]
async fn add_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    url: String,
    name: Option<String>,
) -> Result<ImportResult, String> {
    let target_url = url.trim().to_string();
    let parsed_url = validate_subscription_url(&target_url)?;

    // Reuse existing subscription if same URL is already added
    let existing_id = state
        .subscriptions
        .lock()
        .ok()
        .and_then(|subs| {
            subs.iter()
                .find(|s| s.url.eq_ignore_ascii_case(&target_url))
                .map(|s| s.id.clone())
        });
    let sub_id = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());

    let fetched = fetch_subscription_http(&target_url).await?;
    let parsed = parse_import_content(&fetched.body)?;

    let resolved_name = name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            if !fetched.profile_title.is_empty() {
                Some(fetched.profile_title.clone())
            } else {
                None
            }
        })
        .or_else(|| {
            if !parsed.name.is_empty() && parsed.name != DEFAULT_SUBSCRIPTION_NAME {
                Some(parsed.name.clone())
            } else {
                None
            }
        })
        .or_else(|| parsed_url.host_str().map(|h| h.to_string()))
        .unwrap_or_else(|| "Подписка".to_string());

    let (added, updated) = merge_servers(&state, parsed.servers, Some(sub_id.clone()))?;
    let total = added + updated;

    let sub = Subscription {
        id: sub_id.clone(),
        name: resolved_name,
        url: target_url,
        last_updated_ms: now_ms(),
        server_count: total,
        last_error: None,
    };

    {
        let mut subs = state
            .subscriptions
            .lock()
            .map_err(|_| "Ошибка доступа к подпискам".to_string())?;
        if let Some(slot) = subs.iter_mut().find(|s| s.id == sub.id) {
            *slot = sub.clone();
        } else {
            subs.push(sub.clone());
        }
        state.storage.save_subscriptions(&subs)?;
    }

    state.push_log(
        &app,
        "info",
        "subscription",
        format!("Подписка «{}» загружена: {} серверов", sub.name, total),
    );

    Ok(ImportResult {
        added,
        updated,
        total,
        subscription: Some(sub),
    })
}

#[tauri::command]
async fn refresh_subscription(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    subscription_id: String,
) -> Result<ImportResult, String> {
    refresh_subscription_inner(&app, state.inner(), &subscription_id).await
}

#[tauri::command]
async fn refresh_all_subscriptions(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ImportResult>, String> {
    let ids: Vec<String> = state
        .subscriptions
        .lock()
        .map(|g| g.iter().map(|s| s.id.clone()).collect())
        .unwrap_or_default();

    let mut out = Vec::new();
    for id in ids {
        if let Ok(res) = refresh_subscription_inner(&app, state.inner(), &id).await {
            out.push(res);
        }
    }
    Ok(out)
}

async fn refresh_subscription_inner(
    app: &AppHandle,
    state: &AppState,
    subscription_id: &str,
) -> Result<ImportResult, String> {
    let existing = state
        .subscriptions
        .lock()
        .map_err(|_| "Ошибка доступа к подпискам".to_string())?
        .iter()
        .find(|s| s.id == subscription_id)
        .cloned()
        .ok_or_else(|| "Подписка не найдена".to_string())?;

    match fetch_subscription_http(&existing.url).await {
        Ok(fetched) => match parse_import_content(&fetched.body) {
            Ok(parsed) => {
                let (added, updated) =
                    merge_servers(state, parsed.servers, Some(existing.id.clone()))?;
                let total = added + updated;

                let new_name = if !fetched.profile_title.is_empty() {
                    fetched.profile_title
                } else {
                    existing.name.clone()
                };

                let updated_sub = Subscription {
                    id: existing.id.clone(),
                    name: new_name,
                    url: existing.url.clone(),
                    last_updated_ms: now_ms(),
                    server_count: total,
                    last_error: None,
                };

                {
                    let mut subs = state
                        .subscriptions
                        .lock()
                        .map_err(|_| "Ошибка доступа к подпискам".to_string())?;
                    if let Some(slot) = subs.iter_mut().find(|s| s.id == updated_sub.id) {
                        *slot = updated_sub.clone();
                    }
                    state.storage.save_subscriptions(&subs)?;
                }

                state.push_log(
                    app,
                    "info",
                    "subscription",
                    format!(
                        "Подписка «{}» обновлена ({} серверов)",
                        updated_sub.name, total
                    ),
                );

                Ok(ImportResult {
                    added,
                    updated,
                    total,
                    subscription: Some(updated_sub),
                })
            }
            Err(err) => {
                record_subscription_error(state, &existing.id, &err);
                state.push_log(app, "error", "subscription", &err);
                Err(err)
            }
        },
        Err(err) => {
            record_subscription_error(state, &existing.id, &err);
            state.push_log(app, "error", "subscription", &err);
            Err(err)
        }
    }
}

#[tauri::command]
fn delete_subscription(
    state: State<'_, Arc<AppState>>,
    subscription_id: String,
) -> Result<(), String> {
    {
        let mut subs = state
            .subscriptions
            .lock()
            .map_err(|_| "Ошибка доступа к подпискам".to_string())?;
        subs.retain(|s| s.id != subscription_id);
        state.storage.save_subscriptions(&subs)?;
    }
    {
        let mut servers = state
            .servers
            .lock()
            .map_err(|_| "Ошибка доступа к серверам".to_string())?;
        servers.retain(|s| s.subscription_id.as_deref() != Some(subscription_id.as_str()));
        state.storage.save_servers(&servers)?;
    }
    Ok(())
}

#[tauri::command]
fn clear_logs(state: State<'_, Arc<AppState>>) -> Result<(), String> {
    if let Ok(mut logs) = state.logs.lock() {
        logs.clear();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subscription HTTP + merge helpers
// ---------------------------------------------------------------------------

struct FetchedSubscription {
    body: String,
    profile_title: String,
}

fn validate_subscription_url(raw: &str) -> Result<Url, String> {
    if raw.is_empty() {
        return Err("Пустой адрес подписки".to_string());
    }
    let url = Url::parse(raw).map_err(|_| "Некорректный адрес подписки".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Поддерживаются только адреса http:// и https://".to_string());
    }
    if url.host_str().unwrap_or("").is_empty() {
        return Err("В адресе подписки не указан сервер".to_string());
    }
    Ok(url)
}

async fn fetch_subscription_http(url: &str) -> Result<FetchedSubscription, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS))
        .user_agent(SUBSCRIPTION_USER_AGENT)
        .build()
        .map_err(|e| format!("Ошибка инициализации HTTP-клиента: {e}"))?;

    let resp = client
        .get(url)
        .header("Accept", "*/*")
        .send()
        .await
        .map_err(|e| format!("Не удалось загрузить подписку: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Сервер подписки вернул HTTP {}", status.as_u16()));
    }

    let header_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Не удалось прочитать ответ подписки: {e}"))?;

    if bytes.len() > SUBSCRIPTION_MAX_BYTES {
        return Err("Ответ подписки слишком большой (лимит 4 МБ)".to_string());
    }

    let body = String::from_utf8_lossy(&bytes).into_owned();
    if body.trim().is_empty() {
        return Err("Сервер вернул пустой ответ".to_string());
    }

    let profile_title = resolve_profile_title(header_title.as_deref(), &body);
    Ok(FetchedSubscription {
        body,
        profile_title,
    })
}

fn merge_servers(
    state: &AppState,
    incoming: Vec<WdttServer>,
    subscription_id: Option<String>,
) -> Result<(usize, usize), String> {
    let mut servers = state
        .servers
        .lock()
        .map_err(|_| "Ошибка доступа к серверам".to_string())?;

    let existing_by_id: HashMap<String, (Option<u64>, Option<String>)> = servers
        .iter()
        .map(|s| (s.id.clone(), (s.latency_ms, s.last_error.clone())))
        .collect();

    let mut added = 0usize;
    let mut updated = 0usize;

    if let Some(ref sub_id) = subscription_id {
        // Remove old servers from this subscription before re-inserting refreshed set
        servers.retain(|s| s.subscription_id.as_deref() != Some(sub_id.as_str()));
    }

    for mut srv in incoming {
        srv.subscription_id = subscription_id.clone().or(srv.subscription_id);
        if let Some((lat, err)) = existing_by_id.get(&srv.id) {
            srv.latency_ms = *lat;
            srv.last_error = err.clone();
            updated += 1;
        } else {
            added += 1;
        }

        if let Some(pos) = servers.iter().position(|s| s.id == srv.id) {
            servers[pos] = srv;
        } else {
            servers.push(srv);
        }
    }

    state.storage.save_servers(&servers)?;

    // Auto-select first server if none is selected
    if let Ok(mut settings) = state.settings.lock() {
        let valid_selection = settings
            .selected_server_id
            .as_ref()
            .map(|id| servers.iter().any(|s| &s.id == id))
            .unwrap_or(false);
        if !valid_selection {
            settings.selected_server_id = servers.first().map(|s| s.id.clone());
            let _ = state.storage.save_settings(&settings);
        }
    }

    Ok((added, updated))
}

fn record_subscription_error(state: &AppState, sub_id: &str, err: &str) {
    if let Ok(mut subs) = state.subscriptions.lock() {
        if let Some(s) = subs.iter_mut().find(|s| s.id == sub_id) {
            s.last_error = Some(err.to_string());
        }
        let _ = state.storage.save_subscriptions(&subs);
    }
}

// ---------------------------------------------------------------------------
// System Tray & App Bootstrap
// ---------------------------------------------------------------------------

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "Показать окно", true, None::<&str>)?;
    let toggle_item =
        MenuItem::with_id(app, "toggle", "Подключить / Отключить", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &toggle_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("turnplus-tray")
        .menu(&menu)
        .tooltip("TURNPLUS")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => show_main_window(app),
            "toggle" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app_handle.state::<Arc<AppState>>();
                    if state.is_connected_or_connecting() {
                        state.disconnect(&app_handle).await;
                    } else {
                        let target_id = {
                            let selected = state
                                .settings
                                .lock()
                                .ok()
                                .and_then(|s| s.selected_server_id.clone());
                            selected.or_else(|| {
                                state
                                    .servers
                                    .lock()
                                    .ok()
                                    .and_then(|v| v.first().map(|s| s.id.clone()))
                            })
                        };
                        if let Some(id) = target_id {
                            let arc = state.inner().clone();
                            let _ = arc.connect(&app_handle, &id).await;
                        } else {
                            show_main_window(&app_handle);
                        }
                    }
                });
            }
            "quit" => {
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let state = app_handle.state::<Arc<AppState>>();
                    state.disconnect(&app_handle).await;
                    app_handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)?;
    Ok(())
}

#[cfg(windows)]
fn apply_dark_titlebar(win: &tauri::WebviewWindow) {
    use core::ffi::c_void;
    use std::mem::size_of;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;

    let Ok(raw_hwnd) = win.hwnd() else {
        return;
    };
    let hwnd = raw_hwnd.0 as HWND;

    let dark_mode: i32 = 1;
    let border_color: u32 = 0x0042281Eu32; // #1E2842 in BGR COLORREF
    let caption_color: u32 = 0x0020100Bu32; // #0B1020 in BGR COLORREF
    let text_color: u32 = 0x00F2EAE6u32; // #E6EAF2 in BGR COLORREF

    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            20u32, // DWMWA_USE_IMMERSIVE_DARK_MODE
            &dark_mode as *const i32 as *const c_void,
            size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            34u32, // DWMWA_BORDER_COLOR
            &border_color as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            35u32, // DWMWA_CAPTION_COLOR
            &caption_color as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            36u32, // DWMWA_TEXT_COLOR
            &text_color as *const u32 as *const c_void,
            size_of::<u32>() as u32,
        );
    }
}

fn report_startup_error(msg: &str) {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let dir = std::path::PathBuf::from(appdata).join("TurnplusWin");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("startup_error.log"), msg.as_bytes());
    }
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

        let title: Vec<u16> = OsStr::new("TURNPLUS — Ошибка запуска")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let body: Vec<u16> = OsStr::new(msg)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MessageBoxW(std::ptr::null_mut(), body.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_guard() -> Option<isize> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    let mutex_name: Vec<u16> = OsStr::new("Local\\TURNPLUS_Desktop_SingleInstance_v1")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let handle: HANDLE = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
        if handle.is_null() {
            return Some(0);
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let title: Vec<u16> = OsStr::new("TURNPLUS")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
            CloseHandle(handle);
            return None;
        }
        Some(handle as isize)
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let _single_instance_guard = match acquire_single_instance_guard() {
        Some(h) => h,
        None => return,
    };

    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = format!("PANIC at {loc}: {info}");
        report_startup_error(&msg);
    }));

    let storage = match Storage::new() {
        Ok(s) => s,
        Err(e) => {
            report_startup_error(&format!("Не удалось инициализировать папку данных TURNPLUS:\n{e}"));
            return;
        }
    };

    let shared_state = Arc::new(AppState::new(storage));

    let build_res = tauri::Builder::default()
        .manage(shared_state)
        .setup(|app| {
            if let Err(err) = setup_tray(app) {
                let handle = app.handle();
                let state = handle.state::<Arc<AppState>>();
                state.push_log(
                    handle,
                    "warn",
                    "app",
                    format!("Не удалось инициализировать значок трея: {err}"),
                );
            }

            if let Some(win) = app.get_webview_window("main") {
                #[cfg(windows)]
                apply_dark_titlebar(&win);
                let _ = win.show();
                let _ = win.set_focus();
            }

            // Probe engine version in the background
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<Arc<AppState>>();
                let ver = state.probe_engine_version(&handle).await;
                if !ver.is_empty() {
                    state.push_log(
                        &handle,
                        "info",
                        "app",
                        format!("Обнаружен turnplus-engine {ver}"),
                    );
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app_handle = window.app_handle().clone();
                let state = app_handle.state::<Arc<AppState>>();
                let minimize_to_tray = state
                    .settings
                    .lock()
                    .map(|s| s.minimize_to_tray)
                    .unwrap_or(true);

                api.prevent_close();
                if minimize_to_tray {
                    let _ = window.hide();
                } else {
                    tauri::async_runtime::spawn(async move {
                        let st = app_handle.state::<Arc<AppState>>();
                        st.disconnect(&app_handle).await;
                        app_handle.exit(0);
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            check_elevation,
            relaunch_as_admin,
            connect,
            disconnect,
            select_server,
            update_settings,
            refresh_creds,
            import_text,
            delete_server,
            ping_server,
            ping_all_servers,
            run_diagnostics,
            add_subscription,
            refresh_subscription,
            refresh_all_subscriptions,
            delete_subscription,
            clear_logs,
        ])
        .build(tauri::generate_context!());

    let app = match build_res {
        Ok(app) => app,
        Err(e) => {
            report_startup_error(&format!("Ошибка инициализации окна TURNPLUS:\n{e}"));
            return;
        }
    };

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<Arc<AppState>>();
            if state.is_connected_or_connecting() {
                tauri::async_runtime::block_on(state.disconnect(app_handle));
            }
        }
    });
}
