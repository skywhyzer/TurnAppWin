# TURNPLUS Desktop (Tauri v2) — IPC Contract

Frontend lives in `../ui` as static HTML/CSS/JS with `"withGlobalTauri": true` enabled in `tauri.conf.json`.
Invoke commands via:
```js
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
```

All JSON structs use `snake_case` field names.

---

## 1. Data Models

### `WdttServer`
```json
{
  "id": "uuid-v5",
  "name": "Германия #1",
  "peer": "1.2.3.4:56000",
  "workers_per_hash": 9,
  "listen_port": 9000,
  "password": "secret",
  "diag_key": "",
  "raw_port": 0,
  "direct_port": 0,
  "no_dtls": false,
  "subscription_id": "uuid-or-null",
  "latency_ms": 42,
  "last_error": null,
  "country_code": "DE"
}
```

### `Subscription`
```json
{
  "id": "uuid-v4",
  "name": "TURNPLUS",
  "url": "https://example.com/sub",
  "last_updated_ms": 1730000000000,
  "server_count": 5,
  "last_error": null
}
```

### `BsMode` ("Белые списки")
String enum: `"auto"` (`-bs-auto`) | `"on"` (forced TURN) | `"off"` (`-direct-only`).

### `AppSettings`
```json
{
  "connection_mode": "wintun",
  "bs_mode": "auto",
  "mtu": 1280,
  "obfs_mode": "video",
  "go_dns": "yandex",
  "turn_transport": "udp",
  "socks_port": 1080,
  "minimize_to_tray": true,
  "selected_server_id": "uuid-or-null"
}
```
Allowed values:
- `connection_mode`: `"wintun"` | `"socks"`
- `bs_mode`: `"auto"` | `"on"` | `"off"`
- `mtu`: `576..=9000` (default `1280`)
- `obfs_mode`: `"video"` | `"audio"`
- `go_dns`: `"yandex"` | `"system"` | `"cloudflare"`
- `turn_transport`: `"udp"` | `"tcp"`
- `socks_port`: `1..=65535` (default `1080`)
- `minimize_to_tray`: `boolean` (default `true`)

### `ConnectionState` (internally tagged by `"status"`)
- Idle: `{ "status": "idle" }`
- Connecting: `{ "status": "connecting", "step": "Обновление TURN-кредов..." }`
- Connected: `{ "status": "connected", "route_mode": "direct" | "turn", "connected_at_ms": 1730000000000 }`
- Failed: `{ "status": "failed", "message": "Причина ошибки" }`

### `TunnelStats`
```json
{
  "active_workers": 9,
  "up_mb": 1.25,
  "down_mb": 14.8,
  "summary": "Активных: 9 | Трафик: 16.05 МБ | ↓14.8 МБ / ↑1.25 МБ"
}
```

### `CredsStatus`
```json
{
  "sets": 1,
  "min_expires_at_ms": 1730030000000,
  "saved_at_ms": 1730000000000,
  "source": "fallback",
  "refreshing": false,
  "last_error": null
}
```

### `LogEntry`
```json
{
  "ts_ms": 1730000000000,
  "level": "info",
  "source": "engine",
  "message": "Туннель WinTUN поднят"
}
```

### `AppSnapshot`
```json
{
  "is_elevated": true,
  "engine_version": "0.4.0",
  "engine_found": true,
  "device_id": "uuid-v4",
  "servers": [],
  "selected_server_id": null,
  "subscriptions": [],
  "settings": { "...": "..." },
  "connection_state": { "status": "idle" },
  "stats": { "...": "..." },
  "creds": { "...": "..." },
  "logs": []
}
```

### `ImportResult`
```json
{
  "added": 3,
  "updated": 1,
  "total": 4,
  "subscription": null
}
```

### `PingResultDto`
```json
{
  "server_id": "uuid",
  "latency_ms": 38,
  "error": null
}
```

### `DiagCheck`
```json
{
  "id": "elevation",
  "title": "Права администратора",
  "status": "ok",
  "detail": "Запущено с правами администратора (WinTUN доступен)",
  "duration_ms": 1
}
```
Allowed `status` values: `"running"` | `"ok"` | `"warn"` | `"fail"`.

### `DiagReport`
```json
{
  "checks": [],
  "summary": "Все проверки пройдены успешно",
  "passed": 4,
  "warnings": 0,
  "failed": 0,
  "total_ms": 3420
}
```

---

## 2. Commands (`invoke(name, args)`)

| Command | Arguments (JS object keys — camelCase in Tauri v2!) | Return Type |
|---|---|---|
| `get_state` | `{}` | `AppSnapshot` |
| `check_elevation` | `{}` | `boolean` |
| `relaunch_as_admin` | `{}` | `void` |
| `connect` | `{ serverId: string }` | `void` |
| `disconnect` | `{}` | `void` |
| `select_server` | `{ serverId: string \| null }` | `void` |
| `update_settings` | `{ settings: AppSettings }` | `AppSettings` |
| `refresh_creds` | `{}` | `CredsStatus` |
| `import_text` | `{ content: string }` | `ImportResult` |
| `delete_server` | `{ serverId: string }` | `void` |
| `ping_server` | `{ serverId: string }` | `PingResultDto` |
| `ping_all_servers` | `{}` | `PingResultDto[]` |
| `run_diagnostics` | `{ serverId?: string \| null }` | `DiagReport` |
| `add_subscription` | `{ url: string, name?: string \| null }` | `ImportResult` |
| `refresh_subscription` | `{ subscriptionId: string }` | `ImportResult` |
| `refresh_all_subscriptions` | `{}` | `ImportResult[]` |
| `delete_subscription` | `{ subscriptionId: string }` | `void` |
| `clear_logs` | `{}` | `void` |

> Note: Tauri v2 automatically converts Rust `snake_case` command parameter names to `camelCase` on the JS side (e.g. `server_id` in Rust is passed as `{ serverId }` in JS; `subscription_id` as `{ subscriptionId }`). Inside struct payloads (`AppSettings`, `WdttServer`, etc.), field names remain `snake_case`.

---

## 3. Events (`listen(eventName, handler)`)

| Event Name | Payload Type | Description |
|---|---|---|
| `state-changed` | `ConnectionState` | Fired whenever tunnel state or active route (`direct`/`turn`) changes |
| `stats-updated` | `TunnelStats` | Fired on each `[СТАТИСТИКА]` line from `turnplus-engine.exe` |
| `log-added` | `LogEntry` | Fired when a new log line is appended |
| `creds-updated` | `CredsStatus` | Fired when TURN credentials refresh starts, succeeds, or fails |
| `server-ping-updated` | `PingResultDto` | Fired as soon as an individual server ping finishes (including during `ping_all_servers`) |
| `diag-progress` | `DiagCheck` | Fired during `run_diagnostics` when each check starts (`"running"`) and completes (`"ok"` / `"warn"` / `"fail"`) |
