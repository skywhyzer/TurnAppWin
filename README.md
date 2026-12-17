# TURNPLUS Desktop (Windows)

Компактный Windows-клиент TURNPLUS на **Rust + Tauri v2** с нативным системным туннелем **WinTUN** (`wintun.dll`) и режимами обхода белых списков (`Авто`, `Вкл`, `Выкл`).

## Архитектура

- `src-tauri/` — бэкенд на Rust (Tauri v2): управление жизненным циклом движка, системный трей, хранение конфигураций, парсеры подписок и ссылок (`qwdtt://`, `wdtt://`, JSON, Base64), встроенный UAC-манифест `requireAdministrator`.
- `ui/` — лёгкий статический интерфейс (HTML + CSS + Vanilla JS) в тёмной палитре мобильной версии, адаптированной под компактное горизонтальное окно (`820×500`).
- `engine/` — Go-движок `turnplus-engine.exe` (`WinTUN`, `SOCKS5`, `Direct / BS Auto`, локальные автономные TURN-креды).

## Сборка из исходников

Требуются: Go 1.24+, Rust (`stable-x86_64-pc-windows-msvc`), Visual Studio 2022 Build Tools (MSVC).

```powershell
# 1. Сборка движка
cd engine
go test ./...
go build -ldflags="-s -w" -o ..\src-tauri\resources\engine\turnplus-engine.exe .

# 2. Сборка Tauri-приложения
cd ..\src-tauri
cargo build --release
```

Готовый бинарник собирается в `src-tauri\target\release\turnplus-desktop.exe`. Рядом с ним (или в `resources\engine\`) должны находиться `turnplus-engine.exe` и `wintun.dll`.
