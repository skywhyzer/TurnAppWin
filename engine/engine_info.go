package main

// version — версия движка. Проставляется при сборке:
//
//	go build -ldflags "-s -w -X main.version=0.4.0-desktop.1"
//
// Без -ldflags остаётся "dev", чтобы -version не врал про релиз.
var version = "dev"

// Машинные коды выхода Windows-режима системного туннеля. Коды 0/1/2 уже
// заняты штатными режимами, поэтому новые начинаются с 5.
const (
	// exitElevationRequired — для -mode wintun/-elevation-check нужны права
	// администратора (WinTUN не поднимается из обычного процесса).
	exitElevationRequired = 5
	// exitWintunMissing — рядом с движком нет wintun.dll.
	exitWintunMissing = 6
	// exitTunnelSetupFailed — не удалось поднять/настроить системный туннель
	// (адаптер, маршруты, DNS). Текст ошибки уходит в stdout после маркера
	// TUNNEL_SETUP_FAILED|.
	exitTunnelSetupFailed = 7
)

// engineVersionLine — машинный маркер версии для desktop-оболочки.
func engineVersionLine() string {
	return "ENGINE_VERSION|" + version
}

// sanitizeEngineMessage делает текст пригодным для однострочного машинного
// маркера: без переводов строк и без '|', который разделяет поля маркера.
func sanitizeEngineMessage(message string) string {
	return sanitizeHashCheckMessage(message)
}
