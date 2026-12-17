//go:build !windows

package main

import (
	"context"
	"fmt"
	"runtime"
)

// Режим системного туннеля (-mode wintun) есть только на Windows: WinTUN —
// это windows-драйвер, а wintun.dll поставляется рядом с exe. Файл-заглушка
// нужен, чтобы Android/Linux-сборка (libwdtt.so) не сломалась.

// wintunElevated на не-Windows всегда false: повышать нечего.
func wintunElevated() (bool, error) {
	return false, nil
}

// wintunPreflightMessage сообщает, что режим недоступен на этой ОС.
func wintunPreflightMessage() (int, string) {
	return exitTunnelSetupFailed, fmt.Sprintf(
		"TUNNEL_SETUP_FAILED|wintun поддерживается только на Windows (сейчас %s)", runtime.GOOS)
}

// runWintunTunnel — заглушка: до неё не дойдёт, preflight завершает процесс.
func runWintunTunnel(_ context.Context, _ string, _ wintunOptions) error {
	return fmt.Errorf("wintun: режим системного туннеля доступен только на Windows")
}
