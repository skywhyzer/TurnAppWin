//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
)

// recvTunFD на Windows — заглушка: rawtun (Android TUN fd через SCM_RIGHTS)
// есть только на Linux/Android. Файл существует, чтобы модуль собирался и
// тесты проходили на Windows-хосте; -mode rawtun вернёт эту ошибку.
func recvTunFD(_ context.Context, sockPath string) (*os.File, error) {
	return nil, fmt.Errorf("rawtun unsupported on windows (tun-fd-sock=%q)", sockPath)
}
