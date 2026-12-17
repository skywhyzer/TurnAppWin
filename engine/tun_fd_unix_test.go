//go:build !windows

package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// P1-2: отмена ctx не должна оставлять recvTunFD в вечном accept/read.
func TestRecvTunFDCanceledBeforeStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sock := filepath.Join(t.TempDir(), "tun.sock")
	start := time.Now()
	if _, err := recvTunFD(ctx, sock); err == nil {
		t.Fatal("ожидалась ошибка отмены")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("recvTunFD после отмены занял %v", elapsed)
	}
}

func TestRecvTunFDCancelUnblocksAccept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(t.TempDir(), "tun.sock")
	done := make(chan error, 1)
	go func() {
		_, err := recvTunFD(ctx, sock)
		done <- err
	}()

	// Даём процессу дойти до AcceptUnix, затем отменяем.
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ожидалась ошибка отмены вместо успешного fd")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recvTunFD завис в accept после отмены ctx")
	}
}
