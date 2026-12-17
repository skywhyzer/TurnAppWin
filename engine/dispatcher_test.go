package main

import (
	"context"
	"os"
	"testing"
	"time"
)

// P1-2: Shutdown обязан закрыть TUN-файл, иначе readLoop навечно висит в
// блокирующем Read и STOP в rawtun дедлочится.
func TestDispatcherShutdownClosesAttachedTUN(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := NewDispatcherPendingTUN(ctx, NewStats())
	d.AttachTUN(pr)

	done := make(chan struct{})
	go func() {
		d.Shutdown()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Dispatcher.Shutdown завис: readLoop не выходит из tunFile.Read (TUN не закрыт)")
	}

	_ = pw.Close()

	// Повторный Shutdown безопасен (nil-safe, однократный).
	d.Shutdown()
}

// Без AttachTUN Shutdown не должен падать (tunFile == nil).
func TestDispatcherShutdownWithoutTUN(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := NewDispatcherPendingTUN(ctx, NewStats())
	done := make(chan struct{})
	go func() {
		d.Shutdown()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown без TUN завис")
	}
}
