package main

import (
	"context"
	"net"
	"testing"
	"time"
)

// P1-2: разбор адреса TURN отменяем по ctx (net.ResolveUDPAddr ходит в DNS без
// контекста и держал STOP до таймаута резолвера).
func TestResolveUDPAddrRespectsCanceledCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := resolveUDPAddr(ctx, "turn-host.invalid:3478"); err == nil {
		t.Fatal("ожидалась ошибка отмены резолва")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("отменённый резолв занял %v", elapsed)
	}
}

func TestResolveUDPAddrLiteralIP(t *testing.T) {
	addr, err := resolveUDPAddr(context.Background(), "127.0.0.1:3478")
	if err != nil {
		t.Fatalf("resolveUDPAddr: %v", err)
	}
	if addr.Port != 3478 || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("resolveUDPAddr = %+v", addr)
	}
	if _, err := resolveUDPAddr(context.Background(), "127.0.0.1"); err == nil {
		t.Fatal("адрес без порта должен отвергаться")
	}
}

// P1-2: tc.Allocate() прерывается отменой ctx (context.AfterFunc закрывает
// conn), а не ждёт пион-овский таймаут ~9.5 с.
func TestOpenTURNAllocationRespectsCanceledCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	creds := &Credentials{User: "u", Pass: "p", TurnURLs: []string{"turn:127.0.0.1:3478"}, CacheStreamID: 1}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}

	start := time.Now()
	_, err := openTURNAllocation(ctx, turnTarget{Addr: "127.0.0.1:3478", Transport: turnTransportUDP}, creds, peer, nil)
	if err == nil {
		t.Fatal("ожидалась ошибка отмены при Allocate")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Allocate не прервался по ctx: занял %v", elapsed)
	}
}
