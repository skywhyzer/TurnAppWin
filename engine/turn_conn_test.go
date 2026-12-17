package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestOpenTURNWithFallbackUDPToTCP — T10.3: после серии UDP-отказов на одном
// адресе — ровно одна попытка TCP, глобальный tp.Transport не мутируется,
// успешный Allocate вызывает только markAllocOK (сбрасывает alloc-cooldown, но
// оставляет data-cooldown и udpFailStreak до markDataOK), UDP остаётся остывать.
func TestOpenTURNWithFallbackUDPToTCP(t *testing.T) {
	orig := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = orig }()

	now := time.Unix(1_000_000, 0)
	health := newTurnHealthWithClock(func() time.Time { return now })
	tp := &TurnParams{Transport: turnTransportUDP}
	target := turnTarget{Addr: "192.0.2.1:3478", Transport: turnTransportUDP}
	tcpTarget := turnTarget{Addr: target.Addr, Transport: turnTransportTCP}
	creds := &Credentials{}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	ctx := context.Background()

	// Предварительно помечаем TCP data-failed, чтобы убедиться, что markAllocOK
	// на успешном fallback не трогает data-cooldown.
	health.markDataFailed(tcpTarget, errors.New("stale tcp data"))

	var calls []turnTarget
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls = append(calls, tgt)
		return nil, errors.New("подключение TURN UDP: i/o timeout")
	}

	// Первый отказ: серия UDP = 1, fallback ещё не положен.
	if _, _, err := openTURNWithFallback(ctx, target, creds, peer, nil, health); err == nil {
		t.Fatal("expected the first UDP failure to be returned")
	}
	if len(calls) != 1 || calls[0].Transport != turnTransportUDP {
		t.Fatalf("first attempt must be UDP only, got %+v", calls)
	}
	if got := health.udpFailStreak(target.Addr); got != 1 {
		t.Fatalf("udp fail streak = %d, want 1", got)
	}

	// Второй отказ: серия UDP = 2 => одна попытка TCP, она успешна.
	calls = nil
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls = append(calls, tgt)
		if tgt.Transport == turnTransportTCP {
			return &turnAllocation{}, nil
		}
		return nil, errors.New("подключение TURN UDP: i/o timeout")
	}
	alloc, used, err := openTURNWithFallback(ctx, target, creds, peer, nil, health)
	if err != nil {
		t.Fatalf("fallback expected to succeed over TCP: %v", err)
	}
	if alloc == nil {
		t.Fatal("nil allocation after successful TCP fallback")
	}
	if used.Transport != turnTransportTCP {
		t.Fatalf("used transport = %s, want tcp", used.Transport)
	}
	if len(calls) != 2 || calls[0].Transport != turnTransportUDP || calls[1].Transport != turnTransportTCP {
		t.Fatalf("calls = %+v, want [udp tcp]", calls)
	}
	if tp.Transport != turnTransportUDP {
		t.Fatalf("global tp.Transport must not be mutated, got %s", tp.Transport)
	}
	if !health.isCooling(target) || health.isDataCooling(target) {
		t.Fatal("failed UDP endpoint must stay alloc-cooling only")
	}
	if !health.isDataCooling(tcpTarget) {
		t.Fatal("markAllocOK must preserve existing data-cooldown on TCP until markDataOK")
	}
	if got := health.udpFailStreak(target.Addr); got != 2 {
		t.Fatalf("udpFailStreak must remain 2 after markAllocOK, got %d", got)
	}

	// После успешного Allocate на самом UDP alloc-cooldown снимается, но
	// udpFailStreak остаётся 2 до вызова markDataOK.
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		return &turnAllocation{}, nil
	}
	if _, used2, err := openTURNWithFallback(ctx, target, creds, peer, nil, health); err != nil || used2.Transport != turnTransportUDP {
		t.Fatalf("direct UDP alloc = (%+v, %v), want udp nil", used2, err)
	}
	if health.isCooling(target) {
		t.Fatal("markAllocOK must clear alloc-cooldown on UDP when no data-cooldown exists")
	}
	if got := health.udpFailStreak(target.Addr); got != 2 {
		t.Fatalf("udpFailStreak must stay 2 after markAllocOK(udp), got %d", got)
	}

	// Подтверждение data-path сбрасывает и data-cooldown, и udpFailStreak.
	health.markDataOK(tcpTarget)
	if health.isDataCooling(tcpTarget) || health.isCooling(tcpTarget) {
		t.Fatal("markDataOK must clear data-cooldown on TCP")
	}
	health.markDataOK(target)
	if got := health.udpFailStreak(target.Addr); got != 0 {
		t.Fatalf("markDataOK(udp) must reset udpFailStreak, got %d", got)
	}
}

// TestOpenTURNWithFallbackTCPToUDP проверяет симметричный fallback TCP -> UDP
// после серии TCP-отказов.
func TestOpenTURNWithFallbackTCPToUDP(t *testing.T) {
	orig := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = orig }()

	now := time.Unix(1_000_000, 0)
	health := newTurnHealthWithClock(func() time.Time { return now })
	target := turnTarget{Addr: "198.51.100.1:3478", Transport: turnTransportTCP}
	udpTarget := turnTarget{Addr: target.Addr, Transport: turnTransportUDP}
	creds := &Credentials{}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	ctx := context.Background()

	var calls []turnTarget
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls = append(calls, tgt)
		return nil, errors.New("подключение TURN TCP: i/o timeout")
	}

	if _, _, err := openTURNWithFallback(ctx, target, creds, peer, nil, health); err == nil {
		t.Fatal("expected first TCP failure")
	}
	if len(calls) != 1 || calls[0].Transport != turnTransportTCP {
		t.Fatalf("first attempt must be TCP only, got %+v", calls)
	}
	if got := health.tcpFailStreak(target.Addr); got != 1 {
		t.Fatalf("tcpFailStreak = %d, want 1", got)
	}

	calls = nil
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls = append(calls, tgt)
		if tgt.Transport == turnTransportUDP {
			return &turnAllocation{}, nil
		}
		return nil, errors.New("подключение TURN TCP: i/o timeout")
	}

	alloc, used, err := openTURNWithFallback(ctx, target, creds, peer, nil, health)
	if err != nil {
		t.Fatalf("expected symmetric fallback to UDP: %v", err)
	}
	if alloc == nil || used.Transport != turnTransportUDP {
		t.Fatalf("used = %+v, alloc = %v, want UDP allocation", used, alloc)
	}
	if len(calls) != 2 || calls[0].Transport != turnTransportTCP || calls[1].Transport != turnTransportUDP {
		t.Fatalf("calls = %+v, want [tcp udp]", calls)
	}
	if !health.isCooling(target) {
		t.Fatal("failed TCP endpoint must remain cooling")
	}
	if health.isCooling(udpTarget) {
		t.Fatal("successful UDP fallback must clear its alloc cooldown")
	}
	if got := health.tcpFailStreak(target.Addr); got != 2 {
		t.Fatalf("tcpFailStreak = %d, want 2 until markDataOK", got)
	}
}

// TestOpenTURNWithFallbackNoFallbackOnQuota486 проверяет, что ошибка квоты
// (486 / quota) не охлаждает адрес, не увеличивает fail streak и не запускает fallback.
func TestOpenTURNWithFallbackNoFallbackOnQuota486(t *testing.T) {
	orig := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = orig }()

	now := time.Unix(1_000_000, 0)
	health := newTurnHealthWithClock(func() time.Time { return now })
	target := turnTarget{Addr: "203.0.113.1:3478", Transport: turnTransportUDP}
	creds := &Credentials{}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	ctx := context.Background()

	// Даже при накопленной серии отказов квота 486 не должна триггерить fallback.
	health.markAllocFailed(target, errors.New("timeout 1"))
	health.markAllocFailed(target, errors.New("timeout 2"))
	health.markAllocOK(target)

	for _, quotaErr := range []error{
		errors.New("TURN Allocate: Allocate error response (error 486: Allocation Quota Reached)"),
		errors.New("TURN Allocate: server Quota exceeded"),
	} {
		calls := 0
		openTURNAllocationFunc = func(_ context.Context, _ turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
			calls++
			return nil, quotaErr
		}
		if _, _, err := openTURNWithFallback(ctx, target, creds, peer, nil, health); err == nil {
			t.Fatalf("expected error for %v", quotaErr)
		}
		if calls != 1 {
			t.Fatalf("quota error %v must not trigger fallback, calls=%d", quotaErr, calls)
		}
		if health.isCooling(target) {
			t.Fatalf("quota error %v must not cool target", quotaErr)
		}
		if got := health.udpFailStreak(target.Addr); got != 2 {
			t.Fatalf("quota error %v must not increment udpFailStreak, got %d", quotaErr, got)
		}
	}
}

// TestOpenTURNWithFallbackNoFallbackOnFirstFailure дополнительно фиксирует,
// что fallback не дёргается без health (например, в диагностике).
func TestOpenTURNWithFallbackNoFallbackOnFirstFailure(t *testing.T) {
	orig := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = orig }()

	target := turnTarget{Addr: "192.0.2.2:3478", Transport: turnTransportUDP}
	calls := 0
	openTURNAllocationFunc = func(_ context.Context, _ turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls++
		return nil, errors.New("timeout")
	}
	if _, _, err := openTURNWithFallback(context.Background(), target, &Credentials{},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}, nil, nil); err == nil {
		t.Fatal("expected error")
	}
	if calls != 1 {
		t.Fatalf("nil health must not trigger TCP fallback, calls=%d", calls)
	}
}

// TestOpenTURNWithFallbackSwitchesDirectlyOnDataCooling проверяет, что при
// серии data-отказов по UDP (udpFails >= 2 + isDataCooling) openTURNWithFallback
// сразу переходит на TCP, не тратя лишний Allocate в нерабочий UDP-путь.
func TestOpenTURNWithFallbackSwitchesDirectlyOnDataCooling(t *testing.T) {
	orig := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = orig }()

	now := time.Unix(1_000_000, 0)
	health := newTurnHealthWithClock(func() time.Time { return now })
	udpTarget := turnTarget{Addr: "192.0.2.50:3478", Transport: turnTransportUDP}
	health.markDataFailed(udpTarget, errors.New("GETCONF timeout 1"))
	health.markDataFailed(udpTarget, errors.New("GETCONF timeout 2"))

	var calls []turnTarget
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		calls = append(calls, tgt)
		return &turnAllocation{}, nil
	}

	alloc, used, err := openTURNWithFallback(context.Background(), udpTarget, &Credentials{},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}, nil, health)
	if err != nil {
		t.Fatalf("expected direct switch to TCP to succeed: %v", err)
	}
	if alloc == nil || used.Transport != turnTransportTCP {
		t.Fatalf("used = %+v, want TCP", used)
	}
	if len(calls) != 1 || calls[0].Transport != turnTransportTCP {
		t.Fatalf("expected 1 direct TCP call without wasted UDP Allocate, got %+v", calls)
	}
}
