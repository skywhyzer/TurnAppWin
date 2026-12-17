package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTurnHealthCooldownAndMarkOK(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { return now }
	h := newTurnHealthWithClock(clock)

	udp := turnTarget{Addr: "1.2.3.4:3478", Transport: turnTransportUDP}
	if h.isCooling(udp) {
		t.Fatal("fresh target must not be cooling")
	}

	h.markFailed(udp, errors.New("dial timeout"))
	if !h.isCooling(udp) {
		t.Fatal("target must be cooling right after markFailed")
	}
	if got := h.udpFailStreak(udp.Addr); got != 1 {
		t.Fatalf("udp fail streak = %d, want 1", got)
	}

	// Транспорт различается: «мёртвый UDP» не охлаждает TCP на том же адресе.
	tcp := turnTarget{Addr: udp.Addr, Transport: turnTransportTCP}
	if h.isCooling(tcp) {
		t.Fatal("TCP target on the same addr must not be cooling")
	}

	// TTL: через cooldown адрес снова живой.
	now = now.Add(turnHealthCooldown + time.Second)
	if h.isCooling(udp) {
		t.Fatal("target must leave cooldown after TTL")
	}

	// markOK снимает cooldown и сбрасывает серию UDP-отказов.
	h.markFailed(udp, errors.New("timeout"))
	h.markOK(udp)
	if h.isCooling(udp) {
		t.Fatal("markOK must clear cooldown")
	}
	if got := h.udpFailStreak(udp.Addr); got != 0 {
		t.Fatalf("markOK must reset udp streak, got %d", got)
	}
}

func TestTurnHealthOrderPrefersAlive(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	a := turnTarget{Addr: "1.1.1.1:3478", Transport: turnTransportUDP}
	b := turnTarget{Addr: "2.2.2.2:3478", Transport: turnTransportUDP}
	c := turnTarget{Addr: "3.3.3.3:3478", Transport: turnTransportUDP}

	h.markFailed(a, errors.New("timeout"))
	order := h.orderTargets([]turnTarget{a, b, c})
	if order[0] != b || order[1] != c || order[2] != a {
		t.Fatalf("alive targets must go first in rotation order, got %+v", order)
	}

	// Все остывают — возвращаются все (лучше попробовать, чем сдаться).
	h.markFailed(b, errors.New("timeout"))
	h.markFailed(c, errors.New("timeout"))
	order = h.orderTargets([]turnTarget{a, b, c})
	if len(order) != 3 {
		t.Fatalf("all-cooling order must keep all targets, got %+v", order)
	}
}

func TestTurnHealthSelectTurnTargetSkipsCooling(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	entries := []string{"1.1.1.1:3478", "2.2.2.2:3478"}
	tp := &TurnParams{}

	// Базовый кандидат (idx+attempt=0) — 1.1.1.1, он остывает => берём 2.2.2.2.
	h.markFailed(turnTarget{Addr: "1.1.1.1:3478", Transport: turnTransportUDP}, errors.New("timeout"))
	got, err := selectTurnTarget(tp, entries, 0, 0, h)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != "2.2.2.2:3478" {
		t.Fatalf("selectTurnTarget must skip cooling target, got %s", got.Addr)
	}

	// Когда остывают оба — возвращается базовый кандидат.
	h.markFailed(turnTarget{Addr: "2.2.2.2:3478", Transport: turnTransportUDP}, errors.New("timeout"))
	got, err = selectTurnTarget(tp, entries, 0, 0, h)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != "1.1.1.1:3478" {
		t.Fatalf("all cooling: base candidate expected, got %s", got.Addr)
	}
}

func TestTurnHealthUDPFallbackThreshold(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	udp := turnTarget{Addr: "1.2.3.4:3478", Transport: turnTransportUDP}
	tcp := turnTarget{Addr: udp.Addr, Transport: turnTransportTCP}

	h.markFailed(udp, errors.New("timeout"))
	if h.shouldFallbackToTCP(udp) {
		t.Fatal("one UDP failure is not enough for TCP fallback")
	}
	h.markFailed(udp, errors.New("timeout"))
	if !h.shouldFallbackToTCP(udp) {
		t.Fatal("two consecutive UDP failures must trigger TCP fallback")
	}
	if h.shouldFallbackToTCP(tcp) {
		t.Fatal("fallback is UDP-only")
	}
}

func TestMarkOKRequiresDataPath(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	udp := turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}

	h.markAllocFailed(udp, errors.New("alloc timeout"))
	if !h.isCooling(udp) {
		t.Fatal("alloc failure must set cooling")
	}
	if h.isDataCooling(udp) {
		t.Fatal("alloc failure alone must not set data cooling")
	}

	h.markDataFailed(udp, errors.New("no pong"))
	if !h.isDataCooling(udp) || !h.isCooling(udp) {
		t.Fatal("data failure must set data cooling")
	}
	if got := h.udpFailStreak(udp.Addr); got != 2 {
		t.Fatalf("udpFailStreak = %d, want 2", got)
	}

	// markAllocOK сбрасывает только alloc-cooldown, но не data-cooldown и не серию отказов.
	h.markAllocOK(udp)
	if !h.isDataCooling(udp) {
		t.Fatal("markAllocOK must NOT clear data cooling")
	}
	if !h.isCooling(udp) {
		t.Fatal("target with active data cooling must remain cooling after markAllocOK")
	}
	if got := h.udpFailStreak(udp.Addr); got != 2 {
		t.Fatalf("markAllocOK must NOT reset udpFailStreak, got %d", got)
	}

	// Только markDataOK полностью восстанавливает эндпоинт.
	h.markDataOK(udp)
	if h.isDataCooling(udp) || h.isCooling(udp) {
		t.Fatal("markDataOK must clear both alloc and data cooling")
	}
	if got := h.udpFailStreak(udp.Addr); got != 0 {
		t.Fatalf("markDataOK must reset udpFailStreak, got %d", got)
	}
}

func TestUDPFailStreakSurvivesAllocateOK(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	udp := turnTarget{Addr: "198.51.100.11:3478", Transport: turnTransportUDP}

	h.markAllocFailed(udp, errors.New("alloc timeout 1"))
	h.markAllocFailed(udp, errors.New("alloc timeout 2"))
	if got := h.udpFailStreak(udp.Addr); got != 2 {
		t.Fatalf("udpFailStreak = %d, want 2", got)
	}

	// Успешный Allocate снимает alloc-cooldown, но серия отказов остаётся до data-path.
	h.markAllocOK(udp)
	if h.isCooling(udp) {
		t.Fatal("markAllocOK must clear alloc cooling when no data cooling exists")
	}
	if got := h.udpFailStreak(udp.Addr); got != 2 {
		t.Fatalf("udpFailStreak must survive markAllocOK, got %d", got)
	}
	if alt, ok := h.shouldFallbackTransport(udp); !ok || alt != turnTransportTCP {
		t.Fatalf("shouldFallbackTransport = (%q, %v), want (%q, true)", alt, ok, turnTransportTCP)
	}

	h.markDataOK(udp)
	if got := h.udpFailStreak(udp.Addr); got != 0 {
		t.Fatalf("markDataOK must reset udpFailStreak, got %d", got)
	}
	if alt, ok := h.shouldFallbackTransport(udp); ok || alt != "" {
		t.Fatalf("shouldFallbackTransport after markDataOK = (%q, %v), want (\"\", false)", alt, ok)
	}
}

func TestSymmetricTCPToUDPFallback(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })
	tcp := turnTarget{Addr: "203.0.113.12:3478", Transport: turnTransportTCP}

	h.markAllocFailed(tcp, errors.New("tcp dial timeout 1"))
	if got := h.tcpFailStreak(tcp.Addr); got != 1 {
		t.Fatalf("tcpFailStreak = %d, want 1", got)
	}
	if alt, ok := h.shouldFallbackTransport(tcp); ok || alt != "" {
		t.Fatalf("one TCP fail must not trigger fallback, got (%q, %v)", alt, ok)
	}

	h.markAllocFailed(tcp, errors.New("tcp dial timeout 2"))
	if got := h.tcpFailStreak(tcp.Addr); got != 2 {
		t.Fatalf("tcpFailStreak = %d, want 2", got)
	}
	if alt, ok := h.shouldFallbackTransport(tcp); !ok || alt != turnTransportUDP {
		t.Fatalf("two TCP fails must trigger UDP fallback, got (%q, %v)", alt, ok)
	}
	if h.shouldFallbackToTCP(tcp) {
		t.Fatal("shouldFallbackToTCP must remain false for TCP target")
	}

	// markAllocOK не сбрасывает tcpFailStreak.
	h.markAllocOK(tcp)
	if got := h.tcpFailStreak(tcp.Addr); got != 2 {
		t.Fatalf("tcpFailStreak must survive markAllocOK, got %d", got)
	}

	h.markDataOK(tcp)
	if got := h.tcpFailStreak(tcp.Addr); got != 0 {
		t.Fatalf("markDataOK must reset tcpFailStreak, got %d", got)
	}
}

func TestTurnHealthResetAndPin(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })

	// Нормализация хоста и ограничение TTL.
	h.pinHost(" [2001:db8::1]:443 ", 0)
	if got := h.pinned(); got != "2001:db8::1" {
		t.Fatalf("pinned = %q, want 2001:db8::1", got)
	}
	now = now.Add(maxPinnedTurnTTL - time.Second)
	if got := h.pinned(); got != "2001:db8::1" {
		t.Fatalf("pinned before default maxPinnedTurnTTL = %q", got)
	}
	now = now.Add(2 * time.Second)
	if got := h.pinned(); got != "" {
		t.Fatalf("pinned after TTL = %q, want empty", got)
	}

	// TTL сверх maxPinnedTurnTTL режется сверху.
	h.pinHost("192.0.2.20:3478", 30*time.Minute)
	if got := h.pinned(); got != "192.0.2.20" {
		t.Fatalf("pinned = %q, want 192.0.2.20", got)
	}
	now = now.Add(maxPinnedTurnTTL + time.Second)
	if got := h.pinned(); got != "" {
		t.Fatalf("pinned past capped TTL = %q, want empty", got)
	}

	// Приоритет корзин orderTargets: pinned alive -> alive -> alloc-only -> data-cooling.
	a := turnTarget{Addr: "192.0.2.1:3478", Transport: turnTransportUDP}
	b := turnTarget{Addr: "192.0.2.2:3478", Transport: turnTransportUDP}
	c := turnTarget{Addr: "192.0.2.3:3478", Transport: turnTransportUDP}
	d := turnTarget{Addr: "192.0.2.4:3478", Transport: turnTransportUDP}
	h.markDataFailed(a, errors.New("data fail"))
	h.markAllocFailed(b, errors.New("alloc fail"))
	h.pinHost("192.0.2.4:3478", 2*time.Minute)

	ordered := h.orderTargets([]turnTarget{a, b, c, d})
	want := []turnTarget{d, c, b, a}
	for i := range want {
		if ordered[i] != want[i] {
			t.Fatalf("orderTargets[%d] = %+v, want %+v (full=%+v)", i, ordered[i], want[i], ordered)
		}
	}

	// Пустой host снимает pin.
	h.pinHost("", time.Minute)
	if got := h.pinned(); got != "" {
		t.Fatalf("pinHost(\"\") must clear pin, got %q", got)
	}

	// reset полностью очищает состояние.
	h.pinHost("192.0.2.4", time.Minute)
	h.markAllocFailed(c, errors.New("alloc"))
	h.markDataFailed(turnTarget{Addr: c.Addr, Transport: turnTransportTCP}, errors.New("tcp data"))
	h.reset()
	if h.pinned() != "" || h.isCooling(a) || h.isCooling(b) || h.isCooling(c) ||
		h.udpFailStreak(a.Addr) != 0 || h.tcpFailStreak(c.Addr) != 0 {
		t.Fatal("reset must clear all cooling, fail streaks, and pinned host")
	}
}

func TestAllDataCooling(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })

	var nilHealth *turnHealth
	a := turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}
	b := turnTarget{Addr: "192.0.2.11:3478", Transport: turnTransportUDP}
	if nilHealth.allDataCooling([]turnTarget{a}) {
		t.Fatal("nil health must return false")
	}
	if h.allDataCooling(nil) {
		t.Fatal("empty targets must return false")
	}

	h.markDataFailed(a, errors.New("data fail"))
	h.markAllocFailed(b, errors.New("alloc fail only"))
	if h.allDataCooling([]turnTarget{a, b}) {
		t.Fatal("alloc-only cooling target must not count as data cooling")
	}

	h.markDataFailed(b, errors.New("data fail"))
	if !h.allDataCooling([]turnTarget{a, b}) {
		t.Fatal("expected allDataCooling = true when all targets are data-cooling")
	}

	now = now.Add(turnHealthCooldown + time.Second)
	if h.allDataCooling([]turnTarget{a, b}) {
		t.Fatal("expected allDataCooling = false after cooldown expires")
	}
}

func TestTurnHealthSnapshot(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })

	udp := turnTarget{Addr: "192.0.2.20:3478", Transport: turnTransportUDP}
	tcp := turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportTCP}
	h.pinHost("192.0.2.10:3478", 2*time.Minute)
	h.markDataFailed(udp, errors.New("no pong"))
	h.markDataFailed(udp, errors.New("no pong 2"))
	h.markAllocFailed(tcp, errors.New("dial timeout"))

	now = now.Add(5 * time.Second)
	snap := h.snapshot()
	if snap.PinnedHost != "192.0.2.10" {
		t.Fatalf("PinnedHost = %q, want 192.0.2.10", snap.PinnedHost)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("Entries len = %d, want 2 (%+v)", len(snap.Entries), snap.Entries)
	}
	// Сортировка по (Addr, Transport): 192.0.2.10 идёт раньше 192.0.2.20.
	if snap.Entries[0].Addr != "192.0.2.10:3478" || snap.Entries[0].Transport != turnTransportTCP ||
		snap.Entries[0].AllocCoolingSec != 40 || snap.Entries[0].DataCoolingSec != 0 || snap.Entries[0].TCPFails != 1 {
		t.Fatalf("entry[0] = %+v", snap.Entries[0])
	}
	if snap.Entries[1].Addr != "192.0.2.20:3478" || snap.Entries[1].Transport != turnTransportUDP ||
		snap.Entries[1].DataCoolingSec != 40 || snap.Entries[1].AllocCoolingSec != 0 || snap.Entries[1].UDPFails != 2 {
		t.Fatalf("entry[1] = %+v", snap.Entries[1])
	}

	compact := snap.formatCompact()
	for _, wantSub := range []string{
		"pinned=192.0.2.10",
		"192.0.2.10:3478(tcp alloc=40s fails=1)",
		"192.0.2.20:3478(udp data=40s fails=2)",
	} {
		if !strings.Contains(compact, wantSub) {
			t.Fatalf("formatCompact() = %q, missing %q", compact, wantSub)
		}
	}
}

func TestOrderTargetsDiversifiesSubnets(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })

	// Одиночная цель возвращается без изменений.
	single := []turnTarget{{Addr: "192.0.2.1:3478", Transport: turnTransportUDP}}
	if got := h.orderTargets(single); len(got) != 1 || got[0] != single[0] {
		t.Fatalf("single target order = %+v, want %+v", got, single)
	}

	pinned := turnTarget{Addr: "203.0.113.99:3478", Transport: turnTransportUDP}
	a1 := turnTarget{Addr: "192.0.2.1:3478", Transport: turnTransportUDP}
	a2 := turnTarget{Addr: "192.0.2.2:3478", Transport: turnTransportUDP}
	b1 := turnTarget{Addr: "198.51.100.1:3478", Transport: turnTransportUDP}
	b2 := turnTarget{Addr: "198.51.100.2:3478", Transport: turnTransportUDP}

	al1 := turnTarget{Addr: "192.0.2.11:3478", Transport: turnTransportUDP}
	al2 := turnTarget{Addr: "192.0.2.12:3478", Transport: turnTransportUDP}
	al3 := turnTarget{Addr: "198.51.100.11:3478", Transport: turnTransportUDP}

	dc1 := turnTarget{Addr: "203.0.113.21:3478", Transport: turnTransportUDP}
	dc2 := turnTarget{Addr: "203.0.113.22:3478", Transport: turnTransportUDP}
	dc3 := turnTarget{Addr: "192.0.2.21:3478", Transport: turnTransportUDP}

	h.pinHost("203.0.113.99", 5*time.Minute)
	h.markAllocFailed(al1, errors.New("alloc1"))
	h.markAllocFailed(al2, errors.New("alloc2"))
	h.markAllocFailed(al3, errors.New("alloc3"))
	h.markDataFailed(dc1, errors.New("data1"))
	h.markDataFailed(dc2, errors.New("data2"))
	h.markDataFailed(dc3, errors.New("data3"))

	in := []turnTarget{dc1, dc2, dc3, al1, al2, al3, a1, a2, b1, b2, pinned}
	got := h.orderTargets(in)
	want := []turnTarget{
		pinned,         // pinned alive first
		a1, b1, a2, b2, // alive diversified by /24
		al1, al3, al2, // alloc-only diversified by /24
		dc1, dc3, dc2, // data-cooling diversified by /24
	}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("orderTargets[%d] = %+v, want %+v (full=%+v)", i, got[i], want[i], got)
		}
	}
}
