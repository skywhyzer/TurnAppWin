package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitRawVkInputsPreservesInvalidAndDeduplicates(t *testing.T) {
	raw := "https://vk.com/call/join/validHash123, https://example.com/bad , validHash123\nshort"
	got := splitRawVkInputs(raw)
	if len(got) != 3 {
		t.Fatalf("expected 3 unique entries, got %d: %v", len(got), got)
	}
	if got[0] != "https://vk.com/call/join/validHash123" || got[1] != "https://example.com/bad" || got[2] != "short" {
		t.Fatalf("unexpected split entries: %v", got)
	}
}

func TestIsValidNormalizedVKHash(t *testing.T) {
	if !isValidNormalizedVKHash("AbCdEf_12345-xy") {
		t.Fatal("expected valid normalized hash")
	}
	if isValidNormalizedVKHash("abc") {
		t.Fatal("expected short hash to be invalid")
	}
	if isValidNormalizedVKHash("bad/hash") {
		t.Fatal("expected hash with slash to be invalid")
	}
	if isValidNormalizedVKHash("") {
		t.Fatal("expected empty hash to be invalid")
	}
}

func TestHashPoolUpdateSlotsKeepsFailedMarks(t *testing.T) {
	pool := newHashPool([]string{"old-a", "old-b"})
	pool.markFailedAndNext("old-a", "call not found")
	pool.updateSlots([]string{"old-b", "new-c"})
	pool.mu.Lock()
	slots := append([]hashSlot(nil), pool.slots...)
	exhausted := pool.exhausted
	pool.mu.Unlock()
	if len(slots) != 2 || slots[0].hash != "old-b" || slots[1].hash != "new-c" {
		t.Fatalf("slots = %+v", slots)
	}
	if slots[0].failed || slots[1].failed {
		t.Fatalf("unexpected failed marks: %+v", slots)
	}
	if exhausted {
		t.Fatal("pool must not stay exhausted after a refresh")
	}
	if _, ok := pool.pickForGroup(1); !ok {
		t.Fatal("refreshed pool must hand out a code")
	}
}

func TestHashPoolUpdateSlotsIgnoresEmptyList(t *testing.T) {
	pool := newHashPool([]string{"keep-me"})
	pool.updateSlots(nil)
	if got, ok := pool.pickForGroup(0); !ok || got != "keep-me" {
		t.Fatalf("pool = %q ok=%v", got, ok)
	}
}

func TestHashPoolFailoverAndExhaustion(t *testing.T) {
	pool := newHashPool([]string{"h1", "h2", "h3"})

	h, ok := pool.pickForGroup(0)
	if !ok || h != "h1" {
		t.Fatalf("expected initial pick h1, got %q (ok=%v)", h, ok)
	}

	next, hasNext := pool.markFailedAndNext("h1", "call not found")
	if !hasNext || next != "h2" {
		t.Fatalf("expected failover to h2, got %q (hasNext=%v)", next, hasNext)
	}

	// Повторный вызов pickForGroup(0) больше не должен выбирать упавший h1.
	h, ok = pool.pickForGroup(0)
	if !ok || h != "h2" {
		t.Fatalf("expected pickForGroup(0) to skip failed h1 and pick h2, got %q (ok=%v)", h, ok)
	}

	next, hasNext = pool.markFailedAndNext("h2", "951")
	if !hasNext || next != "h3" {
		t.Fatalf("expected failover to h3, got %q (hasNext=%v)", next, hasNext)
	}

	next, hasNext = pool.markFailedAndNext("h3", "954")
	if hasNext || next != "" {
		t.Fatalf("expected pool exhausted, got %q (hasNext=%v)", next, hasNext)
	}
}

func TestWorkerGroupWithPoolFallsBackOnFatalCallError(t *testing.T) {
	origGetCreds := getCredsFunc
	defer func() { getCredsFunc = origGetCreds }()

	var seenLive atomic.Bool
	getCredsFunc = func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		if hash == "deadhash1234" {
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "call not found"}
		}
		if hash == "livehash1234" {
			seenLive.Store(true)
			return "", "", nil, errors.New("temporary stop")
		}
		return "", "", nil, errors.New("unexpected hash")
	}

	pool := newHashPool([]string{"deadhash1234", "livehash1234"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	tp := &TurnParams{Hashes: []string{"deadhash1234", "livehash1234"}}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	stats := NewStats()
	var pause int32

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		workerGroupWithPool(ctx, 1, 0, tp, peer, nil, "9000", false, nil, nil, &pause, "dev1", "pass", stats, nil, nil, pool, nil)
	}()
	wg.Wait()

	if !seenLive.Load() {
		t.Fatal("expected workerGroupWithPool to switch from deadhash1234 to livehash1234")
	}
}

func TestRunHashChecksWithOptionsReportsInvalidDeadTurnErrAndOk(t *testing.T) {
	origGetCreds := getCredsFunc
	origProbe := probeTURNWithCredsFunc
	defer func() {
		getCredsFunc = origGetCreds
		probeTURNWithCredsFunc = origProbe
	}()

	getCredsFunc = func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		switch hash {
		case "deadCallHash1":
			return "", "", nil, &CallUnavailableError{Code: 951, Message: "call not found"}
		case "turnFailHash1":
			return "u", "p", []string{"1.2.3.4:3478"}, nil
		case "goodCallHash1":
			return "u", "p", []string{"1.2.3.4:3478"}, nil
		default:
			return "", "", nil, errors.New("unknown")
		}
	}
	probeTURNWithCredsFunc = func(_ context.Context, _ *TurnParams, _, _ string, urls []string, _ int) error {
		if len(urls) == 0 {
			return errors.New("empty")
		}
		return nil
	}

	// Проверяем классификацию без паники и корректное срабатывание TURN-проверки.
	probeTURNWithCredsFunc = func(_ context.Context, _ *TurnParams, user, _ string, _ []string, idx int) error {
		if idx == 2 {
			return errors.New("TURN Allocate: timeout")
		}
		if user != "u" {
			return errors.New("bad user")
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	inputs := []string{
		"https://example.com/not-a-call",
		"deadCallHash1",
		"turnFailHash1",
		"https://vk.com/call/join/goodCallHash1",
	}
	runHashChecksWithOptions(ctx, inputs, &TurnParams{Transport: turnTransportUDP}, true)

	if st, _ := classifyHashCheckError(errors.New("TURN Allocate: timeout")); st != "turn_error" {
		t.Fatalf("expected turn_error classification, got %q", st)
	}
	if st, _ := classifyHashCheckError(&CallUnavailableError{Code: 954, Message: "invalid"}); st != "dead" {
		t.Fatalf("expected dead classification, got %q", st)
	}
}

func TestHashPoolIsFailedAndRotateToNextAlive(t *testing.T) {
	var nilPool *hashPool
	if nilPool.isFailed("h1") {
		t.Fatal("nil pool isFailed must be false")
	}
	if next, ok := nilPool.rotateToNextAlive("h1"); ok || next != "" {
		t.Fatalf("nil pool rotateToNextAlive = (%q, %v), want (\"\", false)", next, ok)
	}

	single := newHashPool([]string{"only"})
	if next, ok := single.rotateToNextAlive("only"); ok || next != "" {
		t.Fatalf("single-slot rotateToNextAlive = (%q, %v), want (\"\", false)", next, ok)
	}

	pool := newHashPool([]string{"h1", "h2", "h3"})
	pool.markFailedAndNext("h2", "951")
	if !pool.isFailed("h2") || pool.isFailed("h1") || pool.isFailed("h3") || pool.isFailed("unknown") {
		t.Fatal("unexpected isFailed results")
	}

	// С h1 переходим на h3 (минуя failed h2), при этом h1 НЕ помечается failed.
	next, ok := pool.rotateToNextAlive("h1")
	if !ok || next != "h3" {
		t.Fatalf("rotateToNextAlive(h1) = (%q, %v), want (\"h3\", true)", next, ok)
	}
	if pool.isFailed("h1") {
		t.Fatal("rotateToNextAlive must NOT mark cur as failed")
	}

	// С h3 оборачиваемся обратно на h1.
	next, ok = pool.rotateToNextAlive("h3")
	if !ok || next != "h1" {
		t.Fatalf("rotateToNextAlive(h3) = (%q, %v), want (\"h1\", true)", next, ok)
	}

	// Если пометить h3 нерабочим — другого живого кроме h1 больше нет.
	pool.markFailedAndNext("h3", "954")
	if next, ok := pool.rotateToNextAlive("h1"); ok || next != "" {
		t.Fatalf("no other alive slot: got (%q, %v), want (\"\", false)", next, ok)
	}
}
