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

func TestWorkerRetryDelay(t *testing.T) {
	cases := []struct {
		attempt int
		base    time.Duration
	}{
		{0, 500 * time.Millisecond},
		{1, 500 * time.Millisecond},
		{2, time.Second},
		{3, 2 * time.Second},
		{5, 8 * time.Second},
		{50, 8 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := workerRetryDelay(c.attempt)
			if d < c.base || d >= c.base+500*time.Millisecond {
				t.Fatalf("attempt %d: delay %v, want [%v, %v)", c.attempt, d, c.base, c.base+500*time.Millisecond)
			}
		}
	}
}

func TestQuotaRetryDelay(t *testing.T) {
	cases := []struct {
		streak int
		base   time.Duration
	}{
		{0, 2 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second},
		{20, 30 * time.Second},
	}
	for _, c := range cases {
		for i := 0; i < 20; i++ {
			d := quotaRetryDelay(c.streak)
			if d < c.base || d >= c.base+time.Second {
				t.Fatalf("streak %d: delay %v, want [%v, %v)", c.streak, d, c.base, c.base+time.Second)
			}
		}
	}
}

func TestWorkerGroupCascadeUnblocksWhenFirstGroupGetCredsFails(t *testing.T) {
	origGetCreds := getCredsFunc
	defer func() { getCredsFunc = origGetCreds }()

	var group2Entered atomic.Bool
	getCredsFunc = func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		if hash == "deadhash" {
			return "", "", nil, errors.New("call not found")
		}
		group2Entered.Store(true)
		return "", "", nil, errors.New("stop after entry")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	tp := &TurnParams{Hashes: []string{"deadhash", "livehash"}}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	stats := NewStats()
	var pause int32

	relay1To2 := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		WorkerGroup(ctx, 1, 0, tp, peer, nil, "9000", false, nil, nil, &pause, "dev1", "pass", stats, nil, relay1To2)
	}()
	go func() {
		defer wg.Done()
		WorkerGroup(ctx, 2, 1, tp, peer, nil, "9000", false, nil, nil, &pause, "dev1", "pass", stats, relay1To2, nil)
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("WorkerGroup cascade deadlocked after group 1 GetCreds failure")
	}
	if !group2Entered.Load() {
		t.Fatal("expected group 2 to execute after group 1 failed GetCreds")
	}
}

func TestWorkerStartDelayTwoWaveStagger(t *testing.T) {
	if d := workerStartDelay(0); d != 0 {
		t.Fatalf("worker 0 delay = %v, want 0", d)
	}
	for i := 0; i < 30; i++ {
		if d := workerStartDelay(1); d < 200*time.Millisecond || d >= 450*time.Millisecond {
			t.Fatalf("worker 1 delay = %v, want [200ms, 450ms)", d)
		}
		if d := workerStartDelay(2); d < 550*time.Millisecond || d >= 900*time.Millisecond {
			t.Fatalf("worker 2 delay = %v, want [550ms, 900ms)", d)
		}
		if d := workerStartDelay(3); d < 1500*time.Millisecond || d >= 3000*time.Millisecond {
			t.Fatalf("worker 3 delay = %v, want [1.5s, 3.0s)", d)
		}
		if d := workerStartDelay(8); d < 12500*time.Millisecond || d >= 14000*time.Millisecond {
			t.Fatalf("worker 8 delay = %v, want [12.5s, 14.0s)", d)
		}
	}
}

func TestNextBindingIntervalJitterBounds(t *testing.T) {
	for i := 0; i < 50; i++ {
		d := nextBindingInterval()
		if d < 8*time.Second || d >= 14*time.Second {
			t.Fatalf("nextBindingInterval = %v, want [8s, 14s)", d)
		}
	}
}

func TestConfigClaimGateSemantics(t *testing.T) {
	var gate configClaimGate
	if gate.isSent() {
		t.Fatal("fresh gate should not be marked sent")
	}
	if !gate.tryClaim() {
		t.Fatal("first tryClaim should succeed")
	}
	if gate.tryClaim() {
		t.Fatal("second concurrent tryClaim should fail while in flight")
	}
	// Failed GETCONF releases the claim for another ready worker.
	gate.finish(false)
	if gate.isSent() {
		t.Fatal("finish(false) must not mark gate as sent")
	}
	if !gate.tryClaim() {
		t.Fatal("tryClaim after finish(false) should succeed")
	}
	// Delivered GETCONF permanently marks sent.
	gate.finish(true)
	if !gate.isSent() {
		t.Fatal("finish(true) must mark gate as sent")
	}
	if gate.tryClaim() {
		t.Fatal("tryClaim after finish(true) must fail")
	}
}
