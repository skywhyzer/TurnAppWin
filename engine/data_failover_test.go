package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dropPacketConn оборачивает реальный UDP PacketConn: исходящие пакеты тихо
// отбрасываются (имитация TURN relay, который принял Allocate, но не
// пропускает трафик до сервера), а ReadFrom ждёт до дедлайна или Close.
type dropPacketConn struct {
	net.PacketConn
}

func (c *dropPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

// resetOnReadPacketConn оборачивает PacketConn и немедленно отдаёт сетевую
// ошибку на ReadFrom (имитация мгновенного сброса data-path без 6s ожидания).
type resetOnReadPacketConn struct {
	net.PacketConn
	err error
}

func (c *resetOnReadPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return len(p), nil
}

func (c *resetOnReadPacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	return 0, nil, c.err
}

// startMockRawPeerServer поднимает локальный UDP-сервер, расшифровывающий
// RTP-obfs кадры и отвечающий на GETCONF_RAW, QWDTT-DIAG/1 и 0xFF-keepalive.
func startMockRawPeerServer(t *testing.T, wrapKey []byte, rawConf string, diagStatus string) (*net.UDPAddr, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock peer: %v", err)
	}
	cfg, err := NewObfsConfig("video")
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewObfsConfig: %v", err)
	}
	writeState, err := NewObfsState(wrapKey)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("NewObfsState: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		plain := make([]byte, 2048)
		wrapBuf := make([]byte, 2048)
		var replay replayWindow
		var unwrapNonce [12]byte

		for {
			n, from, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			pkt := buf[:n]
			if !obfsIsRTPPacket(pkt) {
				continue
			}
			m, uerr := obfsUnwrapPacket(wrapKey, pkt, plain, &unwrapNonce)
			if uerr != nil || !replay.accept(pkt) {
				continue
			}
			msg := plain[:m]

			var replyPayload []byte
			switch {
			case strings.HasPrefix(string(msg), diagRequestMagic):
				var req diagRequest
				if jerr := json.Unmarshal(msg[len(diagRequestMagic):], &req); jerr != nil {
					continue
				}
				st := diagStatus
				if st == "" {
					st = diagStatusOK
				}
				b, _ := json.Marshal(diagReply{
					Nonce:    req.Nonce,
					Status:   st,
					Listener: "raw",
					Proto:    1,
				})
				replyPayload = append([]byte(diagReplyMagic), b...)
			case strings.HasPrefix(string(msg), "GETCONF_RAW:"):
				replyPayload = []byte(rawConf)
			case len(msg) >= 1 && msg[0] == keepaliveByte:
				replyPayload = []byte{keepaliveByte}
			default:
				continue
			}

			wrapped, werr := obfsWrapPacket(wrapBuf[:0], replyPayload, cfg, writeState)
			if werr != nil {
				continue
			}
			wrapBuf = wrapped[:0]
			_, _ = pc.WriteTo(wrapped, from)
		}
	}()

	stop := func() {
		_ = pc.Close()
		<-done
	}
	return pc.LocalAddr().(*net.UDPAddr), stop
}

func TestSessionTriesNextTargetOnGetConfTimeout(t *testing.T) {
	origOpen := openTURNAllocationFunc
	origStealth := stealthProbeEnable
	defer func() {
		openTURNAllocationFunc = origOpen
		stealthProbeEnable = origStealth
	}()
	stealthProbeEnable = false

	wrapKey, err := deriveWrapKey("test-pass")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}
	peerAddr, stopPeer := startMockRawPeerServer(t, wrapKey, "RAWCONF:10.70.0.2|1.1.1.1|1280", "")
	defer stopPeer()

	target1 := turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}
	target2 := turnTarget{Addr: "198.51.100.10:3478", Transport: turnTransportUDP}

	var mu sync.Mutex
	var allocOrder []turnTarget
	var gateWaits int

	openTURNAllocationFunc = func(ctx context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, gate <-chan time.Time) (*turnAllocation, error) {
		if gate != nil {
			select {
			case <-gate:
				mu.Lock()
				gateWaits++
				mu.Unlock()
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		mu.Lock()
		allocOrder = append(allocOrder, tgt)
		mu.Unlock()

		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		if tgt.Addr == target1.Addr {
			return &turnAllocation{relay: &dropPacketConn{PacketConn: pc}, closer: pc}, nil
		}
		return &turnAllocation{relay: pc, closer: pc}, nil
	}

	health := newTurnHealth()
	tp := &TurnParams{
		WrapKey:   wrapKey,
		ObfsMode:  "video",
		NoDTLS:    true,
		RawMode:   true,
		Transport: turnTransportUDP,
	}
	creds := &Credentials{
		User:     "u1",
		Pass:     "p1",
		TurnURLs: []string{target1.Addr, target2.Addr},
	}

	gate := make(chan time.Time, 4)
	gate <- time.Now()
	gate <- time.Now()

	stats := NewStats()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel2()
	disp := NewDispatcherPendingTUN(ctx2, stats)
	defer disp.Shutdown()
	configCh := make(chan string, 1)
	go func() {
		for {
			if len(configCh) > 0 {
				time.Sleep(80 * time.Millisecond)
				cancel2()
				return
			}
			select {
			case <-ctx2.Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}()

	delivered, sessErr := RunSession(ctx2, tp, peerAddr, disp, "9000", true, configCh, 0, 0, health, creds, "dev-1", "test-pass", stats, gate)
	if !delivered {
		t.Fatalf("expected configDelivered=true after local failover, err=%v", sessErr)
	}

	select {
	case gotConf := <-configCh:
		if gotConf != "RAWCONF:10.70.0.2|1.1.1.1|1280" {
			t.Fatalf("config = %q, want RAWCONF:10.70.0.2|1.1.1.1|1280", gotConf)
		}
	default:
		t.Fatal("expected config in configCh")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(allocOrder) != 2 || allocOrder[0] != target1 || allocOrder[1] != target2 {
		t.Fatalf("allocOrder = %+v, want [%+v, %+v]", allocOrder, target1, target2)
	}
	if gateWaits != 2 {
		t.Fatalf("expected allocateGate to be respected twice, got %d", gateWaits)
	}
	if !health.isDataCooling(target1) {
		t.Fatal("target1 must be marked data-cooling after GETCONF_RAW timeout")
	}
	if health.isDataCooling(target2) || health.isCooling(target2) {
		t.Fatal("target2 must be healthy (markDataOK) after receiving RAWCONF")
	}
}

func TestRunPingRespectsRawAndDirectMode(t *testing.T) {
	origOpen := openTURNAllocationFunc
	defer func() { openTURNAllocationFunc = origOpen }()

	wrapKey, err := deriveWrapKey("ping-secret")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}

	openTURNAllocationFunc = func(_ context.Context, _ turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		return &turnAllocation{relay: pc, closer: pc}, nil
	}

	for _, tc := range []struct {
		name    string
		rawMode bool
		noDTLS  bool
	}{
		{name: "RawMode", rawMode: true, noDTLS: true},
		{name: "DirectNoDTLS", rawMode: false, noDTLS: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peerAddr, stopPeer := startMockRawPeerServer(t, wrapKey, "", diagStatusOK)
			defer stopPeer()

			now := time.Unix(1_700_000_000, 0)
			health := newTurnHealthWithClock(func() time.Time { return now })
			target := turnTarget{Addr: "192.0.2.50:3478", Transport: turnTransportUDP}
			// Предварительно охлаждаем data-path и убеждаемся, что успешный ping его снимает.
			health.markDataFailed(target, errors.New("stale data fail"))

			tp := &TurnParams{
				WrapKey:   wrapKey,
				ObfsMode:  "video",
				RawMode:   tc.rawMode,
				NoDTLS:    tc.noDTLS,
				Transport: turnTransportUDP,
			}
			creds := &Credentials{User: "u", Pass: "p", TurnURLs: []string{target.Addr}}

			rtt, pingErr := RunPingWithOptions(context.Background(), tp, peerAddr, creds, pingOptions{
				Health:           health,
				HandshakeTimeout: 2 * time.Second,
				DeviceID:         "dev-ping",
				Password:         "ping-secret",
			})
			if pingErr != nil {
				t.Fatalf("RunPingWithOptions(%s) failed: %v", tc.name, pingErr)
			}
			if rtt < 0 {
				t.Fatalf("unexpected negative rtt: %d", rtt)
			}
			if health.isDataCooling(target) || health.isCooling(target) {
				t.Fatal("RunPingWithOptions success must call markDataOK")
			}
		})
	}

	// Плохой пароль в QWDTT-DIAG-OK/1 должен вернуть FATAL_AUTH.
	t.Run("BadPasswordStatus", func(t *testing.T) {
		peerAddr, stopPeer := startMockRawPeerServer(t, wrapKey, "", diagStatusUnknown)
		defer stopPeer()

		tp := &TurnParams{WrapKey: wrapKey, ObfsMode: "video", RawMode: true, NoDTLS: true}
		creds := &Credentials{User: "u", Pass: "p", TurnURLs: []string{"192.0.2.51:3478"}}
		_, pingErr := RunPingWithOptions(context.Background(), tp, peerAddr, creds, pingOptions{
			HandshakeTimeout: 2 * time.Second,
			DeviceID:         "dev-ping",
			Password:         "ping-secret",
		})
		if pingErr == nil || !strings.Contains(pingErr.Error(), "FATAL_AUTH") {
			t.Fatalf("expected FATAL_AUTH error, got %v", pingErr)
		}
	})

	// Таймаут должен пометить data-path проблемным (markDataFailed).
	t.Run("TimeoutMarksDataFailed", func(t *testing.T) {
		openTURNAllocationFunc = func(_ context.Context, _ turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
			pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
			if lerr != nil {
				return nil, lerr
			}
			return &turnAllocation{relay: &dropPacketConn{PacketConn: pc}, closer: pc}, nil
		}
		health := newTurnHealth()
		target := turnTarget{Addr: "198.51.100.52:3478", Transport: turnTransportUDP}
		tp := &TurnParams{WrapKey: wrapKey, ObfsMode: "video", NoDTLS: true}
		creds := &Credentials{User: "u", Pass: "p", TurnURLs: []string{target.Addr}}
		dummyPeer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56002}

		_, pingErr := RunPingWithOptions(context.Background(), tp, dummyPeer, creds, pingOptions{
			Health:           health,
			HandshakeTimeout: 450 * time.Millisecond,
			DeviceID:         "dev-ping",
			Password:         "ping-secret",
		})
		if pingErr == nil {
			t.Fatal("expected timeout error")
		}
		if !health.isDataCooling(target) {
			t.Fatal("timeout in RunPingWithOptions must markDataFailed")
		}
	})
}

func TestGETCONFRecoveryAcrossWorkers(t *testing.T) {
	origGetCreds := getCredsFunc
	origOpen := openTURNAllocationFunc
	origDelay := workerStartDelayFunc
	origStealth := stealthProbeEnable
	origLocal := localAutonomousCredsActive.Load()
	origMode := getVkAuthMode()
	defer func() {
		getCredsFunc = origGetCreds
		openTURNAllocationFunc = origOpen
		workerStartDelayFunc = origDelay
		stealthProbeEnable = origStealth
		localAutonomousCredsActive.Store(origLocal)
		setVkAuthMode(origMode)
	}()

	stealthProbeEnable = false
	workerStartDelayFunc = func(int) time.Duration { return 0 }
	localAutonomousCredsActive.Store(true)
	setVkAuthMode("account")

	wrapKey, err := deriveWrapKey("group-secret")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}
	peerAddr, stopPeer := startMockRawPeerServer(t, wrapKey, "RAWCONF:10.70.0.9|1.1.1.1|1280", "")
	defer stopPeer()

	var refreshed atomic.Bool
	var refreshCalls atomic.Int32
	var bypassSeen atomic.Bool

	getCredsFunc = func(ctx context.Context, _ string, _ int) (string, string, []string, error) {
		if shouldBypassInjectedCreds(ctx) {
			bypassSeen.Store(true)
			refreshCalls.Add(1)
			refreshed.Store(true)
			return "u-fresh", "p-fresh", []string{"198.51.100.99:3478"}, nil
		}
		return "u-stale", "p-stale", []string{"192.0.2.10:3478", "198.51.100.10:3478", "203.0.113.10:3478"}, nil
	}

	openTURNAllocationFunc = func(_ context.Context, _ turnTarget, creds *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		if creds.User == "u-stale" {
			return &turnAllocation{relay: &dropPacketConn{PacketConn: pc}, closer: pc}, nil
		}
		return &turnAllocation{relay: pc, closer: pc}, nil
	}

	tp := &TurnParams{
		Hashes:    []string{"guest-call-getconf"},
		WrapKey:   wrapKey,
		ObfsMode:  "video",
		NoDTLS:    true,
		RawMode:   true,
		Transport: turnTransportUDP,
	}
	stats := NewStats()
	health := newTurnHealth()
	var pause int32
	workers := []int{0, 1, 2, 3, 4, 5, 6, 7, 8}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	disp := NewDispatcherPendingTUN(ctx, stats)
	defer disp.Shutdown()
	configCh := make(chan string, 1)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		workerGroupWithPool(ctx, 1, 0, tp, peerAddr, disp, "9000", true, configCh, workers, &pause, "dev-group", "group-secret", stats, nil, nil, nil, health)
	}()

	select {
	case conf := <-configCh:
		if conf != "RAWCONF:10.70.0.9|1.1.1.1|1280" {
			t.Fatalf("got config = %q, want RAWCONF:10.70.0.9|1.1.1.1|1280", conf)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for GETCONF recovery across 9 workers (refreshCalls=%d)", refreshCalls.Load())
	}

	cancel()
	wg.Wait()

	if !bypassSeen.Load() || refreshCalls.Load() < 1 {
		t.Fatalf("expected group-level getConfTimeoutStreak to trigger refreshCreds with bypass, refreshCalls=%d", refreshCalls.Load())
	}
}

func TestSwitchHashWhenAllRelaysDataDead(t *testing.T) {
	origGetCreds := getCredsFunc
	origOpen := openTURNAllocationFunc
	origDelay := workerStartDelayFunc
	origStealth := stealthProbeEnable
	defer func() {
		getCredsFunc = origGetCreds
		openTURNAllocationFunc = origOpen
		workerStartDelayFunc = origDelay
		stealthProbeEnable = origStealth
	}()

	stealthProbeEnable = false
	workerStartDelayFunc = func(int) time.Duration { return 0 }

	wrapKey, err := deriveWrapKey("switch-secret")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}
	peerAddr, stopPeer := startMockRawPeerServer(t, wrapKey, "RAWCONF:10.70.0.3|1.1.1.1|1280", "")
	defer stopPeer()

	getCredsFunc = func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		switch hash {
		case "hash-1":
			return "u1", "p1", []string{"192.0.2.10:3478"}, nil
		case "hash-2":
			return "u2", "p2", []string{"198.51.100.10:3478"}, nil
		default:
			return "", "", nil, fmt.Errorf("unknown hash %s", hash)
		}
	}

	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		if tgt.Addr == "192.0.2.10:3478" {
			return &turnAllocation{
				relay:  &resetOnReadPacketConn{PacketConn: pc, err: errors.New("connection reset by peer")},
				closer: pc,
			}, nil
		}
		return &turnAllocation{relay: pc, closer: pc}, nil
	}

	pool := newHashPool([]string{"hash-1", "hash-2"})
	health := newTurnHealth()
	tp := &TurnParams{
		Hashes:    []string{"hash-1", "hash-2"},
		WrapKey:   wrapKey,
		ObfsMode:  "video",
		NoDTLS:    true,
		RawMode:   true,
		Transport: turnTransportUDP,
	}
	stats := NewStats()
	var pause int32

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	disp := NewDispatcherPendingTUN(ctx, stats)
	defer disp.Shutdown()
	configCh := make(chan string, 1)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		workerGroupWithPool(ctx, 1, 0, tp, peerAddr, disp, "9000", true, configCh, []int{0}, &pause, "dev-sw", "switch-secret", stats, nil, nil, pool, health)
	}()

	select {
	case conf := <-configCh:
		if conf != "RAWCONF:10.70.0.3|1.1.1.1|1280" {
			t.Fatalf("config = %q, want RAWCONF:10.70.0.3|1.1.1.1|1280", conf)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for soft hash switch when all relays are data-cooling")
	}

	cancel()
	wg.Wait()

	if pool.isFailed("hash-1") {
		t.Fatal("soft rotation when all relays are data-cooling must NOT mark hash-1 as failed")
	}
	if pool.isFailed("hash-2") {
		t.Fatal("hash-2 must not be marked failed")
	}
}

func TestNoHashSwitchOnQuota(t *testing.T) {
	origGetCreds := getCredsFunc
	origOpen := openTURNAllocationFunc
	origDelay := workerStartDelayFunc
	defer func() {
		getCredsFunc = origGetCreds
		openTURNAllocationFunc = origOpen
		workerStartDelayFunc = origDelay
	}()

	workerStartDelayFunc = func(int) time.Duration { return 0 }

	var hash2Requested atomic.Bool
	getCredsFunc = func(_ context.Context, hash string, _ int) (string, string, []string, error) {
		if hash == "hash-2" {
			hash2Requested.Store(true)
		}
		return "u1", "p1", []string{"192.0.2.10:3478"}, nil
	}

	var allocCalls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	openTURNAllocationFunc = func(_ context.Context, _ turnTarget, _ *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		if allocCalls.Add(1) >= 2 {
			cancel()
		}
		return nil, errors.New("TURN Allocate: error 486: Allocation Quota Reached")
	}

	pool := newHashPool([]string{"hash-1", "hash-2"})
	health := newTurnHealth()
	// Даже если реле помечено data-cooling, 486 Quota не должно переключать хэш.
	health.markDataFailed(turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}, errors.New("prior data fail"))

	tp := &TurnParams{Hashes: []string{"hash-1", "hash-2"}, Transport: turnTransportUDP}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	stats := NewStats()
	disp := NewDispatcherPendingTUN(ctx, stats)
	defer disp.Shutdown()
	var pause int32

	workerGroupWithPool(ctx, 1, 0, tp, peer, disp, "9000", false, nil, []int{0}, &pause, "dev-q", "pass", stats, nil, nil, pool, health)

	if pool.isFailed("hash-1") {
		t.Fatal("quota 486 must NOT mark hash-1 failed")
	}
	if hash2Requested.Load() {
		t.Fatal("quota 486 must NOT switch hash from hash-1 to hash-2")
	}
}

func TestRefreshFailureKeepsInjectedCreds(t *testing.T) {
	origGetCreds := getCredsFunc
	origOpen := openTURNAllocationFunc
	origDelay := workerStartDelayFunc
	origLocal := localAutonomousCredsActive.Load()
	origMode := getVkAuthMode()
	defer func() {
		getCredsFunc = origGetCreds
		openTURNAllocationFunc = origOpen
		workerStartDelayFunc = origDelay
		localAutonomousCredsActive.Store(origLocal)
		setVkAuthMode(origMode)
	}()

	workerStartDelayFunc = func(int) time.Duration { return 0 }
	localAutonomousCredsActive.Store(true)
	setVkAuthMode("account")

	// Подчасть 1: при транзиентном сбое refreshCreds в локальном режиме кэш
	// injectedCredsByLink и действующие креды группы сохраняются.
	t.Run("TransientRefreshErrorPreservesCreds", func(t *testing.T) {
		const callCode = "guest-keep-1"
		invalidateInjectedTurnCreds(callCode)
		defer invalidateInjectedTurnCreds(callCode)

		if !injectTurnCredsWithExpiry(callCode, "u-cached", "p-cached", []string{"turn:192.0.2.10:3478"}, time.Now().Add(time.Hour)) {
			t.Fatal("failed to inject initial creds")
		}

		var bypassCalled atomic.Bool
		getCredsFunc = func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
			if shouldBypassInjectedCreds(ctx) {
				bypassCalled.Store(true)
				return "", "", nil, errors.New("vk teams network timeout")
			}
			return fetchAccountVkCreds(ctx, link, streamID)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var seenUsers []string
		var mu sync.Mutex
		openTURNAllocationFunc = func(_ context.Context, _ turnTarget, creds *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
			mu.Lock()
			seenUsers = append(seenUsers, creds.User)
			count := len(seenUsers)
			mu.Unlock()
			if count >= 2 {
				cancel()
			}
			// "allocation mismatch" запускает turnCredRefreshNeeded -> refreshCreds.
			return nil, errors.New("TURN Allocate: allocation mismatch")
		}

		tp := &TurnParams{Hashes: []string{callCode}, Transport: turnTransportUDP}
		peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
		stats := NewStats()
		disp := NewDispatcherPendingTUN(ctx, stats)
		defer disp.Shutdown()
		var pause int32

		workerGroupWithPool(ctx, 1, 0, tp, peer, disp, "9000", false, nil, []int{0}, &pause, "dev-d8", "pass", stats, nil, nil, nil, nil)

		if !bypassCalled.Load() {
			t.Fatal("expected refreshCreds to call getCredsFunc with withBypassInjectedCreds")
		}
		u, p, _, ok := getInjectedTurnCreds(callCode)
		if !ok || u != "u-cached" || p != "p-cached" {
			t.Fatalf("injected creds were wiped on transient refresh error: ok=%v u=%q p=%q", ok, u, p)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(seenUsers) < 2 || seenUsers[0] != "u-cached" || seenUsers[1] != "u-cached" {
			t.Fatalf("expected group to keep using cached creds after transient refresh failure, got %v", seenUsers)
		}
	})

	// Подчасть 2: если refreshLocalAutonomousCreds внутри getCredsFunc переключил
	// activeWorkerGroup на новый код звонка через applyCredsToActiveGroups,
	// refreshCreds не должен откатить groupCreds обратно на старый хэш.
	t.Run("AutonomousNewCodeNotOverwritten", func(t *testing.T) {
		const oldCode = "guest-old-1"
		const newCode = "guest-new-2"
		invalidateInjectedTurnCreds(oldCode)
		invalidateInjectedTurnCreds(newCode)
		defer invalidateInjectedTurnCreds(oldCode)
		defer invalidateInjectedTurnCreds(newCode)

		injectTurnCredsWithExpiry(oldCode, "u-old", "p-old", []string{"turn:192.0.2.10:3478"}, time.Now().Add(time.Hour))

		getCredsFunc = func(ctx context.Context, link string, streamID int) (string, string, []string, error) {
			if shouldBypassInjectedCreds(ctx) {
				injectTurnCredsWithExpiry(newCode, "u-new", "p-new", []string{"turn:198.51.100.20:3478"}, time.Now().Add(time.Hour))
				applyCredsToActiveGroups([]string{newCode})
				return "u-new", "p-new", []string{"198.51.100.20:3478"}, nil
			}
			return fetchAccountVkCreds(ctx, link, streamID)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		var seenUsers []string
		var observedHash atomic.Value
		var mu sync.Mutex
		openTURNAllocationFunc = func(_ context.Context, _ turnTarget, creds *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
			mu.Lock()
			seenUsers = append(seenUsers, creds.User)
			mu.Unlock()
			if creds.User == "u-new" {
				activeWorkerGroups.mu.Lock()
				for _, g := range activeWorkerGroups.groups {
					if g.streamID == 100 {
						observedHash.Store(g.hash())
					}
				}
				activeWorkerGroups.mu.Unlock()
				cancel()
				return nil, context.Canceled
			}
			return nil, errors.New("TURN Allocate: allocation mismatch")
		}

		tp := &TurnParams{Hashes: []string{oldCode}, Transport: turnTransportUDP}
		peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
		stats := NewStats()
		disp := NewDispatcherPendingTUN(ctx, stats)
		defer disp.Shutdown()
		var pause int32

		workerGroupWithPool(ctx, 1, 0, tp, peer, disp, "9000", false, nil, []int{0}, &pause, "dev-d8-2", "pass", stats, nil, nil, nil, nil)

		mu.Lock()
		defer mu.Unlock()
		if len(seenUsers) < 2 || seenUsers[0] != "u-old" || seenUsers[len(seenUsers)-1] != "u-new" {
			t.Fatalf("expected transition u-old -> u-new, got %v", seenUsers)
		}
		if gotHash, _ := observedHash.Load().(string); gotHash != newCode {
			t.Fatalf("groupCreds hash was overwritten to %q, want %q", gotHash, newCode)
		}
	})
}

func TestAllDataCoolingDoesNotPingPongOrSpinFastRetry(t *testing.T) {
	origGetCreds := getCredsFunc
	origOpen := openTURNAllocationFunc
	origDelay := workerStartDelayFunc
	origLocal := localAutonomousCredsActive.Load()
	origMode := getVkAuthMode()
	defer func() {
		getCredsFunc = origGetCreds
		openTURNAllocationFunc = origOpen
		workerStartDelayFunc = origDelay
		localAutonomousCredsActive.Store(origLocal)
		setVkAuthMode(origMode)
	}()

	workerStartDelayFunc = func(int) time.Duration { return 0 }
	localAutonomousCredsActive.Store(true)
	setVkAuthMode("account")

	const deadURL = "192.0.2.10:3478"
	var mu sync.Mutex
	hashSeq := []string{}
	var bypassRefreshCount atomic.Int32

	getCredsFunc = func(ctx context.Context, hash string, _ int) (string, string, []string, error) {
		if shouldBypassInjectedCreds(ctx) {
			bypassRefreshCount.Add(1)
			return "", "", nil, errors.New("network timeout")
		}
		return "u-" + hash, "p", []string{deadURL}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()

	var allocCount atomic.Int32
	openTURNAllocationFunc = func(_ context.Context, tgt turnTarget, creds *Credentials, _ *net.UDPAddr, _ <-chan time.Time) (*turnAllocation, error) {
		mu.Lock()
		hashSeq = append(hashSeq, creds.User)
		mu.Unlock()
		allocCount.Add(1)
		return nil, errors.New("TURN Allocate: timeout")
	}

	pool := newHashPool([]string{"hash-a", "hash-b"})
	health := newTurnHealth()
	// Оба хэша используют один и тот же data-cooling relay.
	health.markDataFailed(turnTarget{Addr: deadURL, Transport: turnTransportUDP}, errors.New("GETCONF timeout"))

	tp := &TurnParams{Hashes: []string{"hash-a", "hash-b"}, Transport: turnTransportUDP}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
	stats := NewStats()
	disp := NewDispatcherPendingTUN(ctx, stats)
	defer disp.Shutdown()
	var pause int32

	workerGroupWithPool(ctx, 1, 0, tp, peer, disp, "9000", false, nil, []int{0}, &pause, "dev-noloop", "pass", stats, nil, nil, pool, health)

	// После мягкого перехода hash-a -> hash-b второй обход не должен
	// пинг-понговать обратно на hash-a, должен дойти до refreshCreds (один раз
	// из-за credGate) и уйти на экспоненциальный backoff (за 2.2 с не более
	// 4 итераций воркера × 2 транспорта UDP/TCP = 8 вызовов alloc).
	if bypassRefreshCount.Load() != 1 {
		t.Fatalf("expected rotation exhaustion to fall through to refreshCreds once, got bypassRefreshCount=%d", bypassRefreshCount.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hashSeq) > 8 {
		t.Fatalf("expected exponential backoff (not fastRetry spin) after rotation & refresh failure, got %d allocs (%v)", len(hashSeq), hashSeq)
	}
	switches := 0
	for i := 1; i < len(hashSeq); i++ {
		if hashSeq[i] != hashSeq[i-1] {
			switches++
		}
	}
	if switches > 1 {
		t.Fatalf("expected at most 1 soft rotation without ping-pong, got %d switches in %v", switches, hashSeq)
	}
}
