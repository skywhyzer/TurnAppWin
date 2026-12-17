package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	mathrand "math/rand"
	"net"
	"sync"
	"time"
)

// peerStealthCap описывает возможности stealth-обфускации конкретного сервера,
// определённые однократной быстрой пробой QWDTT-DIAG/1 в начале подключения:
//   - useExt: сервер поддерживает 24-байтный RFC 8285 (X=1) заголовок;
//   - useRandomPort: сервер принимает случайные UDP-порты через iptables REDIRECT
//     (30000..39999 -> 56000 DTLS, 40000..49999 -> 56002 Direct, 50000..55999 -> 56003 Raw).
type peerStealthCap struct {
	useExt        bool
	useRandomPort bool
}

const (
	stealthCapTTL = 30 * time.Minute

	stealthProbePhase1Total = 550 * time.Millisecond
	stealthProbePhase1Retry = 200 * time.Millisecond
	stealthProbePhase2Total = 400 * time.Millisecond
	stealthProbePhase2Retry = 180 * time.Millisecond
)

var (
	diagReqMagicPrefix   = []byte("QWDTT-DIAG/1\n")
	diagReplyMagicPrefix = []byte("QWDTT-DIAG-OK/1\n")
)

// isDiagReplyPayload проверяет, является ли расшифрованный пакет ответом на
// диагностическую пробу. Используется на hot path чтения, чтобы запоздалый
// ответ пробы никогда не попал в GETCONF / DTLS / WireGuard.
func isDiagReplyPayload(plain []byte) bool {
	return bytes.HasPrefix(plain, diagReplyMagicPrefix)
}

// randomPortRangeForPeer возвращает диапазон случайных UDP-портов, которые
// обновлённые серверы (turnplus-server + iptables REDIRECT) перенаправляют на
// стандартный порт листенера. Для нестандартных портов возвращает ok=false.
func randomPortRangeForPeer(port int) (minPort, maxPort int, ok bool) {
	switch port {
	case 56000:
		return 30000, 39999, true
	case 56002:
		return 40000, 49999, true
	case 56003:
		return 50000, 55999, true
	default:
		return 0, 0, false
	}
}

func randomPortInRange(minPort, maxPort, avoidPort int) int {
	span := maxPort - minPort + 1
	if span <= 1 {
		return minPort
	}
	for i := 0; i < 4; i++ {
		p := minPort + mathrand.Intn(span)
		if p != avoidPort {
			return p
		}
	}
	p := minPort + mathrand.Intn(span)
	if p == avoidPort {
		p = minPort + (p-minPort+1)%span
	}
	return p
}

// pickStealthPeer возвращает целевой UDP-адрес для воркера. Если сервер
// поддерживает случайные порты, каждый воркер получает собственный случайный
// порт из диапазона листенера (отличный от avoidPort, если он задан).
func pickStealthPeer(peer *net.UDPAddr, cap peerStealthCap, avoidPort int) *net.UDPAddr {
	if peer == nil || !cap.useRandomPort {
		return peer
	}
	minPort, maxPort, ok := randomPortRangeForPeer(peer.Port)
	if !ok {
		return peer
	}
	return &net.UDPAddr{
		IP:   peer.IP,
		Port: randomPortInRange(minPort, maxPort, avoidPort),
		Zone: peer.Zone,
	}
}

type stealthCapEntry struct {
	cap       peerStealthCap
	checkedAt time.Time
}

type stealthCapInflight struct {
	done chan struct{}
	cap  peerStealthCap
}

var (
	stealthCapMu       sync.Mutex
	stealthCapCache    = make(map[string]stealthCapEntry)
	stealthCapFlights  = make(map[string]*stealthCapInflight)
	stealthProbeEnable = true
)

func resetStealthCapCache() {
	stealthCapMu.Lock()
	stealthCapCache = make(map[string]stealthCapEntry)
	stealthCapFlights = make(map[string]*stealthCapInflight)
	stealthCapMu.Unlock()
}

// detectPeerStealthCap определяет возможности stealth-обфускации сервера один
// раз на peer (остальные воркеры ждут результат по singleflight и переиспользуют
// его из кэша). Возвращает найденные флаги и порт пробы (чтобы основной туннель
// этого воркера не переиспользовал тот же порт).
func detectPeerStealthCap(
	ctx context.Context,
	relay net.PacketConn,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsMode string,
) (peerStealthCap, int) {
	if !stealthProbeEnable || relay == nil || peer == nil || len(wrapKey) != wrapKeyLen {
		return peerStealthCap{}, 0
	}

	key := peer.String()
	now := time.Now()

	stealthCapMu.Lock()
	if entry, ok := stealthCapCache[key]; ok && now.Sub(entry.checkedAt) < stealthCapTTL {
		stealthCapMu.Unlock()
		return entry.cap, 0
	}
	if flight, ok := stealthCapFlights[key]; ok {
		stealthCapMu.Unlock()
		select {
		case <-flight.done:
			return flight.cap, 0
		case <-ctx.Done():
			return peerStealthCap{}, 0
		}
	}
	flight := &stealthCapInflight{done: make(chan struct{})}
	stealthCapFlights[key] = flight
	stealthCapMu.Unlock()

	started := time.Now()
	capResult, probePort := runPeerStealthProbe(ctx, relay, peer, wrapKey, obfsMode)

	stealthCapMu.Lock()
	flight.cap = capResult
	if ctx.Err() == nil {
		stealthCapCache[key] = stealthCapEntry{
			cap:       capResult,
			checkedAt: time.Now(),
		}
	}
	delete(stealthCapFlights, key)
	close(flight.done)
	stealthCapMu.Unlock()

	if ctx.Err() == nil {
		ms := time.Since(started).Milliseconds()
		switch {
		case capResult.useExt && capResult.useRandomPort:
			log.Printf("[STEALTH] %s: RFC 8285 (X=1) + случайные порты ✓ (%d мс)", key, ms)
		case capResult.useExt:
			log.Printf("[STEALTH] %s: RFC 8285 (X=1), стандартный порт ✓ (%d мс)", key, ms)
		default:
			log.Printf("[STEALTH] %s: legacy-сервер (X=0, порт %d)", key, peer.Port)
		}
	}
	return capResult, probePort
}

func runPeerStealthProbe(
	ctx context.Context,
	relay net.PacketConn,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsMode string,
) (peerStealthCap, int) {
	defer func() { _ = relay.SetReadDeadline(time.Time{}) }()

	stopProbe := context.AfterFunc(ctx, func() {
		_ = relay.SetReadDeadline(time.Now())
	})
	defer stopProbe()

	cfg, err := NewObfsConfig(obfsMode)
	if err != nil {
		return peerStealthCap{}, 0
	}
	cfg.UseExt = true
	state, err := NewObfsState(wrapKey)
	if err != nil {
		return peerStealthCap{}, 0
	}

	probePort := 0
	if minPort, maxPort, ok := randomPortRangeForPeer(peer.Port); ok {
		probePort = randomPortInRange(minPort, maxPort, 0)
		probeAddr := &net.UDPAddr{IP: peer.IP, Port: probePort, Zone: peer.Zone}
		if extReply := probeExtAt(ctx, relay, probeAddr, wrapKey, cfg, state, stealthProbePhase1Total, stealthProbePhase1Retry); extReply {
			return peerStealthCap{useExt: true, useRandomPort: true}, probePort
		}
	}

	if ctx.Err() != nil {
		return peerStealthCap{}, probePort
	}

	if extReply := probeExtAt(ctx, relay, peer, wrapKey, cfg, state, stealthProbePhase2Total, stealthProbePhase2Retry); extReply {
		return peerStealthCap{useExt: true, useRandomPort: false}, probePort
	}
	return peerStealthCap{}, probePort
}

func probeExtAt(
	ctx context.Context,
	relay net.PacketConn,
	target *net.UDPAddr,
	wrapKey []byte,
	cfg *ObfsConfig,
	state *ObfsState,
	totalTimeout, retryEvery time.Duration,
) bool {
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return false
	}
	nonceHex := hex.EncodeToString(nb[:])
	body, err := json.Marshal(struct {
		N string `json:"n"`
		T int64  `json:"t"`
	}{
		N: nonceHex,
		T: time.Now().Unix(),
	})
	if err != nil {
		return false
	}
	reqPlain := make([]byte, 0, len(diagReqMagicPrefix)+len(body))
	reqPlain = append(reqPlain, diagReqMagicPrefix...)
	reqPlain = append(reqPlain, body...)

	sendOnce := func() bool {
		wire, err := obfsWrapPacket(nil, reqPlain, cfg, state)
		if err != nil {
			return false
		}
		_, err = relay.WriteTo(wire, target)
		return err == nil
	}

	if !sendOnce() {
		return false
	}

	deadline := time.Now().Add(totalTimeout)
	nextRetry := time.Now().Add(retryEvery)
	buf := make([]byte, 1700)
	plain := make([]byte, 1700)
	var unwrapNonce [12]byte

	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(deadline) {
			return false
		}
		stepDeadline := deadline
		if nextRetry.Before(stepDeadline) {
			stepDeadline = nextRetry
		}
		if err := relay.SetReadDeadline(stepDeadline); err != nil {
			return false
		}
		n, _, err := relay.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				now = time.Now()
				if now.Before(deadline) && !now.Before(nextRetry) {
					_ = sendOnce()
					nextRetry = deadline.Add(time.Second) // one retransmit max
					continue
				}
				return false
			}
			return false
		}
		raw := buf[:n]
		if !obfsIsRTPPacket(raw) {
			continue
		}
		m, uErr := obfsUnwrapPacket(wrapKey, raw, plain, &unwrapNonce)
		if uErr != nil || !isDiagReplyPayload(plain[:m]) {
			continue
		}
		var reply struct {
			N string `json:"n"`
		}
		if err := json.Unmarshal(plain[len(diagReplyMagicPrefix):m], &reply); err != nil {
			continue
		}
		if reply.N != nonceHex {
			continue
		}
		return obfsHasExtHeader(raw)
	}
	return false
}
