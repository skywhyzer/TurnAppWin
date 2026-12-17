package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type fakeStealthRelay struct {
	mu           sync.Mutex
	key          []byte
	replyExt     bool
	allowRandDst bool
	origPort     int
	deadline     time.Time
	inbox        chan []byte
}

func newFakeStealthRelay(key []byte, origPort int, replyExt, allowRandDst bool) *fakeStealthRelay {
	return &fakeStealthRelay{
		key:          key,
		replyExt:     replyExt,
		allowRandDst: allowRandDst,
		origPort:     origPort,
		inbox:        make(chan []byte, 16),
	}
}

func (f *fakeStealthRelay) ReadFrom(p []byte) (int, net.Addr, error) {
	f.mu.Lock()
	dl := f.deadline
	f.mu.Unlock()
	if dl.IsZero() {
		b := <-f.inbox
		return copy(p, b), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: f.origPort}, nil
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, nil, timeoutNetErr{}
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case b := <-f.inbox:
		return copy(p, b), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: f.origPort}, nil
	case <-t.C:
		return 0, nil, timeoutNetErr{}
	}
}

func (f *fakeStealthRelay) WriteTo(p []byte, addr net.Addr) (int, error) {
	udpAddr, _ := addr.(*net.UDPAddr)
	if udpAddr == nil {
		return 0, errors.New("bad addr")
	}
	if udpAddr.Port != f.origPort && !f.allowRandDst {
		return len(p), nil
	}
	if !f.replyExt {
		// Simulate legacy server rejecting X=1 packets.
		return len(p), nil
	}
	if !obfsHasExtHeader(p) {
		return len(p), nil
	}
	plain := make([]byte, 1600)
	n, err := obfsUnwrapPacket(f.key, p, plain, nil)
	if err != nil || !bytes.HasPrefix(plain[:n], diagReqMagicPrefix) {
		return len(p), nil
	}
	var req struct {
		N string `json:"n"`
	}
	if err := json.Unmarshal(plain[len(diagReqMagicPrefix):n], &req); err != nil {
		return len(p), nil
	}
	replyBody, _ := json.Marshal(map[string]any{"n": req.N, "st": "ok"})
	replyPlain := append(append([]byte(nil), diagReplyMagicPrefix...), replyBody...)
	cfg, _ := NewObfsConfig("video")
	cfg.UseExt = true
	st, _ := NewObfsState(f.key)
	wire, err := obfsWrapPacket(nil, replyPlain, cfg, st)
	if err != nil {
		return 0, err
	}
	select {
	case f.inbox <- wire:
	default:
	}
	return len(p), nil
}

func (f *fakeStealthRelay) Close() error                       { return nil }
func (f *fakeStealthRelay) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000} }
func (f *fakeStealthRelay) SetDeadline(t time.Time) error      { return f.SetReadDeadline(t) }
func (f *fakeStealthRelay) SetWriteDeadline(_ time.Time) error { return nil }
func (f *fakeStealthRelay) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	f.deadline = t
	f.mu.Unlock()
	return nil
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func TestDetectPeerStealthCapModesAndCaching(t *testing.T) {
	resetStealthCapCache()
	t.Cleanup(resetStealthCapCache)

	key := testObfsKey(t)

	// 1. Stealth v2 + random ports
	peer1 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 56003}
	relay1 := newFakeStealthRelay(key, 56003, true, true)
	cap1, probePort := detectPeerStealthCap(context.Background(), relay1, peer1, key, "video")
	if !cap1.useExt || !cap1.useRandomPort {
		t.Fatalf("expected useExt=true useRandomPort=true, got %+v", cap1)
	}
	if probePort < 50000 || probePort > 55999 {
		t.Fatalf("expected raw random probe port in 50000..55999, got %d", probePort)
	}
	chosen := pickStealthPeer(peer1, cap1, probePort)
	if chosen.Port < 50000 || chosen.Port > 55999 || chosen.Port == probePort {
		t.Fatalf("unexpected chosen random port=%d (probePort=%d)", chosen.Port, probePort)
	}

	// Second call hits cache even with a nil-answering relay.
	cap1Cached, p2 := detectPeerStealthCap(context.Background(), newFakeStealthRelay(key, 56003, false, false), peer1, key, "video")
	if cap1Cached != cap1 || p2 != 0 {
		t.Fatalf("expected cached cap %+v with probePort=0, got %+v (p=%d)", cap1, cap1Cached, p2)
	}

	// 2. Stealth X=1 without iptables REDIRECT (only answers on orig port)
	peer2 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 56002}
	relay2 := newFakeStealthRelay(key, 56002, true, false)
	cap2, _ := detectPeerStealthCap(context.Background(), relay2, peer2, key, "video")
	if !cap2.useExt || cap2.useRandomPort {
		t.Fatalf("expected useExt=true useRandomPort=false, got %+v", cap2)
	}
	if pickStealthPeer(peer2, cap2, 0).Port != 56002 {
		t.Fatalf("expected original port 56002 when useRandomPort=false")
	}

	// 3. Legacy server (drops X=1 packets)
	peer3 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 3), Port: 56000}
	relay3 := newFakeStealthRelay(key, 56000, false, false)
	cap3, _ := detectPeerStealthCap(context.Background(), relay3, peer3, key, "video")
	if cap3.useExt || cap3.useRandomPort {
		t.Fatalf("expected legacy cap (false, false), got %+v", cap3)
	}
}

func TestObfsWrapUseExtRFC8285AndZeroAllocs(t *testing.T) {
	key := testObfsKey(t)
	cfg, err := NewObfsConfig("video")
	if err != nil {
		t.Fatal(err)
	}
	cfg.UseExt = true
	st, err := NewObfsState(key)
	if err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte{0xAB}, 1200)
	dst := make([]byte, 1600)
	plain := make([]byte, 1600)
	var nonce [12]byte

	wire, err := obfsWrapPacket(dst[:0], payload, cfg, st)
	if err != nil {
		t.Fatalf("obfsWrapPacket UseExt: %v", err)
	}
	if !obfsHasExtHeader(wire) {
		t.Fatalf("expected RFC 8285 X=1 header, got byte0=0x%02x", wire[0])
	}
	if wire[16] != 0x32 || wire[20] != 0x51 || wire[23] != 0x00 {
		t.Fatalf("unexpected extension bytes: %x", wire[16:24])
	}
	twcc1 := binary.BigEndian.Uint16(wire[21:23])
	wire2, err := obfsWrapPacket(dst[:0], payload, cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	twcc2 := binary.BigEndian.Uint16(wire2[21:23])
	if twcc2 != twcc1+1 {
		t.Fatalf("expected monotonic twcc (%d -> %d)", twcc1, twcc2)
	}

	n, err := obfsUnwrapPacket(key, wire2, plain, &nonce)
	if err != nil || !bytes.Equal(plain[:n], payload) {
		t.Fatalf("unwrap UseExt failed: n=%d err=%v", n, err)
	}

	allocs := testing.AllocsPerRun(200, func() {
		w, err := obfsWrapPacket(dst[:0], payload, cfg, st)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := obfsUnwrapPacket(key, w, plain, &nonce); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 0 {
		t.Fatalf("expected 0 allocs/op on UseExt hot path, got %.2f", allocs)
	}
}
