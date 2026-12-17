package main

import (
	"bytes"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func testObfsKey(t *testing.T) []byte {
	t.Helper()
	key, err := deriveWrapKey("obfs-test-password")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// rtpWire собирает минимальный 12-байтный RTP-заголовок для replay-тестов.
func rtpWire(ssrc uint32, seq uint16, ts uint32) []byte {
	w := make([]byte, rtpHeaderLenLegacy)
	w[0] = 0x80
	binary.BigEndian.PutUint16(w[2:4], seq)
	binary.BigEndian.PutUint32(w[4:8], ts)
	binary.BigEndian.PutUint32(w[8:12], ssrc)
	return w
}

// seqBehind — sequence number на behind позиций позади highest (uint16 wrap).
func seqBehind(highest uint16, behind int) uint16 {
	return uint16(int(highest) - behind)
}

func TestReplayWindowAcceptOrder(t *testing.T) {
	var w replayWindow
	ssrc := uint32(0x11223344)

	if !w.accept(rtpWire(ssrc, 100, 1)) {
		t.Fatal("first packet must be accepted")
	}
	if w.accept(rtpWire(ssrc, 100, 1)) {
		t.Fatal("duplicate must be rejected")
	}
	if !w.accept(rtpWire(ssrc, 101, 2)) {
		t.Fatal("next packet must be accepted")
	}
	if !w.accept(rtpWire(ssrc, 99, 3)) {
		t.Fatal("out-of-order packet inside the window must be accepted")
	}
	if w.accept(rtpWire(ssrc, 99, 3)) {
		t.Fatal("duplicate out-of-order packet must be rejected")
	}
	if w.accept(rtpWire(ssrc+1, 102, 4)) {
		t.Fatal("packet from another SSRC must be rejected")
	}
	// highest=101; окно 4096: behind=4095 ещё валиден, behind=4096 — уже нет.
	if !w.accept(rtpWire(ssrc, seqBehind(101, replayWindowBits-1), 5)) {
		t.Fatal("packet at the window edge (behind=4095) must be accepted")
	}
	if w.accept(rtpWire(ssrc, seqBehind(101, replayWindowBits), 6)) {
		t.Fatal("packet older than the window (behind=4096) must be rejected")
	}
	if w.accept(rtpWire(ssrc, seqBehind(101, replayWindowBits-1), 7)) {
		t.Fatal("duplicate of the edge packet must be rejected")
	}
}

// TestReplayWindowBoundary — ровно граница окна 4096 (T10: [64]uint64).
func TestReplayWindowBoundary(t *testing.T) {
	var w replayWindow
	ssrc := uint32(0xDEADBEEF)
	const highest = uint16(1000)

	if !w.accept(rtpWire(ssrc, highest, 1)) {
		t.Fatal("first packet must be accepted")
	}
	if !w.accept(rtpWire(ssrc, seqBehind(highest, replayWindowBits-1), 2)) {
		t.Fatal("behind=4095 must be accepted")
	}
	if w.accept(rtpWire(ssrc, seqBehind(highest, replayWindowBits), 3)) {
		t.Fatal("behind=4096 must be rejected as older than the window")
	}
	if w.accept(rtpWire(ssrc, seqBehind(highest, replayWindowBits-1), 4)) {
		t.Fatal("duplicate inside the window must be rejected")
	}
}

// TestReplayWindowForwardJumpResetsBitmap — прыжок на окно и больше полностью
// чистит маску (старые биты не должны давать ложных дубликатов).
func TestReplayWindowForwardJumpResetsBitmap(t *testing.T) {
	var w replayWindow
	ssrc := uint32(0x01020304)

	if !w.accept(rtpWire(ssrc, 100, 1)) {
		t.Fatal("first packet must be accepted")
	}
	// Прыжок ровно на окно.
	if !w.accept(rtpWire(ssrc, 100+replayWindowBits, 2)) {
		t.Fatal("jump by exactly the window size must be accepted")
	}
	// Пакет из старого окна теперь за границей (behind=4096).
	if w.accept(rtpWire(ssrc, 100, 3)) {
		t.Fatal("pre-jump packet must be older than the window")
	}
	// Внутри нового окна пакет принимается, повтор — нет.
	if !w.accept(rtpWire(ssrc, 300, 4)) {
		t.Fatal("packet inside the new window must be accepted")
	}
	if w.accept(rtpWire(ssrc, 300, 5)) {
		t.Fatal("duplicate after the jump must be rejected")
	}
	// Прыжок больше окна — тоже полный сброс.
	if !w.accept(rtpWire(ssrc, 300+5000, 6)) {
		t.Fatal("jump larger than the window must be accepted")
	}
	if !w.accept(rtpWire(ssrc, 300+5000-replayWindowBits+1, 7)) {
		t.Fatal("packet just inside the window after a big jump must be accepted")
	}
}

// TestReplayWindowSustainedStream — 5000+ пакетов подряд без ложных дропов,
// включая uint16-wraparound, плюс reordering внутри окна.
func TestReplayWindowSustainedStream(t *testing.T) {
	var w replayWindow
	ssrc := uint32(0x55667788)
	const n = 5000
	const skipped = 4000
	start := uint16(63000) // поток пересекает wraparound uint16

	for i := 0; i < n; i++ {
		if i == skipped {
			continue // этот seq проверим отдельно как reordered
		}
		seq := start + uint16(i)
		if !w.accept(rtpWire(ssrc, seq, uint32(i))) {
			t.Fatalf("sequential packet %d (seq %d) rejected", i, seq)
		}
	}
	// Пропущенный пакет пришёл позже, но внутри окна — принимается один раз.
	reordered := start + uint16(skipped)
	if !w.accept(rtpWire(ssrc, reordered, 1)) {
		t.Fatalf("reordered packet seq %d inside the window rejected", reordered)
	}
	if w.accept(rtpWire(ssrc, reordered, 2)) {
		t.Fatalf("duplicate reordered seq %d accepted", reordered)
	}
	// Выборочные дубликаты потока не проходят.
	for _, i := range []int{0, 1, n / 2, n - 1} {
		if w.accept(rtpWire(ssrc, start+uint16(i), 3)) {
			t.Fatalf("duplicate seq %d accepted", start+uint16(i))
		}
	}
}

func TestReplayWindowWraparound(t *testing.T) {
	var w replayWindow
	ssrc := uint32(7)
	for _, seq := range []uint16{0xfffe, 0xffff, 0x0000, 0x0001} {
		if !w.accept(rtpWire(ssrc, seq, uint32(seq))) {
			t.Fatalf("seq %d must be accepted (uint16 wraparound)", seq)
		}
	}
	if w.accept(rtpWire(ssrc, 0xffff, 5)) {
		t.Fatal("pre-wrap duplicate must be rejected")
	}
	if !w.accept(rtpWire(ssrc, 0xfffd, 6)) {
		t.Fatal("pre-wrap out-of-order inside window must be accepted")
	}
}

func TestReplayWindowReset(t *testing.T) {
	var w replayWindow
	if !w.accept(rtpWire(1, 10, 1)) {
		t.Fatal("first packet must be accepted")
	}
	w.Reset()
	// После Reset окно принимает пакет с другим SSRC как первый.
	if !w.accept(rtpWire(2, 500, 2)) {
		t.Fatal("window must accept first packet after Reset")
	}
}

// TestReplayWindowNoAllocs — контракт «0 allocs»: accept не аллоцирует
// (маска [64]uint64 inline, 512 байт).
func TestReplayWindowNoAllocs(t *testing.T) {
	wires := make([][]byte, 512)
	for i := range wires {
		wires[i] = rtpWire(42, uint16(1000+i), uint32(i))
	}
	var w replayWindow
	w.accept(wires[0])
	idx := 0

	allocs := testing.AllocsPerRun(500, func() {
		wire := wires[idx%len(wires)]
		idx++
		w.accept(wire)
	})
	if allocs > 0 {
		t.Fatalf("replayWindow.accept allocations = %v, want 0", allocs)
	}
}

func TestObfsWrapUnwrapRoundtripAndPadding(t *testing.T) {
	key := testObfsKey(t)
	cfg, err := NewObfsConfig("video")
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewObfsState(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xAB}, 200)
	dst := make([]byte, 0, 512)
	plain := make([]byte, 512)
	var nonce [12]byte

	p0, p1 := 0, 0
	for i := 0; i < 400; i++ {
		wrapped, wrapErr := obfsWrapPacket(dst[:0], payload, cfg, state)
		if wrapErr != nil {
			t.Fatalf("wrap #%d: %v", i, wrapErr)
		}
		// Базовый 12-байтный RTP-заголовок (X=0) для совместимости со всеми серверами.
		if wrapped[0]&0x10 != 0 {
			t.Fatalf("wrap #%d: expected X=0 12-byte base RTP header for server compatibility", i)
		}
		if i == 0 && wrapped[1]&0x80 == 0 {
			t.Fatalf("first packet must carry Marker bit M=1")
		}
		baseLen := rtpHeaderLenLegacy + len(payload) + chacha20poly1305.Overhead
		if wrapped[0]&0x20 != 0 {
			p1++
			padTotal := int(wrapped[len(wrapped)-1])
			if padTotal <= 0 {
				t.Fatalf("wrap #%d: P=1 with padTotal=%d", i, padTotal)
			}
			if len(wrapped) != baseLen+padTotal {
				t.Fatalf("wrap #%d: P=1 len=%d, want %d", i, len(wrapped), baseLen+padTotal)
			}
		} else {
			p0++
			if len(wrapped) != baseLen {
				t.Fatalf("wrap #%d: P=0 len=%d, want %d (no padding)", i, len(wrapped), baseLen)
			}
		}

		n, unwrapErr := obfsUnwrapPacket(key, wrapped, plain, &nonce)
		if unwrapErr != nil {
			t.Fatalf("unwrap #%d: %v", i, unwrapErr)
		}
		if n != len(payload) || !bytes.Equal(plain[:n], payload) {
			t.Fatalf("unwrap #%d: payload mismatch (n=%d)", i, n)
		}
	}
	if p0 == 0 || p1 == 0 {
		t.Fatalf("expected both P=0 and P=1 packets, got P=0:%d P=1:%d", p0, p1)
	}
	// В реальном WebRTC большинство пакетов идут с P=0 (~85%).
	if p0 <= p1 {
		t.Fatalf("expected P=0 to be the majority, got P=0:%d P=1:%d", p0, p1)
	}
}

func TestObfsLargePayloadNoPaddingPMTU(t *testing.T) {
	key := testObfsKey(t)
	cfg, _ := NewObfsConfig("video")
	state, _ := NewObfsState(key)
	large := bytes.Repeat([]byte{0xCD}, 1280)
	dst := make([]byte, 0, 1600)
	plain := make([]byte, 1600)
	var nonce [12]byte

	for i := 0; i < 64; i++ {
		wrapped, err := obfsWrapPacket(dst[:0], large, cfg, state)
		if err != nil {
			t.Fatalf("wrap #%d: %v", i, err)
		}
		if wrapped[0]&0x20 != 0 {
			t.Fatalf("large payload #%d must have P=0 for PMTU safety", i)
		}
		wantLen := rtpHeaderLenLegacy + len(large) + chacha20poly1305.Overhead
		if len(wrapped) != wantLen {
			t.Fatalf("large payload #%d len=%d, want %d", i, len(wrapped), wantLen)
		}
		n, err := obfsUnwrapPacket(key, wrapped, plain, &nonce)
		if err != nil || n != len(large) || !bytes.Equal(plain[:n], large) {
			t.Fatalf("unwrap large #%d failed: n=%d err=%v", i, n, err)
		}
	}
}

func TestObfsWallClockTimestampDoesNotRaceOnBurst(t *testing.T) {
	key := testObfsKey(t)
	cfg, _ := NewObfsConfig("video")
	state, _ := NewObfsState(key)
	payload := []byte("burst-frame-packet")
	dst := make([]byte, 0, 256)

	w1, err := obfsWrapPacket(dst[:0], payload, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	ts1 := binary.BigEndian.Uint32(w1[4:8])

	// 10 пакетов подряд в одном видеокадре (<33 мс) не должны накручивать ts на 10*960.
	var tsLast uint32
	for i := 0; i < 10; i++ {
		w, err := obfsWrapPacket(dst[:0], payload, cfg, state)
		if err != nil {
			t.Fatal(err)
		}
		tsLast = binary.BigEndian.Uint32(w[4:8])
	}
	delta := tsLast - ts1
	if delta > 6000 {
		t.Fatalf("burst timestamp jumped by %d ticks (old count*960 bug?), want <= 6000", delta)
	}
}

func TestObfsZeroPaddingAlwaysP0(t *testing.T) {
	key := testObfsKey(t)
	cfg, err := NewObfsConfig("audio")
	if err != nil {
		t.Fatal(err)
	}
	cfg.PaddingMax = 0 // нулевой паддинг => всегда P=0
	state, err := NewObfsState(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("zero padding payload")
	dst := make([]byte, 0, 256)
	plain := make([]byte, 256)
	var nonce [12]byte

	for i := 0; i < 32; i++ {
		wrapped, wrapErr := obfsWrapPacket(dst[:0], payload, cfg, state)
		if wrapErr != nil {
			t.Fatal(wrapErr)
		}
		if wrapped[0]&0x20 != 0 {
			t.Fatalf("PaddingMax=0 must produce P=0, packet #%d has P=1", i)
		}
		wantLen := rtpHeaderLenLegacy + len(payload) + chacha20poly1305.Overhead
		if len(wrapped) != wantLen {
			t.Fatalf("P=0 packet #%d len=%d, want %d", i, len(wrapped), wantLen)
		}
		if _, unwrapErr := obfsUnwrapPacket(key, wrapped, plain, &nonce); unwrapErr != nil {
			t.Fatalf("unwrap P=0 #%d: %v", i, unwrapErr)
		}
	}
}

// TestObfsHotPathAllocs — стражи zero-alloc на горячем пути (T10.5).
func TestObfsHotPathAllocs(t *testing.T) {
	key := testObfsKey(t)
	cfg, err := NewObfsConfig("audio")
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewObfsState(key)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 200)
	dst := make([]byte, 0, 512)
	unwrapWire, err := obfsWrapPacket(nil, payload, cfg, state)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 512)
	var nonce [12]byte

	if n, unwrapErr := obfsUnwrapPacket(key, unwrapWire, plain, &nonce); unwrapErr != nil || n != len(payload) {
		t.Fatalf("baseline unwrap: n=%d err=%v", n, unwrapErr)
	}

	wrapAllocs := testing.AllocsPerRun(500, func() {
		if _, wrapErr := obfsWrapPacket(dst[:0], payload, cfg, state); wrapErr != nil {
			t.Fatalf("wrap: %v", wrapErr)
		}
	})
	if wrapAllocs > 0 {
		t.Fatalf("obfsWrapPacket allocations = %v, want 0", wrapAllocs)
	}

	unwrapAllocs := testing.AllocsPerRun(500, func() {
		if _, unwrapErr := obfsUnwrapPacket(key, unwrapWire, plain, &nonce); unwrapErr != nil {
			t.Fatalf("unwrap: %v", unwrapErr)
		}
	})
	if unwrapAllocs > 0 {
		t.Fatalf("obfsUnwrapPacket allocations = %v, want 0", unwrapAllocs)
	}
}
