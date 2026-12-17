// SPDX-License-Identifier: MIT
// obfs.go — WebRTC SRTP-like obfuscation for DTLS traffic
// Each UDP packet is wrapped in an RTP header making it indistinguishable
// from a real WebRTC OPUS audio stream to DPI systems.
//
// Packet format:
//   [RTP Header 12 bytes][ChaCha20-Poly1305 payload+tag][Padding 0-N bytes][PadLen 1 byte]
//
// The RTP header fields (SSRC + SeqNum + Timestamp) form the 12-byte AEAD
// nonce, so no separate nonce prefix is needed. The 12-byte header is the
// AEAD's associated data.
//
// Unwrap still recognizes a 24-byte (base + RFC 8285 one-byte-header
// extension) variant on receive by checking the X bit — that longer format
// existed briefly and some deployed servers may still send it — but this
// client always WRITES the plain 12-byte form.
//
// Zero padding is allowed on write (RFC 3550 §5.1): if the random padding
// draw is zero, the P bit is cleared and no PadLen byte is appended. The
// receive path has always accepted both P=0 and P=1 packets, so the change
// is one-way compatible with deployed servers.

package main

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

// ─── AEAD cache ───
//
// Keys are stored in a [wrapKeyLen]byte array so lookups do not allocate a
// string (the previous sync.Map keyed by string(key) allocated on every
// packet). The cache is process-wide: the wrap key is derived from the
// connection password and is the same for every worker.

var (
	aeadCacheMu sync.RWMutex
	aeadCache   = make(map[[wrapKeyLen]byte]cipher.AEAD)
)

func getAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes", wrapKeyLen)
	}
	var k [wrapKeyLen]byte
	copy(k[:], key)

	aeadCacheMu.RLock()
	aead, ok := aeadCache[k]
	aeadCacheMu.RUnlock()
	if ok {
		return aead, nil
	}

	created, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	aeadCacheMu.Lock()
	if existing, ok := aeadCache[k]; ok {
		aeadCacheMu.Unlock()
		return existing, nil
	}
	aeadCache[k] = created
	aeadCacheMu.Unlock()
	return created, nil
}

// ─── Replay window ───
//
// O(1) sliding-window replay protection, RFC 6479-style ring mask on
// replayWindowBits = 4096 sequence numbers: bitmap [64]uint64 (512 bytes
// inline, zero allocs on the hot path). Это тот же контракт, что у сервера
// (turnplus-server/internal/obfs/rtp.go и 02_CONTRACTS.md §2): знаковая дельта
// int16 (порог 0x8000), кольцевая позиция bitPos(seq) = seq & 4095, окно
// привязано к одному SSRC. Sequence numbers are uint16 and wrap around; a wrap
// from 0xffff to 0x0000 is correctly seen as +1. The zero value is ready to
// use.
//
// Окно в 4096 пакетов (а не 64) важно для downlink через VK TURN на мобильных
// сетях: при reordering/handover валидный пакет может отстать больше чем на
// 64 позиции, и слишком узкое окно давало бы ложный «старше окна» дроп.

const (
	replayWindowBits  = 4096
	replayWindowWords = replayWindowBits / 64
)

type replayWindow struct {
	mu          sync.Mutex
	ssrc        uint32
	highest     uint16
	bitmap      [replayWindowWords]uint64 // кольцевая маска: бит pos = seq&4095
	initialized bool
}

// bitPos — позиция sequence number в кольцевой маске.
func bitPos(seq uint16) uint { return uint(seq) & (replayWindowBits - 1) }

func (w *replayWindow) hasBit(pos uint) bool {
	return w.bitmap[pos>>6]&(uint64(1)<<(pos&63)) != 0
}

func (w *replayWindow) setBit(pos uint) {
	w.bitmap[pos>>6] |= uint64(1) << (pos & 63)
}

func (w *replayWindow) clearBit(pos uint) {
	w.bitmap[pos>>6] &^= uint64(1) << (pos & 63)
}

func (w *replayWindow) clearAll() {
	for i := range w.bitmap {
		w.bitmap[i] = 0
	}
}

// Reset возвращает окно в исходное (zero-value) состояние.
func (w *replayWindow) Reset() {
	w.mu.Lock()
	w.ssrc = 0
	w.highest = 0
	w.clearAll()
	w.initialized = false
	w.mu.Unlock()
}

// accept проверяет, является ли пакет свежим (не дубликатом и не слишком
// старым), и запоминает его. Порядок вызова в hot path: сначала AEAD-verify,
// потом accept — как и раньше.
func (w *replayWindow) accept(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy {
		return false
	}
	ssrc := binary.BigEndian.Uint32(wire[8:12])
	seq := binary.BigEndian.Uint16(wire[2:4])

	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.ssrc = ssrc
		w.highest = seq
		w.clearAll()
		w.setBit(bitPos(seq))
		w.initialized = true
		return true
	}
	if w.ssrc != ssrc {
		return false
	}

	diff := int(int16(seq - w.highest))
	switch {
	case diff > 0:
		// Пакет впереди окна. Слоты (highest+1 .. seq) теперь попадают в
		// окно, поэтому их старые биты надо погасить — иначе пакет с той же
		// кольцевой позицией будет ошибочно принят за дубликат. При прыжке
		// на окно и больше просто чистим маску целиком.
		advance := diff
		if advance >= replayWindowBits {
			w.clearAll()
		} else {
			for i := 1; i <= advance; i++ {
				w.clearBit(bitPos(w.highest + uint16(i)))
			}
		}
		w.highest = seq
		w.setBit(bitPos(seq))
		return true
	case diff == 0:
		return false // дубликат текущего highest
	default:
		behind := -diff
		if behind >= replayWindowBits {
			return false // старше окна
		}
		pos := bitPos(seq)
		if w.hasBit(pos) {
			return false // дубликат внутри окна
		}
		w.setBit(pos)
		return true
	}
}

// ─── Configuration ───

// ObfsConfig holds per-session obfuscation parameters.
type ObfsConfig struct {
	SSRC        uint32 // Synchronization Source — random per session
	PayloadType uint8  // RTP payload type (96 = H264/VP8 video, 111 = OPUS audio)
	PaddingMax  int    // Max random padding bytes appended (0 => always P=0)
	// UseExt enables the 24-byte RFC 8285 one-byte RTP header extension
	// (abs-send-time + transport-wide-cc). Automatically negotiated per server
	// by stealth_cap.go; false preserves the legacy 12-byte X=0 header.
	UseExt bool
}

// NewObfsConfig creates a config with random SSRC and sane defaults.
// mode: "audio" (OPUS-like, PT 111) or "video" (H264-like, PT 96).
func NewObfsConfig(mode string) (*ObfsConfig, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}

	pt := uint8(111)
	pad := 24
	if normalizeObfsMode(mode) == "video" {
		pt = 96
		pad = 60
	}

	return &ObfsConfig{
		SSRC:        binary.BigEndian.Uint32(buf[:]),
		PayloadType: pt,
		PaddingMax:  pad,
	}, nil
}

func normalizeObfsMode(mode string) string {
	if strings.EqualFold(strings.TrimSpace(mode), "audio") {
		return "audio"
	}
	return "video"
}

// ─── Buffered random for padding ───
//
// Padding bytes are drawn from a ChaCha20 stream seeded once with
// crypto/rand, so the per-packet hot path never touches the OS RNG.

const obfsRngBufSize = 128

type obfsRNG struct {
	c   *chacha20.Cipher
	buf [obfsRngBufSize]byte
	pos int
}

func newObfsRNG() (*obfsRNG, error) {
	var seed [32]byte
	var nonce [chacha20.NonceSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("obfs: rng seed: %w", err)
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("obfs: rng nonce: %w", err)
	}
	c, err := chacha20.NewUnauthenticatedCipher(seed[:], nonce[:])
	if err != nil {
		return nil, fmt.Errorf("obfs: rng cipher: %w", err)
	}
	return &obfsRNG{c: c, pos: obfsRngBufSize}, nil
}

func (r *obfsRNG) refill() {
	r.c.XORKeyStream(r.buf[:], r.buf[:])
	r.pos = 0
}

func (r *obfsRNG) nextByte() byte {
	if r.pos >= obfsRngBufSize {
		r.refill()
	}
	b := r.buf[r.pos]
	r.pos++
	return b
}

func (r *obfsRNG) fill(dst []byte) {
	for len(dst) > 0 {
		if r.pos >= obfsRngBufSize {
			r.refill()
		}
		n := copy(dst, r.buf[r.pos:])
		r.pos += n
		dst = dst[n:]
	}
}

// ─── Per-direction state (sequence + timestamp counters) ───

// ObfsState tracks monotonically increasing RTP sequence number and wall-clock
// RTP timestamp. It also caches the AEAD (so the hot path does not re-derive
// it) and owns the buffered padding RNG and the nonce scratch.
type ObfsState struct {
	mu                sync.Mutex
	initSeq           uint16
	initTs            uint32
	startTime         time.Time
	lastSendNs        int64
	lastTs            uint32
	lastTsChangeCount uint64
	hasLastTs         bool
	twccSeq           uint16
	count             uint64
	aead              cipher.AEAD
	rng               *obfsRNG
	nonce             [12]byte
}

// NewObfsState creates a state with random initial seq/ts, monotonic
// wall-clock origin, and the AEAD cached for the lifetime of the session.
func NewObfsState(key []byte) (*ObfsState, error) {
	if len(key) != wrapKeyLen {
		return nil, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	aead, err := getAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("obfs: cipher init: %w", err)
	}
	rng, err := newObfsRNG()
	if err != nil {
		return nil, err
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, err
	}
	return &ObfsState{
		initSeq:   binary.BigEndian.Uint16(buf[0:2]),
		initTs:    binary.BigEndian.Uint32(buf[2:6]),
		twccSeq:   binary.BigEndian.Uint16(buf[6:8]),
		startTime: time.Now(),
		count:     0,
		aead:      aead,
		rng:       rng,
	}, nil
}

// ─── Nonce derivation ───

// obfsBuildNonce deterministically fills dst with the 12-byte AEAD nonce from
// RTP fields:
//
//	[SSRC 4B][SeqNum 2B][0x00 0x00][Timestamp 4B]
func obfsBuildNonce(dst *[12]byte, ssrc uint32, seq uint16, ts uint32) {
	binary.BigEndian.PutUint32(dst[0:4], ssrc)
	binary.BigEndian.PutUint16(dst[4:6], seq)
	// dst[6], dst[7] = 0x00 — zero padding for unique nonce space
	binary.BigEndian.PutUint32(dst[8:12], ts)
}

// rtpHeaderLenFull is the base 12-byte RTP header plus a one-byte-header RTP
// extension (RFC 8285) carrying abs-send-time (3 bytes) and
// transport-wide-cc (2 bytes), padded to a 4-byte boundary — the same shape
// real WebRTC clients (and VK calls) send on essentially every packet.
// rtpHeaderLenLegacy is the bare 12-byte header (no extension), for
// compatibility with servers running before this extension was added.
const (
	rtpHeaderLenFull   = 24
	rtpHeaderLenLegacy = 12
	rtpExtMagic        = 0xBEDE

	// В реальном WebRTC большинство медиа-пакетов идут с P=0; случайный padding
	// добавляется лишь изредка (~15% мелких пакетов), а крупные (>=1100B) идут
	// без паддинга для безопасного мобильного PMTU.
	rtpPadChanceThreshold = 38 // 38/256 ≈ 14.8%
	rtpLargePayloadPMTU   = 1100
)

// obfsHasExtHeader reports whether wire begins with a valid 24-byte RFC 8285
// one-byte RTP extension header (X=1, profile 0xBEDE, length 2 words).
func obfsHasExtHeader(wire []byte) bool {
	return len(wire) >= rtpHeaderLenFull+1 &&
		wire[0]&0x10 != 0 &&
		binary.BigEndian.Uint16(wire[12:14]) == rtpExtMagic &&
		binary.BigEndian.Uint16(wire[14:16]) == 2
}

// ─── Wrap (encrypt + add RTP header) ───

// obfsWrapPacket wraps a plaintext payload into an RTP-like packet with
// authenticated encryption, wall-clock RTP timestamps, realistic M-bit and
// sparse P=1 padding. Always writes the 12-byte base RTP header (X=0) for
// compatibility with all deployed servers (including legacy wdtt-server that
// hardcodes 12-byte header).
func obfsWrapPacket(dst, payload []byte, cfg *ObfsConfig, state *ObfsState) ([]byte, error) {
	if state == nil || state.aead == nil {
		return nil, errors.New("obfs: nil state")
	}
	if cfg == nil {
		return nil, errors.New("obfs: nil config")
	}
	if len(payload) == 0 {
		return nil, errors.New("obfs: empty payload")
	}

	state.mu.Lock()
	if state.startTime.IsZero() {
		state.startTime = time.Now()
	}
	elapsed := time.Since(state.startTime)
	if elapsed < 0 {
		elapsed = 0
	}
	elapsedNs := elapsed.Nanoseconds()

	c := state.count
	state.count++

	seq := state.initSeq + uint16(c)

	// Wall-clock RTP timestamp:
	//   - video (PT 96, 90 kHz): кадры ~33.333 мс (30 fps -> шаг 3000 тиков);
	//   - audio (PT 111, 48 kHz): кадры 20 мс (50 fps -> шаг 960 тиков).
	var ts uint32
	if cfg.PayloadType == 96 {
		frame := uint64(elapsedNs / int64(33333*time.Microsecond))
		ts = state.initTs + uint32(frame*3000)
	} else {
		frame := uint64(elapsedNs / int64(20*time.Millisecond))
		ts = state.initTs + uint32(frame*960)
	}

	// Гарантия монотонности и уникальности AEAD-nonce: seq зацикливается каждые
	// 65536 пакетов, поэтому если за один тик прошло >=32768 пакетов без смены
	// ts — принудительно сдвигаем ts на +1.
	newFrame := false
	if state.hasLastTs {
		if int32(ts-state.lastTs) < 0 {
			ts = state.lastTs
		}
		if ts == state.lastTs && c-state.lastTsChangeCount >= 32768 {
			ts = state.lastTs + 1
		}
		if ts != state.lastTs {
			newFrame = true
			state.lastTs = ts
			state.lastTsChangeCount = c
		}
	} else {
		state.lastTs = ts
		state.lastTsChangeCount = c
		state.hasLastTs = true
	}

	// Marker bit (M=1): первый пакет, выход из тишины >100 мс (RFC 3551)
	// или граница видеокадра (смена ts в video-режиме).
	afterSilence := c == 0 || (state.lastSendNs > 0 && elapsedNs-state.lastSendNs > 100_000_000)
	marker := afterSilence || (cfg.PayloadType == 96 && newFrame)
	state.lastSendNs = elapsedNs

	obfsBuildNonce(&state.nonce, cfg.SSRC, seq, ts)
	nonce := state.nonce[:]

	// Реалистичный WebRTC padding: крупные пакеты (>=1100B) всегда P=0 (PMTU),
	// мелкие — ~85% P=0 и ~15% P=1 со случайным хвостом 1..PaddingMax.
	padRand := 0
	effPadMax := cfg.PaddingMax
	if len(payload) >= rtpLargePayloadPMTU {
		effPadMax = 0
	}
	if effPadMax > 0 && state.rng.nextByte() < rtpPadChanceThreshold {
		padRand = 1 + int(state.rng.nextByte())%effPadMax
	}
	padTotal := 0
	if padRand > 0 {
		padTotal = padRand + 1
	}

	headerLen := rtpHeaderLenLegacy
	if cfg.UseExt {
		headerLen = rtpHeaderLenFull
	}
	outLen := headerLen + len(payload) + chacha20poly1305.Overhead + padTotal
	if cap(dst) < outLen {
		dst = make([]byte, outLen)
	} else {
		dst = dst[:outLen]
	}
	out := dst

	// RTP Base Header (12 bytes; +12-byte RFC 8285 extension when cfg.UseExt is enabled).
	out[0] = 0x80 // V=2, P=0, X=0, CC=0
	if padTotal > 0 {
		out[0] |= 0x20 // P=1
	}
	if cfg.UseExt {
		out[0] |= 0x10 // X=1 RFC 8285 one-byte header extension
	}
	ptByte := cfg.PayloadType & 0x7F
	if marker {
		ptByte |= 0x80 // M=1
	}
	out[1] = ptByte
	binary.BigEndian.PutUint16(out[2:4], seq)
	binary.BigEndian.PutUint32(out[4:8], ts)
	binary.BigEndian.PutUint32(out[8:12], cfg.SSRC)

	if cfg.UseExt {
		// RFC 8285 one-byte extension: abs-send-time (ID=3, 3B) + transport-wide-cc (ID=5, 2B) + 1B pad.
		now := time.Now()
		twcc := state.twccSeq
		state.twccSeq++
		binary.BigEndian.PutUint16(out[12:14], rtpExtMagic)
		binary.BigEndian.PutUint16(out[14:16], 2)
		out[16] = 0x32
		sec := uint64(now.Unix())
		nsec := uint64(now.Nanosecond())
		ast := ((sec << 18) | ((nsec << 18) / 1_000_000_000)) & 0xFFFFFF
		out[17] = byte(ast >> 16)
		out[18] = byte(ast >> 8)
		out[19] = byte(ast)
		out[20] = 0x51
		binary.BigEndian.PutUint16(out[21:23], twcc)
		out[23] = 0x00
	}

	sealed := state.aead.Seal(out[headerLen:headerLen], nonce, payload, out[:headerLen])

	if padTotal > 0 {
		padStart := headerLen + len(sealed)
		state.rng.fill(out[padStart : padStart+padRand])
		// Last byte = total padding count (RFC 3550 §5.1).
		out[outLen-1] = byte(padTotal)
	}
	state.mu.Unlock()

	return out, nil
}

// ─── Unwrap (strip RTP header + decrypt) ───

// obfsUnwrapPacket strips the RTP header+extension, removes padding, and
// decrypts the payload. Returns number of plaintext bytes written to dst.
//
// nonce is an optional caller-owned scratch buffer (12 bytes) reused across
// packets so the hot path does not allocate; nil is allowed for one-off calls
// (тогда буфер создаётся на холодном пути).
func obfsUnwrapPacket(key, wire, dst []byte, nonce *[12]byte) (int, error) {
	if nonce == nil {
		var local [12]byte
		return obfsUnwrapPacketNonce(key, wire, dst, &local)
	}
	return obfsUnwrapPacketNonce(key, wire, dst, nonce)
}

// obfsUnwrapPacketNonce — горячий путь: nonce всегда не nil.
func obfsUnwrapPacketNonce(key, wire, dst []byte, nonce *[12]byte) (int, error) {
	if len(key) != wrapKeyLen {
		return 0, fmt.Errorf("obfs: key must be %d bytes (got %d)", wrapKeyLen, len(key))
	}
	if len(wire) < rtpHeaderLenLegacy+1 { // minimum: bare 12-byte header + at least 1 byte
		return 0, errors.New("obfs: packet too short")
	}

	// Validate RTP version
	if (wire[0] >> 6) != 2 {
		return 0, errors.New("obfs: not RTP v2")
	}

	// Header length is determined by the X bit (extension present) of the
	// INCOMING packet, not by our own LegacyHeader config — this lets a
	// single client transparently talk to both old (12-byte, no extension)
	// and new (24-byte, with extension) servers without needing to know in
	// advance which one it's receiving from.
	headerLen := rtpHeaderLenLegacy
	if wire[0]&0x10 != 0 { // X bit
		headerLen = rtpHeaderLenFull
	}
	if len(wire) < headerLen+1 {
		return 0, errors.New("obfs: packet too short for declared extension")
	}

	// Extract RTP fields for nonce
	seq := binary.BigEndian.Uint16(wire[2:4])
	ts := binary.BigEndian.Uint32(wire[4:8])
	ssrc := binary.BigEndian.Uint32(wire[8:12])

	// Handle padding (P bit). P=0 is accepted and means no padding bytes at all.
	payloadEnd := len(wire)
	if wire[0]&0x20 != 0 {
		padLen := int(wire[len(wire)-1])
		if padLen == 0 || padLen > payloadEnd-headerLen {
			return 0, fmt.Errorf("obfs: invalid padding length %d", padLen)
		}
		payloadEnd -= padLen
	}

	ciphertextLen := payloadEnd - headerLen
	if ciphertextLen <= chacha20poly1305.Overhead {
		return 0, errors.New("obfs: no payload after stripping header/padding")
	}
	if ciphertextLen-chacha20poly1305.Overhead > len(dst) {
		return 0, errors.New("obfs: dst buffer too small")
	}

	// Build nonce and decrypt
	obfsBuildNonce(nonce, ssrc, seq, ts)
	aead, err := getAEAD(key)
	if err != nil {
		return 0, fmt.Errorf("obfs: cipher init: %w", err)
	}
	plain, err := aead.Open(dst[:0], nonce[:], wire[headerLen:payloadEnd], wire[:headerLen])
	if err != nil {
		return 0, fmt.Errorf("obfs: auth: %w", err)
	}

	return len(plain), nil
}

// ─── Detection ───

// obfsIsRTPPacket checks if a raw UDP packet looks like our obfuscated RTP.
// Used by the server and client to reject non-obfuscated packets.
func obfsIsRTPPacket(wire []byte) bool {
	if len(wire) < rtpHeaderLenLegacy+1 {
		return false
	}
	// RTP version must be 2
	if (wire[0] >> 6) != 2 {
		return false
	}
	// Our payload types: 111 (audio) or 96 (video)
	pt := wire[1] & 0x7F
	return pt == 111 || pt == 96
}
