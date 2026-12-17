package main

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestProbeDirectPeer_SuccessAndTimeout(t *testing.T) {
	wrapKey, err := deriveWrapKey("test-direct-password-123")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}

	// Поднимаем фейковый UDP-сервер, отвечающий QWDTT-DIAG-OK/1 с зеркалом X-бита.
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srvConn.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 1700)
		plain := make([]byte, 1700)
		var nonce [12]byte
		state, _ := NewObfsState(wrapKey)
		for {
			n, addr, rErr := srvConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			raw := buf[:n]
			if !obfsIsRTPPacket(raw) {
				continue
			}
			m, uErr := obfsUnwrapPacket(wrapKey, raw, plain, &nonce)
			if uErr != nil {
				continue
			}
			if len(plain[:m]) <= len(diagReqMagicPrefix) {
				continue
			}
			var req struct {
				N string `json:"n"`
			}
			if err := json.Unmarshal(plain[len(diagReqMagicPrefix):m], &req); err != nil || req.N == "" {
				continue
			}
			replyBody, _ := json.Marshal(struct {
				N  string `json:"n"`
				St string `json:"st"`
			}{N: req.N, St: "ok"})
			replyPlain := append(append([]byte{}, diagReplyMagicPrefix...), replyBody...)
			cfg, _ := NewObfsConfig("video")
			cfg.UseExt = obfsHasExtHeader(raw)
			wire, wErr := obfsWrapPacket(nil, replyPlain, cfg, state)
			if wErr == nil {
				_, _ = srvConn.WriteToUDP(wire, addr)
			}
		}
	}()

	peer := srvConn.LocalAddr().(*net.UDPAddr)
	res := probeDirectPeer(context.Background(), peer, wrapKey, "video", 800*time.Millisecond)
	if !res.OK {
		t.Fatalf("expected probeDirectPeer OK, got %+v", res)
	}
	if !res.UseExt {
		t.Fatalf("expected UseExt=true on mirrored X-bit reply, got %+v", res)
	}
	if res.RTTMs < 1 {
		t.Fatalf("expected RTTMs >= 1, got %d", res.RTTMs)
	}

	// Закрываем сервер — проба должна быстро вернуть OK=false по таймауту (имитация БС).
	_ = srvConn.Close()
	<-srvDone

	silentConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP silent: %v", err)
	}
	defer silentConn.Close()

	resTimeout := probeDirectPeer(context.Background(), silentConn.LocalAddr().(*net.UDPAddr), wrapKey, "video", 250*time.Millisecond)
	if resTimeout.OK {
		t.Fatalf("expected probeDirectPeer timeout OK=false, got %+v", resTimeout)
	}
}
