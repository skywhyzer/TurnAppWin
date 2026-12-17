package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDescribeStdinLineMasksSecrets(t *testing.T) {
	payload := base64.StdEncoding.EncodeToString([]byte(`{"u":"secret-user","p":"secret-pass","urls":["turn:1.1.1.1:3478"]}`))
	turnLine := "TURN_CREDS|secretcode|" + payload
	desc := describeStdinLine(turnLine)
	if strings.Contains(desc, "secret-user") || strings.Contains(desc, "secret-pass") || strings.Contains(desc, payload) {
		t.Fatalf("payload TURN_CREDS утёк в лог-описание: %q", desc)
	}
	if !strings.Contains(desc, "TURN_CREDS") {
		t.Fatalf("факт поступления команды должен логироваться: %q", desc)
	}

	captchaLine := "CAPTCHA_RESULT|vk-captcha-secret-token"
	desc = describeStdinLine(captchaLine)
	if strings.Contains(desc, "vk-captcha-secret-token") {
		t.Fatalf("токен капчи утёк в лог-описание: %q", desc)
	}

	for _, safe := range []string{"PAUSE", "RESUME", "STOP", "CREDS_REFRESH", "SCREEN_OFF"} {
		if got := describeStdinLine(safe); got != safe {
			t.Errorf("describeStdinLine(%q) = %q, want %q", safe, got, safe)
		}
	}
}

func TestMaskPeerAddr(t *testing.T) {
	cases := []struct {
		in       string
		contains string
		wantPort string
	}{
		{"203.0.113.77:56000", "203.0.113.77", ":56000"},
		{"[2001:db8::42]:443", "2001:db8::42", ":443"},
	}
	for _, tc := range cases {
		got := maskPeerAddr(tc.in)
		if strings.Contains(got, tc.contains) {
			t.Errorf("maskPeerAddr(%q) = %q — хост не замаскирован", tc.in, got)
		}
		if !strings.Contains(got, tc.wantPort) {
			t.Errorf("maskPeerAddr(%q) = %q — потерян порт %q", tc.in, got, tc.wantPort)
		}
	}
	if got := maskPeerAddr("server.example.com:56000"); strings.Contains(got, "server.example.com") {
		t.Fatalf("maskPeerAddr не замаскировал хост: %q", got)
	}
	if got := maskPeerAddr(""); got != "***" {
		t.Fatalf("maskPeerAddr(\"\") = %q, want ***", got)
	}
}

func TestMaskDeviceID(t *testing.T) {
	const id = "abcdef1234567890"
	got := maskDeviceID(id)
	if strings.Contains(got, id) {
		t.Fatalf("Device ID не замаскирован: %q", got)
	}
	if !strings.HasPrefix(got, "abcd") {
		t.Fatalf("маска должна сохранять короткий префикс: %q", got)
	}
	if maskDeviceID("unknown") != "unknown" {
		t.Fatal("дефолтный unknown не нужно маскировать")
	}
	if maskDeviceID("") != "" {
		t.Fatal("пустой device id остаётся пустым")
	}
}

func TestShouldPrintWireGuardFrame(t *testing.T) {
	if !shouldPrintWireGuardFrame("vpn") {
		t.Fatal("в VPN-режиме WG-конфиг обязан печататься в stdout (транспорт для Kotlin)")
	}
	if shouldPrintWireGuardFrame("socks") {
		t.Fatal("в SOCKS-режиме WG-рамка Kotlin не читается и печататься не должна")
	}
	if shouldPrintWireGuardFrame("rawtun") {
		t.Fatal("в rawtun WG-рамка не печатается")
	}
}

func TestRunPingTriesAllRelays(t *testing.T) {
	peer := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 56000}
	tp := &TurnParams{Transport: turnTransportUDP}
	health := newTurnHealth()

	t.Run("succeeds on second relay", func(t *testing.T) {
		var seenIdx []int
		rtt, err := runPingAcrossHashesAndRelays(
			context.Background(),
			[]string{"hash-1"},
			tp,
			peer,
			func(ctx context.Context, hash string) (*Credentials, error) {
				return &Credentials{
					User:     "u",
					Pass:     "p",
					TurnURLs: []string{"turn:192.0.2.1:3478", "turn:192.0.2.2:3478", "turn:192.0.2.3:3478"},
				}, nil
			},
			func(ctx context.Context, tp *TurnParams, peer *net.UDPAddr, creds *Credentials, opts pingOptions) (int64, error) {
				seenIdx = append(seenIdx, opts.Idx)
				if opts.Health != health || opts.DeviceID != "dev-1" || opts.Password != "pw" {
					t.Fatalf("unexpected pingOptions: %+v", opts)
				}
				if opts.Idx == 0 {
					return 0, errors.New("relay 0 failed")
				}
				return 42, nil
			},
			health,
			"dev-1",
			"pw",
		)
		if err != nil || rtt != 42 {
			t.Fatalf("got (%d, %v), want (42, nil)", rtt, err)
		}
		if len(seenIdx) != 2 || seenIdx[0] != 0 || seenIdx[1] != 1 {
			t.Fatalf("tried relay indices = %v, want [0 1]", seenIdx)
		}
	})

	t.Run("caps at 3 relays and formats single vs multi hash errors", func(t *testing.T) {
		var calls int
		_, err1 := runPingAcrossHashesAndRelays(
			context.Background(),
			[]string{"hash-1"},
			tp,
			peer,
			func(ctx context.Context, hash string) (*Credentials, error) {
				return &Credentials{
					User:     "u",
					Pass:     "p",
					TurnURLs: []string{"turn:192.0.2.1:3478", "turn:192.0.2.2:3478", "turn:192.0.2.3:3478", "turn:192.0.2.4:3478"},
				}, nil
			},
			func(ctx context.Context, tp *TurnParams, peer *net.UDPAddr, creds *Credentials, opts pingOptions) (int64, error) {
				calls++
				return 0, errors.New("timeout")
			},
			health,
			"dev-1",
			"pw",
		)
		if err1 == nil || calls != 3 {
			t.Fatalf("single hash: calls=%d err=%v, want calls=3 and non-nil err", calls, err1)
		}
		line1 := formatPingErrorLine(1, err1)
		if !strings.HasPrefix(line1, "PING_ERROR|Last error: ") || strings.Contains(line1, "All hashes failed") {
			t.Fatalf("single-hash error line = %q", line1)
		}

		calls = 0
		_, err2 := runPingAcrossHashesAndRelays(
			context.Background(),
			[]string{"hash-1", "hash-2"},
			tp,
			peer,
			func(ctx context.Context, hash string) (*Credentials, error) {
				return &Credentials{
					User:     "u",
					Pass:     "p",
					TurnURLs: []string{"turn:192.0.2.1:3478", "turn:192.0.2.2:3478"},
				}, nil
			},
			func(ctx context.Context, tp *TurnParams, peer *net.UDPAddr, creds *Credentials, opts pingOptions) (int64, error) {
				calls++
				return 0, errors.New("timeout")
			},
			health,
			"dev-1",
			"pw",
		)
		if err2 == nil || calls != 4 {
			t.Fatalf("multi hash: calls=%d err=%v, want calls=4 and non-nil err", calls, err2)
		}
		line2 := formatPingErrorLine(2, err2)
		if !strings.HasPrefix(line2, "PING_ERROR|All hashes failed. Last error: ") {
			t.Fatalf("multi-hash error line = %q", line2)
		}
	})
}

func TestHandlePinTurnCommand(t *testing.T) {
	// nil health не должен паниковать.
	handlePinTurnCommand(nil, "PIN_TURN 192.0.2.10")

	h := newTurnHealth()
	handlePinTurnCommand(h, "PIN_TURN 192.0.2.10")
	if got := h.pinned(); got != "192.0.2.10" {
		t.Fatalf("pinned after space command = %q, want 192.0.2.10", got)
	}

	handlePinTurnCommand(h, "PIN_TURN|198.51.100.20:3478")
	if got := h.pinned(); got != "198.51.100.20" {
		t.Fatalf("pinned after pipe command = %q, want 198.51.100.20", got)
	}

	handlePinTurnCommand(h, "PIN_TURN|")
	if got := h.pinned(); got != "" {
		t.Fatalf("pinned after empty clear = %q, want empty", got)
	}
}

func TestRunDirectPingProbe(t *testing.T) {
	if res := runDirectPingProbe(context.Background(), "", "pw", "video", 200*time.Millisecond); res.OK || res.Reason != "missing_peer" {
		t.Fatalf("empty peer: got %+v", res)
	}
	if res := runDirectPingProbe(context.Background(), "127.0.0.1:56002", "", "video", 200*time.Millisecond); res.OK || res.Reason != "missing_password" {
		t.Fatalf("empty password: got %+v", res)
	}
	if res := runDirectPingProbe(context.Background(), "bad-addr-no-port", "pw", "video", 200*time.Millisecond); res.OK || res.Reason == "" {
		t.Fatalf("bad peer addr: got %+v", res)
	}

	const password = "test-ping-direct-password"
	wrapKey, err := deriveWrapKey(password)
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}

	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srvConn.Close()

	go func() {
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
			if uErr != nil || len(plain[:m]) <= len(diagReqMagicPrefix) {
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
			if wire, wErr := obfsWrapPacket(nil, replyPlain, cfg, state); wErr == nil {
				_, _ = srvConn.WriteToUDP(wire, addr)
			}
		}
	}()

	res := runDirectPingProbe(context.Background(), srvConn.LocalAddr().String(), password, "video", time.Second)
	if !res.OK || res.RTTMs < 1 {
		t.Fatalf("expected OK probe, got %+v", res)
	}
}
