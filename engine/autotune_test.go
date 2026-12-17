package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPickBestAutoTuneResultPrefersRawAndUdpOnTie(t *testing.T) {
	results := []autoTuneResult{
		{Candidate: autoTuneCandidate{Mode: autoTuneModeVpnDtls, Transport: turnTransportTCP, Obfs: "audio"}, OK: true, RTTMs: 65},
		{Candidate: autoTuneCandidate{Mode: autoTuneModeRaw, Transport: turnTransportUDP, Obfs: "audio"}, OK: true, RTTMs: 70},
		{Candidate: autoTuneCandidate{Mode: autoTuneModeRaw, Transport: turnTransportTCP, Obfs: "audio"}, OK: true, RTTMs: 68},
	}
	best, ok := pickBestAutoTuneResult(results)
	if !ok {
		t.Fatalf("expected best result")
	}
	if best.Candidate.Mode != autoTuneModeRaw || best.Candidate.Transport != turnTransportUDP {
		t.Fatalf("expected rawtun/udp, got %+v", best.Candidate)
	}
}

func TestPickBestAutoTuneResultPrefersMuchFasterTCP(t *testing.T) {
	results := []autoTuneResult{
		{Candidate: autoTuneCandidate{Mode: autoTuneModeRaw, Transport: turnTransportUDP, Obfs: "audio"}, OK: true, RTTMs: 180},
		{Candidate: autoTuneCandidate{Mode: autoTuneModeRaw, Transport: turnTransportTCP, Obfs: "audio"}, OK: true, RTTMs: 55},
	}
	best, ok := pickBestAutoTuneResult(results)
	if !ok {
		t.Fatalf("expected best result")
	}
	if best.Candidate.Transport != turnTransportTCP {
		t.Fatalf("expected tcp when RTT is much lower, got %+v", best.Candidate)
	}
}

func TestRunAutoTuneModeUDPFailTCPSucceeds(t *testing.T) {
	oldProber := autoTuneProbeGroupFunc
	defer func() { autoTuneProbeGroupFunc = oldProber }()

	cachePath := t.TempDir() + "/creds.json"
	if err := saveRemoteCredsCache(cachePath, remoteCredsPayload{
		Hashes: map[string]remoteCredsEntry{
			"abcd1234abcd1234": {User: "u", Pass: "p", URLs: []string{"turn:1.2.3.4:3478?transport=udp"}, Exp: 4102444800},
		},
	}, time.Now()); err != nil {
		t.Fatalf("saveRemoteCredsCache: %v", err)
	}

	autoTuneProbeGroupFunc = func(_ context.Context, _ *Credentials, group autoTuneGroup, _ int, _ int) []autoTuneResult {
		out := make([]autoTuneResult, 0, len(group.Candidates))
		for _, c := range group.Candidates {
			if group.Transport == turnTransportTCP && c.Mode == autoTuneModeVpnDirect {
				out = append(out, autoTuneResult{Candidate: c, OK: true, RTTMs: 62, Detail: "OK"})
			} else {
				out = append(out, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: "timeout"})
			}
		}
		return out
	}

	key, err := deriveWrapKey("secret-pass")
	if err != nil {
		t.Fatalf("deriveWrapKey: %v", err)
	}
	cfg := autoTuneConfig{
		PeerHost: "203.0.113.10",
		Ports:    map[string]int{"dtls": 56000, "direct": 56002, "raw": 56003},
		TP:       &TurnParams{WrapKey: key, ObfsMode: "audio"},
		Password: "secret-pass",
		DeviceID: "dev1",
		DNS:      "yandex",
		CredsCfg: remoteCredsConfig{URL: "https://creds.example.com/v1/creds", CachePath: cachePath},
	}

	var code int
	out := captureStdout(t, func() {
		code = runAutoTuneMode(context.Background(), cfg)
	})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; stdout=%s", code, out)
	}
	if !strings.Contains(out, "AUTOTUNE_DONE|ok|vpn_direct|tcp|audio|62|yandex|") {
		t.Fatalf("unexpected AUTOTUNE_DONE: %s", out)
	}
	if strings.Contains(out, "secret-pass") {
		t.Fatalf("password leaked into stdout: %s", out)
	}
}

func TestRunAutoTuneModeFallsBackToVideoWhenAudioFails(t *testing.T) {
	oldProber := autoTuneProbeGroupFunc
	defer func() { autoTuneProbeGroupFunc = oldProber }()

	cachePath := t.TempDir() + "/creds.json"
	if err := saveRemoteCredsCache(cachePath, remoteCredsPayload{
		Hashes: map[string]remoteCredsEntry{
			"abcd1234abcd1234": {User: "u", Pass: "p", URLs: []string{"turn:1.2.3.4:3478?transport=udp"}, Exp: 4102444800},
		},
	}, time.Now()); err != nil {
		t.Fatalf("saveRemoteCredsCache: %v", err)
	}

	var seenObfs []string
	autoTuneProbeGroupFunc = func(_ context.Context, _ *Credentials, group autoTuneGroup, _ int, _ int) []autoTuneResult {
		seenObfs = append(seenObfs, group.Obfs)
		out := make([]autoTuneResult, 0, len(group.Candidates))
		for _, c := range group.Candidates {
			if c.Obfs == "video" && c.Transport == turnTransportTCP && c.Mode == autoTuneModeRaw {
				out = append(out, autoTuneResult{Candidate: c, OK: true, RTTMs: 91, Detail: "OK"})
			} else {
				out = append(out, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: "blocked"})
			}
		}
		return out
	}

	key, _ := deriveWrapKey("secret-pass")
	cfg := autoTuneConfig{
		PeerHost: "203.0.113.10",
		Ports:    map[string]int{"dtls": 56000, "direct": 56002, "raw": 56003},
		TP:       &TurnParams{WrapKey: key, ObfsMode: "audio"},
		Password: "secret-pass",
		DeviceID: "dev1",
		DNS:      "operator",
		CredsCfg: remoteCredsConfig{URL: "https://creds.example.com/v1/creds", CachePath: cachePath},
	}

	var code int
	out := captureStdout(t, func() {
		code = runAutoTuneMode(context.Background(), cfg)
	})
	if code != 0 {
		t.Fatalf("expected exit 0, got %d; out=%s", code, out)
	}
	if !strings.Contains(out, "AUTOTUNE_DONE|ok|rawtun|tcp|video|91|operator|") {
		t.Fatalf("expected video fallback AUTOTUNE_DONE, got %s", out)
	}
}
