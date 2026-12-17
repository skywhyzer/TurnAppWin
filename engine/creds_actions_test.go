package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFormatCredsCheckSanitizesAndNormalizes(t *testing.T) {
	got := formatCredsCheck("ok", 2, 1796400000, 42, "TURN Allocate успешен")
	if got != "CREDS_CHECK|ok|2|1796400000|42|TURN Allocate успешен" {
		t.Fatalf("unexpected format: %q", got)
	}
	sanitized := formatCredsCheck("bad", -1, -5, -1, "err | https://x.example/v1/creds?key=secret\nnext")
	if !strings.HasPrefix(sanitized, "CREDS_CHECK|error|0|0|-1|") ||
		strings.Contains(sanitized, "secret") ||
		strings.Contains(sanitized, "\n") ||
		strings.Count(sanitized, "|") != 5 {
		t.Fatalf("sanitization failed: %q", sanitized)
	}
}

func TestRunCheckCredsModeEmptySuccessAndTurnError(t *testing.T) {
	origProbe := probeTURNWithCredsFunc
	defer func() { probeTURNWithCredsFunc = origProbe }()

	emptyPath := filepath.Join(t.TempDir(), "missing.json")
	var exitCode int
	out := captureStdout(t, func() {
		exitCode = runCheckCredsMode(context.Background(), emptyPath, &TurnParams{Transport: turnTransportUDP})
	})
	if exitCode != 1 || !strings.Contains(out, "CREDS_CHECK|empty|0|0|-1|") {
		t.Fatalf("empty check: exit=%d out=%q", exitCode, out)
	}

	const code = "CheckCode_12345678"
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)
	cachePath := filepath.Join(t.TempDir(), "creds.json")
	exp := time.Now().Add(4 * time.Hour).Unix()
	err := saveRemoteCredsCache(cachePath, remoteCredsPayload{
		Hashes: map[string]remoteCredsEntry{
			code: {User: "1:2", Pass: "p", URLs: []string{"turn:1.2.3.4:19302"}, Exp: exp},
		},
	}, time.Now())
	if err != nil {
		t.Fatalf("saveRemoteCredsCache: %v", err)
	}

	probeTURNWithCredsFunc = func(_ context.Context, _ *TurnParams, u, p string, urls []string, _ int) error {
		if u != "1:2" || p != "p" || len(urls) != 1 {
			return errors.New("unexpected creds passed")
		}
		return nil
	}
	out = captureStdout(t, func() {
		exitCode = runCheckCredsMode(context.Background(), cachePath, &TurnParams{Transport: turnTransportUDP})
	})
	if exitCode != 0 || !strings.Contains(out, "CREDS_CHECK|ok|1|") {
		t.Fatalf("ok check: exit=%d out=%q", exitCode, out)
	}

	probeTURNWithCredsFunc = func(_ context.Context, _ *TurnParams, _, _ string, _ []string, _ int) error {
		return errors.New("TURN Allocate: i/o timeout")
	}
	out = captureStdout(t, func() {
		exitCode = runCheckCredsMode(context.Background(), cachePath, &TurnParams{Transport: turnTransportUDP})
	})
	if exitCode != 1 || !strings.Contains(out, "CREDS_CHECK|error|1|") || !strings.Contains(out, "i/o timeout") {
		t.Fatalf("error check: exit=%d out=%q", exitCode, out)
	}
}

func TestRunRefreshCredsModeHealthyAndDeniedFallbackOn401(t *testing.T) {
	const code = "RefreshMode_1"
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)
	exp := time.Now().Add(5 * time.Hour).Unix()

	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "10:20", Pass: "pp", URLs: []string{"turn:5.6.7.8:19302"}, Exp: exp},
		})
	}))
	defer srvOK.Close()

	cachePath := filepath.Join(t.TempDir(), "creds.json")
	var exitCode int
	out := captureStdout(t, func() {
		exitCode = runRefreshCredsMode(context.Background(), remoteCredsConfig{
			URL:       srvOK.URL + "/v1/creds",
			CachePath: cachePath,
		})
	})
	if exitCode != 0 || !strings.Contains(out, "CREDS_STATE|ok|1|") {
		t.Fatalf("healthy refresh: exit=%d out=%q", exitCode, out)
	}

	srv401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv401.Close()

	out = captureStdout(t, func() {
		exitCode = runRefreshCredsMode(context.Background(), remoteCredsConfig{
			URL:       srv401.URL + "/v1/creds",
			CachePath: filepath.Join(t.TempDir(), "unused.json"),
		})
	})
	if exitCode != 1 || strings.Contains(out, "|fallback") || !strings.Contains(out, "HTTP 401") {
		t.Fatalf("401 must fail without fallback: exit=%d out=%q", exitCode, out)
	}
}
