package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCredsCacheSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub", "creds_cache.json")
	now := time.Now().UTC().Truncate(time.Second)

	validCode := "42nUJNfMPMScmms59ApD9VS5NWfGfbRqqAKFY2ekDprxIbGN6R7FS7DD"
	soonExpiring := "SoonExpCode_1234567890"
	alreadyExpired := "ExpiredCode_1234567890"
	invalidateInjectedTurnCreds(validCode)
	invalidateInjectedTurnCreds(soonExpiring)
	invalidateInjectedTurnCreds(alreadyExpired)
	defer invalidateInjectedTurnCreds(validCode)

	payload := remoteCredsPayload{
		Hashes: map[string]remoteCredsEntry{
			"https://calls.myteam.mail.ru/join/" + validCode: {
				User: "1796420000:1",
				Pass: "pass-ok",
				URLs: []string{"turn:90.156.236.100:19302"},
				Exp:  now.Add(4 * time.Hour).Unix(),
			},
			soonExpiring: {
				User: "1796400060:2",
				Pass: "pass-soon",
				URLs: []string{"turn:90.156.236.101:19302"},
				Exp:  now.Add(60 * time.Second).Unix(), // < credsCacheMinRemaining
			},
			alreadyExpired: {
				User: "1796399000:3",
				Pass: "pass-old",
				URLs: []string{"turn:90.156.236.102:19302"},
				Exp:  now.Add(-5 * time.Minute).Unix(),
			},
		},
	}

	if err := saveRemoteCredsCache(cachePath, payload, now); err != nil {
		t.Fatalf("saveRemoteCredsCache: %v", err)
	}

	// Загружаем при том же now: validCode и soonExpiring сохранились, но при загрузке
	// soonExpiring отсеется из-за буфера credsCacheMinRemaining (2 мин).
	codes, n, minExp, savedAt, err := loadRemoteCredsCache(cachePath, now)
	if err != nil {
		t.Fatalf("loadRemoteCredsCache: %v", err)
	}
	if n != 1 || len(codes) != 1 || codes[0] != validCode {
		t.Fatalf("codes=%v n=%d want [%s]", codes, n, validCode)
	}
	if minExp != now.Add(4*time.Hour).Unix() {
		t.Fatalf("minExp=%d want %d", minExp, now.Add(4*time.Hour).Unix())
	}
	if savedAt != now.Unix() {
		t.Fatalf("savedAt=%d want %d", savedAt, now.Unix())
	}
	u, p, urls, ok := getInjectedTurnCreds(validCode)
	if !ok || u != "1796420000:1" || p != "pass-ok" || len(urls) != 1 {
		t.Fatalf("injected creds missing or mismatched: ok=%v u=%q p=%q urls=%v", ok, u, p, urls)
	}
	if _, _, _, ok := getInjectedTurnCreds(soonExpiring); ok {
		t.Fatalf("soon-expiring entry must not be loaded into RAM")
	}
}

func TestCredsCacheMissingAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.json")
	codes, n, minExp, savedAt, err := loadRemoteCredsCache(missing, time.Now())
	if err != nil || n != 0 || len(codes) != 0 || minExp != 0 || savedAt != 0 {
		t.Fatalf("missing file: got codes=%v n=%d minExp=%d savedAt=%d err=%v", codes, n, minExp, savedAt, err)
	}

	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	if _, _, _, _, err := loadRemoteCredsCache(corrupt, time.Now()); err == nil {
		t.Fatal("expected JSON error for corrupt cache file")
	}
}

func TestFetchRemoteCredsPersistsCacheForOfflineLoad(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "creds.json")
	code := "OfflineReadyCode_99887766"
	exp := time.Now().Add(6 * time.Hour).Unix()
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "99:1", Pass: "p1", URLs: []string{"turn:95.163.34.133:19302"}, Exp: exp},
		})
	}))
	cfg := remoteCredsConfig{
		URL:       srv.URL + "/v1/creds",
		Token:     "secret-token-should-not-hit-disk",
		Key:       "secret-device-key",
		CachePath: cachePath,
	}
	_, n, _, err := fetchRemoteCreds(context.Background(), cfg)
	srv.Close() // Сервер умер — имитация белых списков после успешного fetch.
	if err != nil || n != 1 {
		t.Fatalf("fetchRemoteCreds: n=%d err=%v", n, err)
	}

	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache file: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "secret-token") || strings.Contains(text, "secret-device-key") || strings.Contains(text, srv.URL) {
		t.Fatalf("cache file leaked secrets/URL: %s", text)
	}

	invalidateInjectedTurnCreds(code)
	codes, loaded, minExp, _, err := loadRemoteCredsCache(cachePath, time.Now())
	if err != nil || loaded != 1 || len(codes) != 1 || codes[0] != code || minExp != exp {
		t.Fatalf("offline load failed: codes=%v loaded=%d minExp=%d err=%v", codes, loaded, minExp, err)
	}
}

func TestFormatCredsStateFromCache(t *testing.T) {
	got := formatCredsStateFromCache(2, 1796350801, 1796322001)
	want := "CREDS_STATE|ok|2|1796350801|1796322001|cache"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
