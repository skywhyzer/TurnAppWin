package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIsAutonomousFallbackAllowedMatrix(t *testing.T) {
	denied := []error{
		nil,
		errors.New("remote creds: HTTP 401: invalid token"),
		errors.New("remote creds: HTTP 403: revoked"),
		errors.New("remote creds: no URL configured"),
		errors.New("remote creds: bad payload: unexpected EOF"),
	}
	for _, err := range denied {
		if isAutonomousFallbackAllowed(err) {
			t.Fatalf("expected fallback DENIED for %v", err)
		}
	}

	allowed := []error{
		errors.New("remote creds: fetch: Get https://creds.example.com/v1/creds: context deadline exceeded"),
		errors.New("remote creds: fetch: Get https://creds.example.com/v1/creds: dial tcp: connection refused"),
		errors.New("remote creds: read: unexpected EOF"),
		errors.New("remote creds: HTTP 502: bad gateway"),
		errors.New("remote creds: HTTP 503: unavailable"),
		errors.New("remote creds: HTTP 429: too many requests"),
	}
	for _, err := range allowed {
		if !isAutonomousFallbackAllowed(err) {
			t.Fatalf("expected fallback ALLOWED for %v", err)
		}
	}
}

func TestVKTeamsFallbackFullChainAndCachePersistence(t *testing.T) {
	const joinCode = "42nUJNfMPMScmms59ApD9VS5NWfGfbRqqAKFY2ekDprxIbGN6R7FS7DD"
	now := time.Now().UTC().Truncate(time.Second)
	expUnix := now.Add(8 * time.Hour).Unix()
	invalidateInjectedTurnCreds(joinCode)
	defer invalidateInjectedTurnCreds(joinCode)

	var seenGuest, seenWIM, seenCallsTok, seenLogin, seenStart bool
	var seenSecChUA, seenIsVideo, seenLang string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seenSecChUA == "" {
			seenSecChUA = r.Header.Get("sec-ch-ua")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v149/rapi/auth/guest":
			seenGuest = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": map[string]any{"token": "guest-tok", "sn": "guest-sn"},
			})
		case "/api/v149/wim/aim/startSession":
			seenWIM = true
			_ = r.ParseForm()
			seenLang = r.Form.Get("language")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"response": map[string]any{"data": map[string]any{"aimsid": "aim-123"}},
			})
		case "/api/v149/rapi/okcalls/getAuthToken":
			seenCallsTok = true
			if r.Header.Get("X-Teams-Aimsid") != "aim-123" {
				t.Errorf("missing X-Teams-Aimsid header")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": map[string]any{"token": "calls-tok"},
			})
		case "/fb.do":
			_ = r.ParseForm()
			switch r.Form.Get("method") {
			case "auth.anonymLogin":
				seenLogin = true
				_ = json.NewEncoder(w).Encode(map[string]any{"session_key": "sess-xyz"})
			case "vchat.startConversation":
				seenStart = true
				seenIsVideo = r.Form.Get("isVideo")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"join_link": "https://calls.myteam.mail.ru/join/" + joinCode,
					"turn_server": map[string]any{
						"username":   fmt.Sprintf("%d:555", expUnix),
						"credential": "turn-secret",
						"urls":       []string{"turn:90.156.236.100:19302", "turn:95.163.34.133:19302"},
					},
				})
			default:
				http.Error(w, "unknown method", http.StatusBadRequest)
			}
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &autonomousCredClient{
		BrowserTLS: true,
		MyteamBase: srv.URL,
		OKCDNBase:  srv.URL,
		Now:        func() time.Time { return now },
	}
	cachePath := filepath.Join(t.TempDir(), "creds.json")
	cfg := remoteCredsConfig{URL: "https://creds.example.com/v1/creds", CachePath: cachePath}

	var codes []string
	var n int
	var minExp int64
	var err error
	out := captureStdout(t, func() {
		codes, n, minExp, err = refreshAutonomousFallbackCredsWithClient(context.Background(), cfg, client)
	})
	if err != nil {
		t.Fatalf("refreshAutonomousFallbackCredsWithClient: %v", err)
	}
	if !seenGuest || !seenWIM || !seenCallsTok || !seenLogin || !seenStart {
		t.Fatalf("not all 5 steps executed: guest=%v wim=%v calls=%v login=%v start=%v",
			seenGuest, seenWIM, seenCallsTok, seenLogin, seenStart)
	}
	if !strings.Contains(seenSecChUA, `v="146"`) {
		t.Fatalf("expected Chrome 146 sec-ch-ua header, got %q", seenSecChUA)
	}
	if seenIsVideo != "true" || seenLang != "ru-RU" {
		t.Fatalf("expected isVideo=true language=ru-RU, got isVideo=%q lang=%q", seenIsVideo, seenLang)
	}
	if n != 1 || len(codes) != 1 || codes[0] != joinCode || minExp != expUnix {
		t.Fatalf("got codes=%v n=%d minExp=%d", codes, n, minExp)
	}
	wantMarker := fmt.Sprintf("CREDS_STATE|ok|1|%d|%d|fallback", expUnix, now.Unix())
	if !strings.Contains(out, wantMarker) {
		t.Fatalf("stdout missing %q: %q", wantMarker, out)
	}

	u, p, urls, ok := getInjectedTurnCreds(joinCode)
	if !ok || u != fmt.Sprintf("%d:555", expUnix) || p != "turn-secret" || len(urls) != 2 {
		t.Fatalf("injected mismatch: ok=%v u=%q p=%q urls=%v", ok, u, p, urls)
	}

	// Проверяем, что автономные креды сохранились в дисковый кэш.
	invalidateInjectedTurnCreds(joinCode)
	cachedCodes, loaded, _, _, cacheErr := loadRemoteCredsCache(cachePath, now)
	if cacheErr != nil || loaded != 1 || len(cachedCodes) != 1 || cachedCodes[0] != joinCode {
		t.Fatalf("cache load after fallback failed: codes=%v loaded=%d err=%v", cachedCodes, loaded, cacheErr)
	}
}

func TestVKTeamsFallbackHandlesRateLimitAndIncompleteAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v149/rapi/auth/guest":
			_ = json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"token": "g", "sn": "s"}})
		case "/api/v149/wim/aim/startSession":
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"data": map[string]any{"aimsid": "a"}}})
		case "/api/v149/rapi/okcalls/getAuthToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"token": "c"}})
		case "/fb.do":
			_ = r.ParseForm()
			if r.Form.Get("method") == "auth.anonymLogin" {
				_ = json.NewEncoder(w).Encode(map[string]any{"error_code": 29, "error_msg": "Rate limit exceeded"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer srv.Close()

	client := &autonomousCredClient{HTTP: srv.Client(), MyteamBase: srv.URL, OKCDNBase: srv.URL}
	_, err := client.mintPayload(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Fatalf("expected rate limited error, got %v", err)
	}
}

func TestLocalAutonomousCredsFlowAccountModePoolAndRefresh(t *testing.T) {
	if vkTeamsFallbackTimeout < 35*time.Second {
		t.Fatalf("expected vkTeamsFallbackTimeout >= 35s for primary mobile path, got %v", vkTeamsFallbackTimeout)
	}

	const firstCode = "LocalGuestCodeOne1234567890"
	const secondCode = "LocalGuestCodeTwo0987654321"
	now := time.Now()
	expUnix := now.Add(7 * time.Hour).Unix()

	origClient := defaultVKTeamsFallbackClient
	origAuthMode := getVkAuthMode()
	origRemoteCfg := getRemoteCredsConfig()
	origPool := currentGlobalHashPool()
	origLocalActive := localAutonomousCredsActive.Load()
	defer func() {
		defaultVKTeamsFallbackClient = origClient
		setVkAuthMode(origAuthMode)
		setRemoteCredsConfig(origRemoteCfg)
		setGlobalHashPool(origPool)
		localAutonomousCredsActive.Store(origLocalActive)
		invalidateInjectedTurnCreds(firstCode)
		invalidateInjectedTurnCreds(secondCode)
		getStreamCache(7700).invalidate(7700)
	}()

	invalidateInjectedTurnCreds(firstCode)
	invalidateInjectedTurnCreds(secondCode)
	getStreamCache(7700).invalidate(7700)
	setRemoteCredsConfig(remoteCredsConfig{})

	callNum := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v149/rapi/auth/guest":
			_ = json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"token": "g-tok", "sn": "g-sn"}})
		case "/api/v149/wim/aim/startSession":
			_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"data": map[string]any{"aimsid": "aim-1"}}})
		case "/api/v149/rapi/okcalls/getAuthToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"token": "c-tok"}})
		case "/fb.do":
			_ = r.ParseForm()
			switch r.Form.Get("method") {
			case "auth.anonymLogin":
				_ = json.NewEncoder(w).Encode(map[string]any{"session_key": "sess-1"})
			case "vchat.startConversation":
				callNum++
				code := firstCode
				user := "1999999999:first"
				if callNum >= 2 {
					code = secondCode
					user = "1999999999:second"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"join_link": "https://calls.myteam.mail.ru/join/" + code,
					"turn_server": map[string]any{
						"username":   user,
						"credential": "secret-pass",
						"urls":       []string{"turn:90.156.236.100:19302"},
					},
				})
			}
		}
	}))
	defer srv.Close()

	defaultVKTeamsFallbackClient = &autonomousCredClient{
		HTTP:       srv.Client(),
		MyteamBase: srv.URL,
		OKCDNBase:  srv.URL,
		Now:        func() time.Time { return now },
	}

	// 1. Первичная локальная добыча (минтер выключен).
	codes, n, _, err := refreshAutonomousFallbackCreds(context.Background(), remoteCredsConfig{})
	if err != nil || n != 1 || len(codes) != 1 || codes[0] != firstCode {
		t.Fatalf("first local mint failed: codes=%v n=%d err=%v", codes, n, err)
	}
	setVkAuthMode("account")
	localAutonomousCredsActive.Store(true)

	hashes := ParseHashes(strings.Join(codes, ","))
	if len(hashes) != 1 || hashes[0] != firstCode {
		t.Fatalf("ParseHashes mismatch: %v", hashes)
	}
	pool := newHashPool(hashes)
	setGlobalHashPool(pool)
	picked, ok := pool.pickForGroup(0)
	if !ok || picked != firstCode {
		t.Fatalf("pool.pickForGroup(0) = %q, %v", picked, ok)
	}

	// 2. GetCreds в account-режиме должен сразу вернуть инжектированные локальные креды.
	u, p, urls, err := GetCreds(context.Background(), picked, 7700)
	if err != nil || u != "1999999999:first" || p != "secret-pass" || len(urls) != 1 {
		t.Fatalf("GetCreds failed: u=%q p=%q urls=%v err=%v", u, p, urls, err)
	}

	// 3. При истечении/инвалидации кредов remoteCredsForLink переполучает локальные креды
	// и обновляет глобальный пул без обращения к минтеру.
	invalidateInjectedTurnCreds(firstCode)
	u2, p2, urls2, ok2 := remoteCredsForLink(context.Background(), firstCode)
	if !ok2 || u2 != "1999999999:second" || p2 != "secret-pass" || len(urls2) != 1 {
		t.Fatalf("local refresh via remoteCredsForLink failed: ok=%v u=%q p=%q urls=%v", ok2, u2, p2, urls2)
	}
	picked2, okPool2 := pool.pickForGroup(0)
	if !okPool2 || picked2 != secondCode {
		t.Fatalf("pool not updated after local refresh: picked=%q ok=%v", picked2, okPool2)
	}
	_ = expUnix
}
