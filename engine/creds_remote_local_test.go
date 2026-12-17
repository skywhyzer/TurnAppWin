package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Мини-сервер, изображающий гостевую цепочку VK Teams → OK Calls. На каждый
// вызов vchat.startConversation отдаёт следующий код из codes (ротация пула).
func newLocalMintServer(t *testing.T, codes ...string) *httptest.Server {
	t.Helper()
	call := 0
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
				code := codes[0]
				if call < len(codes) {
					code = codes[call]
				}
				call++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"join_link": "https://calls.myteam.mail.ru/join/" + code,
					"turn_server": map[string]any{
						"username":   "1999999999:guest",
						"credential": "secret-pass",
						"urls":       []string{"turn:90.156.236.100:19302"},
					},
				})
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func useLocalMintServer(t *testing.T, srv *httptest.Server, now time.Time) {
	t.Helper()
	origClient := defaultVKTeamsFallbackClient
	t.Cleanup(func() { defaultVKTeamsFallbackClient = origClient })
	defaultVKTeamsFallbackClient = &autonomousCredClient{
		HTTP:       srv.Client(),
		MyteamBase: srv.URL,
		OKCDNBase:  srv.URL,
		Now:        func() time.Time { return now },
	}
}

func snapshotAutoCredsGlobals(t *testing.T) {
	t.Helper()
	origCfg := getRemoteCredsConfig()
	origLocal := localAutonomousCredsActive.Load()
	origMode := getVkAuthMode()
	origPool := currentGlobalHashPool()
	t.Cleanup(func() {
		setRemoteCredsConfig(origCfg)
		localAutonomousCredsActive.Store(origLocal)
		setVkAuthMode(origMode)
		setGlobalHashPool(origPool)
	})
}

// P0-2 (п.7): после ротации пула минтером запрошенный старый код отсутствует в
// свежем наборе — remoteCredsForLink обязан вернуть креды первого кода нового
// пула, а не false (иначе VK_AUTH_REQUIRED/дедлок).
func TestRemoteCredsForLinkFallsBackToRotatedPool(t *testing.T) {
	const (
		oldCode = "RotatedOldCode_1"
		newCode = "RotatedNewCode_1"
	)
	invalidateInjectedTurnCreds(oldCode)
	invalidateInjectedTurnCreds(newCode)
	defer invalidateInjectedTurnCreds(newCode)
	snapshotAutoCredsGlobals(t)
	setRemoteCredsConfig(remoteCredsConfig{})

	exp := time.Now().Add(3 * time.Hour).Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			newCode: {User: "9:8", Pass: "pp", URLs: []string{"turn:5.6.7.8:19302"}, Exp: exp},
		})
	}))
	defer srv.Close()
	setRemoteCredsConfig(remoteCredsConfig{URL: srv.URL})

	user, pass, urls, ok := remoteCredsForLink(context.Background(), oldCode)
	if !ok {
		t.Fatal("после ротации пула креды должны быть найдены через codes[0]")
	}
	if user != "9:8" || pass != "pp" || len(urls) != 1 || urls[0] != "5.6.7.8:19302" {
		t.Fatalf("вернулись не те креды: u=%q p=%q urls=%v", user, pass, urls)
	}
}

// P0-2 (п.7): локальная ветка remoteCredsForLink обязана сохранять
// переполученные креды в CachePath (раньше передавался пустой конфиг).
func TestRemoteCredsForLinkLocalModeWritesCachePath(t *testing.T) {
	snapshotAutoCredsGlobals(t)
	const code = "LocalCacheCode_1"
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)

	setRemoteCredsConfig(remoteCredsConfig{})
	localAutonomousCredsActive.Store(true)

	now := time.Now()
	srv := newLocalMintServer(t, code)
	useLocalMintServer(t, srv, now)

	cachePath := filepath.Join(t.TempDir(), "creds.json")
	user, pass, _, ok := remoteCredsForLinkCtx(context.Background(), code, cachePath)
	if !ok || user == "" || pass == "" {
		t.Fatalf("локальное переполучение кредов не удалось: ok=%v u=%q p=%q", ok, user, pass)
	}
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("локальные креды не записаны в CachePath: %v", err)
	}
	codes, n, _, _, err := loadRemoteCredsCache(cachePath, now)
	if err != nil || n == 0 || len(codes) == 0 {
		t.Fatalf("кэш не читается: codes=%v n=%d err=%v", codes, n, err)
	}
}

// remoteCredsForLinkCtx — хелпер: временно подставляет CachePath в глобальный
// конфиг, чтобы проверить локальную ветку remoteCredsForLink (в проде
// CachePath приходит из -vk-creds-cache).
func remoteCredsForLinkCtx(ctx context.Context, link, cachePath string) (string, string, []string, bool) {
	orig := getRemoteCredsConfig()
	cfg := orig
	cfg.CachePath = cachePath
	setRemoteCredsConfig(cfg)
	defer setRemoteCredsConfig(orig)
	return remoteCredsForLink(ctx, link)
}

func TestNextLocalCredsRefreshWait(t *testing.T) {
	if got := nextLocalCredsRefreshWait(7*time.Hour, true, 0); got != 7*time.Hour-localCredsRefreshLead {
		t.Fatalf("rem 7h: got %v, want %v", got, 7*time.Hour-localCredsRefreshLead)
	}
	if got := nextLocalCredsRefreshWait(2*time.Minute, true, 0); got != localCredsRefreshMinWait {
		t.Fatalf("rem 2m: got %v, want %v", got, localCredsRefreshMinWait)
	}
	if got := nextLocalCredsRefreshWait(0, false, 0); got != 5*time.Minute {
		t.Fatalf("no exp: got %v, want 5m", got)
	}
	if got := nextLocalCredsRefreshWait(0, false, 1); got != 30*time.Second {
		t.Fatalf("fail streak 1: got %v, want 30s", got)
	}
	if got := nextLocalCredsRefreshWait(0, false, 2); got != time.Minute {
		t.Fatalf("fail streak 2: got %v, want 1m", got)
	}
	if got := nextLocalCredsRefreshWait(0, false, 100); got != 10*time.Minute {
		t.Fatalf("fail streak cap: got %v, want 10m", got)
	}
}

// P0-2 (п.4): проактивный refresher локальных кредов обновляет набор и
// сохраняет его в CachePath — иначе через ~7-8 ч туннель умирает на 401/441.
func TestStartLocalCredsRefresherRefreshesAndWritesCache(t *testing.T) {
	snapshotAutoCredsGlobals(t)

	origLead := localCredsRefreshLead
	origMinWait := localCredsRefreshMinWait
	defer func() {
		localCredsRefreshLead = origLead
		localCredsRefreshMinWait = origMinWait
	}()
	localCredsRefreshLead = time.Hour
	localCredsRefreshMinWait = 10 * time.Millisecond

	setRemoteCredsConfig(remoteCredsConfig{})
	localAutonomousCredsActive.Store(true)

	const code = "ProactiveRefreshCode_1"
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)

	now := time.Now()
	srv := newLocalMintServer(t, code)
	useLocalMintServer(t, srv, now)

	cachePath := filepath.Join(t.TempDir(), "creds.json")
	// Креды «на исходе» (меньше lead) — refresher обязан сработать быстро.
	recordRemoteCredsCached(now.Add(time.Minute).Unix(), now.Unix())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startLocalCredsRefresher(ctx, remoteCredsConfig{CachePath: cachePath}, false)

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(cachePath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("проактивный refresher не записал кэш кредов")
		}
		time.Sleep(20 * time.Millisecond)
	}
	codes, n, _, _, err := loadRemoteCredsCache(cachePath, now)
	if err != nil || n == 0 || len(codes) == 0 || codes[0] != code {
		t.Fatalf("кэш после проактивного обновления: codes=%v n=%d err=%v", codes, n, err)
	}
}

// One-shot режимы (-ping-only/-diag) не должны поднимать фоновый refresher.
func TestStartLocalCredsRefresherSkippedInOneShot(t *testing.T) {
	origLead := localCredsRefreshLead
	origMinWait := localCredsRefreshMinWait
	defer func() {
		localCredsRefreshLead = origLead
		localCredsRefreshMinWait = origMinWait
	}()
	localCredsRefreshLead = time.Hour
	localCredsRefreshMinWait = 10 * time.Millisecond
	recordRemoteCredsCached(time.Now().Add(time.Minute).Unix(), time.Now().Unix())

	cachePath := filepath.Join(t.TempDir(), "creds.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startLocalCredsRefresher(ctx, remoteCredsConfig{CachePath: cachePath}, true)
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(cachePath); err == nil {
		t.Fatal("в one-shot режиме refresher не должен запускаться")
	}
}
