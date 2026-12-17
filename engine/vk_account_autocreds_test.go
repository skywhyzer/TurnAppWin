package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TOCTOU (P0-1): между RUnlock и Lock другая горутина записала свежие креды —
// перепроверка под Lock не должна удалить свежую запись по старому снимку.
func TestPruneExpiredInjectedKeepsFreshCreds(t *testing.T) {
	link := "toctou-code-keep-fresh"
	defer invalidateInjectedTurnCreds(link)

	injectedCredsMu.Lock()
	injectedCredsByLink[link] = injectedTurnCreds{
		Username:  "old",
		Password:  "old",
		URLs:      []string{"1.1.1.1:3478"},
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	injectedCredsMu.Unlock()

	// «Другая горутина» успела записать свежий набор для того же звонка.
	if !injectTurnCredsWithExpiry(link, "fresh", "freshpass", []string{"turn:2.2.2.2:3478"}, time.Now().Add(time.Hour)) {
		t.Fatal("свежие креды не инжектировались")
	}

	// Первый поток дошёл до удаления по устаревшему снимку.
	injectedCredsMu.Lock()
	pruneExpiredInjectedLocked(link, time.Now())
	injectedCredsMu.Unlock()

	user, pass, urls, ok := getInjectedTurnCreds(link)
	if !ok || user != "fresh" || pass != "freshpass" || len(urls) != 1 {
		t.Fatalf("свежие креды снесены TOCTOU-гонкой: ok=%v u=%q p=%q urls=%v", ok, user, pass, urls)
	}
}

// Конкурентная проверка: читатели не должны «съедать» только что записанные
// свежие креды, даже если стартовали с истёкшим снимком.
func TestGetInjectedTurnCredsSurvivesConcurrentRefresh(t *testing.T) {
	link := "toctou-race-code"
	defer invalidateInjectedTurnCreds(link)

	injectedCredsMu.Lock()
	injectedCredsByLink[link] = injectedTurnCreds{
		Username:  "expired",
		Password:  "expired",
		URLs:      []string{"1.1.1.1:3478"},
		ExpiresAt: time.Now().Add(-time.Minute),
	}
	injectedCredsMu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if worker%2 == 0 {
					injectTurnCredsWithExpiry(link, "fresh", "freshpass", []string{"turn:3.3.3.3:3478"}, time.Now().Add(time.Hour))
				} else {
					_, _, _, _ = getInjectedTurnCreds(link)
				}
			}
		}(i)
	}
	wg.Wait()

	injectTurnCredsWithExpiry(link, "final", "finalpass", []string{"turn:4.4.4.4:3478"}, time.Now().Add(time.Hour))
	if user, _, _, ok := getInjectedTurnCreds(link); !ok || user != "final" {
		t.Fatalf("после конкурентных обновлений креды пропали: ok=%v u=%q", ok, user)
	}
}

// Истёкшие наборы по-прежнему отвергаются (clock skew компенсируется ДО
// инъекции — по HTTP Date, см. minterClockSkew).
func TestInjectTurnCredsRejectsExpiredSet(t *testing.T) {
	const link = "expired-code-1"
	defer invalidateInjectedTurnCreds(link)

	if injectTurnCredsWithExpiry(link, "u", "p", []string{"turn:1.1.1.1:3478"}, time.Now().Add(-time.Hour)) {
		t.Fatal("набор, истёкший час назад, должен отвергаться")
	}
	if _, _, _, ok := getInjectedTurnCreds(link); ok {
		t.Fatal("просроченный набор не должен быть доступен")
	}

	if !injectTurnCredsWithExpiry(link, "u", "p", []string{"turn:1.1.1.1:3478"}, time.Now().Add(time.Hour)) {
		t.Fatal("свежий набор должен приниматься")
	}
}

// P2-3: расхождение часов компенсируется по HTTP Date, с допуском ±8 ч.
func TestMinterClockSkewFromDateHeader(t *testing.T) {
	now := time.Unix(1_796_400_000, 0)
	if got := minterClockSkew("", now); got != 0 {
		t.Fatalf("пустой Date: got %v, want 0", got)
	}
	if got := minterClockSkew("not-a-date", now); got != 0 {
		t.Fatalf("битый Date: got %v, want 0", got)
	}
	// Сервер отстаёт на 2 часа: localNow - serverNow = +2h.
	serverDate := now.Add(-2 * time.Hour).UTC().Format(http.TimeFormat)
	if got := minterClockSkew(serverDate, now); got != 2*time.Hour {
		t.Fatalf("server behind: got %v, want 2h", got)
	}
	// Слишком большое расхождение ограничивается допуском.
	tooOld := now.Add(-30 * time.Hour).UTC().Format(http.TimeFormat)
	if got := minterClockSkew(tooOld, now); got != credsClockSkewTolerance {
		t.Fatalf("clamp: got %v, want %v", got, credsClockSkewTolerance)
	}
}

func TestAdjustCredExpiryLocal(t *testing.T) {
	now := time.Unix(1_796_400_000, 0)
	// Свежий по локальным часам exp не трогаем.
	future := now.Add(2 * time.Hour).Unix()
	if got := adjustCredExpiryLocal(future, now, time.Hour); got != future {
		t.Fatalf("будущий exp изменён: got %d, want %d", got, future)
	}
	// По локальным часам истёк, но сервер отстаёт на 2 часа — сдвигаем.
	stale := now.Add(-time.Hour).Unix()
	if got := adjustCredExpiryLocal(stale, now, 2*time.Hour); got != stale+int64(2*time.Hour/time.Second) {
		t.Fatalf("истёкший exp не скорректирован: got %d", got)
	}
	// Нулевой exp и нулевой skew — без изменений.
	if got := adjustCredExpiryLocal(0, now, time.Hour); got != 0 {
		t.Fatalf("exp=0 изменён: %d", got)
	}
	if got := adjustCredExpiryLocal(stale, now, 0); got != stale {
		t.Fatalf("skew=0 изменил exp: %d", got)
	}
}

// Интеграционно: минтер отдаёт Date на 2 часа в прошлом, а exp — serverNow+10m
// (то есть по локальным часам «уже истёк»). Креды не должны отвергаться.
func TestRefreshRemoteCredsUsesServerDateForClockSkew(t *testing.T) {
	const code = "SkewMinterCode_1"
	invalidateInjectedTurnCreds(code)
	defer invalidateInjectedTurnCreds(code)

	localNow := time.Now()
	serverNow := localNow.Add(-2 * time.Hour)
	exp := serverNow.Add(10 * time.Minute).Unix()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", serverNow.UTC().Format(http.TimeFormat))
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: exp},
		})
	}))
	defer srv.Close()

	var err error
	var out string
	out = captureStdout(t, func() {
		_, _, err = refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL})
	})
	if err != nil {
		t.Fatalf("свежие серверные креды отвергнуты из-за часов: %v", err)
	}
	if _, _, _, ok := getInjectedTurnCreds(code); !ok {
		t.Fatal("креды не инжектированы после коррекции по Date")
	}
	if !strings.Contains(out, credsStatePrefix+"ok|") {
		t.Fatalf("нет CREDS_STATE|ok в stdout: %q", out)
	}
}

func TestShouldEmitVkAuthRequired(t *testing.T) {
	cases := []struct {
		name  string
		cfg   remoteCredsConfig
		local bool
		want  bool
	}{
		{"минтер включён", remoteCredsConfig{URL: "https://minter.example"}, false, false},
		{"локальный автономный режим", remoteCredsConfig{}, true, false},
		{"ручной режим без кредов", remoteCredsConfig{}, false, true},
	}
	for _, tc := range cases {
		if got := shouldEmitVkAuthRequired(tc.cfg, tc.local); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// P0-2: в локальном автономном режиме провал переполучения кредов не должен
// печатать VK_AUTH_REQUIRED и вставать на TurnCredsResultChan на 5 минут.
func TestRequestAccountTurnCredsFailsFastInLocalAutonomousMode(t *testing.T) {
	const link = "fast-error-code-1"
	invalidateInjectedTurnCreds(link)

	origClient := defaultVKTeamsFallbackClient
	origCfg := getRemoteCredsConfig()
	origLocal := localAutonomousCredsActive.Load()
	origMode := getVkAuthMode()
	defer func() {
		defaultVKTeamsFallbackClient = origClient
		setRemoteCredsConfig(origCfg)
		localAutonomousCredsActive.Store(origLocal)
		setVkAuthMode(origMode)
		invalidateInjectedTurnCreds(link)
	}()

	setRemoteCredsConfig(remoteCredsConfig{})
	localAutonomousCredsActive.Store(true)

	// VK Teams недоступен: мгновенный отказ вместо ожидания ручной авторизации.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	defaultVKTeamsFallbackClient = &autonomousCredClient{
		HTTP:       srv.Client(),
		MyteamBase: srv.URL,
		OKCDNBase:  srv.URL,
	}

	start := time.Now()
	var errText string
	out := captureStdout(t, func() {
		_, _, _, err := requestAccountTurnCreds(context.Background(), link, 1)
		if err != nil {
			errText = err.Error()
		}
	})
	elapsed := time.Since(start)

	if errText == "" {
		t.Fatal("в авто-режиме ожидалась ошибка, а не успешное ожидание авторизации")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("ошибка должна быть быстрой, заняла %v", elapsed)
	}
	if strings.Contains(out, "VK_AUTH_REQUIRED|") {
		t.Fatalf("в авто-режиме нельзя требовать VK-авторизацию: stdout=%q", out)
	}
}

// Ручной режим (нет минтера и нет локальных автокредов) по-прежнему может
// попросить VK-авторизацию.
func TestShouldEmitVkAuthRequiredManualMode(t *testing.T) {
	if !shouldEmitVkAuthRequired(remoteCredsConfig{}, false) {
		t.Fatal("в ручном режиме VK_AUTH_REQUIRED должен оставаться разрешён")
	}
}
