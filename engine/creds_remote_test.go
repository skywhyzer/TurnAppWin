package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRefreshRemoteCredsInjectsWithExpiry(t *testing.T) {
	code := "RemoteCode_1"
	exp := time.Now().Add(2 * time.Hour).Unix()
	var gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.URL.Query().Get("key")
		if r.URL.Path != "/v1/creds" {
			t.Errorf("path = %s", r.URL.Path)
		}
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "1001:2002", Pass: "secret", URLs: []string{"turn:1.2.3.4:19302"}, Exp: exp},
		})
	}))
	defer srv.Close()
	cfg := remoteCredsConfig{URL: srv.URL + "/v1/creds", Token: "tok", Key: "device-1"}
	codes, n, err := refreshRemoteCreds(context.Background(), cfg)
	if err != nil {
		t.Fatalf("refreshRemoteCreds: %v", err)
	}
	if n != 1 || len(codes) != 1 || codes[0] != code {
		t.Fatalf("codes=%v n=%d", codes, n)
	}
	if gotAuth != "Bearer tok" || gotKey != "device-1" {
		t.Fatalf("auth=%q key=%q", gotAuth, gotKey)
	}
	u, p, urls, ok := getInjectedTurnCreds(code)
	if !ok {
		t.Fatalf("creds for %s not injected", code)
	}
	if u != "1001:2002" || p != "secret" || len(urls) != 1 || urls[0] != "1.2.3.4:19302" {
		t.Fatalf("injected creds = %q %q %v", u, p, urls)
	}
}

func TestRefreshRemoteCredsSkipsExpiredSets(t *testing.T) {
	code := "ExpiredCode_1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "1:2", Pass: "p", URLs: []string{"turn:1.2.3.4:19302"}, Exp: time.Now().Add(-time.Hour).Unix()},
		})
	}))
	defer srv.Close()
	if _, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL}); err == nil {
		t.Fatal("expected an error for a payload with only expired sets")
	}
	if _, _, _, ok := getInjectedTurnCreds(code); ok {
		t.Fatal("expired creds must not be injected")
	}
}

func TestApplyRemoteCredsNormalizesLinks(t *testing.T) {
	const code = "NormalizeCode_1"
	payload := remoteCredsPayload{Hashes: map[string]remoteCredsEntry{
		"https://calls.myteam.mail.ru/join/" + code + "?x=1": {
			User: "1:2", Pass: "p", URLs: []string{"turn:1.2.3.4:19302"}, Exp: time.Now().Add(time.Hour).Unix(),
		},
		"bad entry": {User: "", Pass: "", Exp: 0},
	}}
	codes, n := applyRemoteCreds(payload)
	if n != 1 || len(codes) != 1 || codes[0] != code {
		t.Fatalf("codes=%v n=%d", codes, n)
	}
	if _, _, _, ok := getInjectedTurnCreds(code); !ok {
		t.Fatalf("creds for normalized code %s not injected", code)
	}
}

func TestRemoteCredsForLinkFetchesOnDemand(t *testing.T) {
	const code = "OnDemandCode_1"
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "9:8", Pass: "pp", URLs: []string{"turn:5.6.7.8:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	defer srv.Close()
	setRemoteCredsConfig(remoteCredsConfig{URL: srv.URL})
	defer setRemoteCredsConfig(remoteCredsConfig{})
	invalidateInjectedTurnCreds(code)
	u, p, urls, ok := remoteCredsForLink(context.Background(), code)
	if !ok || u != "9:8" || p != "pp" || len(urls) != 1 || hits != 1 {
		t.Fatalf("u=%q p=%q urls=%v ok=%v hits=%d", u, p, urls, ok, hits)
	}
	// A second call is served from the injected cache, without a new fetch.
	if _, _, _, ok := remoteCredsForLink(context.Background(), code); !ok || hits != 1 {
		t.Fatalf("cache miss: hits=%d", hits)
	}
}

func TestRefreshRemoteCredsRejectsBadPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"hashes": {}}`))
	}))
	defer srv.Close()
	if _, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL}); err == nil ||
		!strings.Contains(err.Error(), "no usable") {
		t.Fatalf("err = %v", err)
	}
}

func TestRefreshRemoteCredsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer srv.Close()
	if _, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL}); err == nil ||
		!strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("err = %v", err)
	}
}

func TestRemoteCredsKeyAddedToQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") != "k1" {
			t.Errorf("key = %q", r.URL.Query().Get("key"))
		}
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			"KeyCode_1": {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	defer srv.Close()
	_, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL + "?key=k1", Key: "k1"})
	if err != nil {
		t.Fatalf("refreshRemoteCreds: %v", err)
	}
}

func writeRemoteCredsJSON(w http.ResponseWriter, hashes map[string]remoteCredsEntry) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(remoteCredsPayload{Hashes: hashes})
}

// captureStdout перехватывает fmt.Printf-вывод (машинные маркеры) на время fn.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fn()
	_ = w.Close()
	os.Stdout = old
	return <-done
}

func TestSanitizeCredsErrTextMasksUrlSecrets(t *testing.T) {
	const secret = "SUPERSECRET"
	cases := []string{
		`Get "https://minter.example/v1/creds?key=` + secret + `": dial tcp: connection refused`,
		`remote creds: bad URL: parse "https://minter.example/v1/creds?key=` + secret + `": invalid port`,
		`HTTP 401: request https://minter.example/v1/creds?token=` + secret + ` denied`,
		`subscription ?key=` + secret + `&device=1 failed`,
	}
	for _, raw := range cases {
		got := sanitizeCredsErrText(raw)
		if strings.Contains(got, secret) {
			t.Fatalf("sanitizeCredsErrText(%q) = %q — секрет не вычищен", raw, got)
		}
	}
	// Полезная диагностика (хост/путь) не должна теряться.
	masked := sanitizeCredsErrText(`Get "https://minter.example/v1/creds?key=` + secret + `": dial tcp: refused`)
	if !strings.Contains(masked, "minter.example/v1/creds") {
		t.Fatalf("masked = %q, want host/path сохранены", masked)
	}
}

func TestCredsRequestErrorDropsQuery(t *testing.T) {
	const secret = "SUPERSECRET"
	full := &url.Error{
		Op:  "Get",
		URL: "https://minter.example/v1/creds?key=" + secret,
		Err: errors.New("dial tcp: connection refused"),
	}
	got := credsRequestError(full)
	if strings.Contains(got, secret) || strings.Contains(got, "key=") {
		t.Fatalf("credsRequestError = %q — query не вычищен", got)
	}
	if !strings.Contains(got, "minter.example/v1/creds") {
		t.Fatalf("credsRequestError = %q — потерян хост/путь", got)
	}
}

func TestFormatCredsStateErrorMasksUrlSecrets(t *testing.T) {
	const secret = "SUPERSECRET"
	line := formatCredsState(false, 0, 0, 0, `fetch "https://minter.example/v1/creds?key=`+secret+`" failed`)
	if strings.Contains(line, secret) {
		t.Fatalf("formatCredsState = %q — секрет в маркере", line)
	}
	if !strings.HasPrefix(line, credsStatePrefix+"error|") {
		t.Fatalf("formatCredsState = %q — не маркер", line)
	}
}

func TestRefreshRemoteCredsErrorDoesNotLeakSubscriberKey(t *testing.T) {
	const secret = "SUPERSECRET"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL + "/v1/creds"
	srv.Close() // порт закрыт: fetch упадёт *url.Error с полным URL (в query — key)

	var errText string
	out := captureStdout(t, func() {
		_, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{
			URL:   closedURL,
			Token: "bearer-" + secret,
			Key:   secret,
		})
		if err != nil {
			errText = err.Error()
		}
	})
	if errText == "" {
		t.Fatal("ожидалась ошибка fetch к закрытому порту")
	}
	if strings.Contains(errText, secret) {
		t.Fatalf("текст ошибки утёк ключом подписчика: %q", errText)
	}
	if !strings.Contains(out, credsStatePrefix+"error|") {
		t.Fatalf("нет error-маркера в stdout: %q", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("stdout-маркер утёк ключом подписчика: %q", out)
	}
}

func TestRefreshRemoteCredsCancelDoesNotPublishError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			"CancelCode_1": {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	defer srv.Close()
	remoteCredsMu.Lock()
	remoteCredsErr = ""
	remoteCredsMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // штатный shutdown: не ошибка минтера

	var hadErr bool
	out := captureStdout(t, func() {
		_, _, err := refreshRemoteCreds(ctx, remoteCredsConfig{URL: srv.URL})
		hadErr = err != nil
	})
	if !hadErr {
		t.Fatal("ожидалась ошибка отменённого запроса")
	}
	if strings.Contains(out, credsStatePrefix) {
		t.Fatalf("отмена не должна печатать CREDS_STATE: %q", out)
	}
	remoteCredsMu.Lock()
	gotErr := remoteCredsErr
	remoteCredsMu.Unlock()
	if gotErr != "" {
		t.Fatalf("remoteCredsErr после отмены = %q, want empty", gotErr)
	}
}

func TestRefreshRemoteCredsHttpErrorBodyMasksSecrets(t *testing.T) {
	const secret = "SUPERSECRET"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Минтер в теле ошибки может вернуть эхо URL с ключом подписчика.
		http.Error(w, "denied for https://minter.example/v1/creds?key="+secret, http.StatusUnauthorized)
	}))
	defer srv.Close()
	var errText string
	out := captureStdout(t, func() {
		_, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL})
		if err != nil {
			errText = err.Error()
		}
	})
	if !strings.Contains(errText, "HTTP 401") {
		t.Fatalf("err = %q, want HTTP 401", errText)
	}
	if strings.Contains(errText, secret) || strings.Contains(out, secret) {
		t.Fatalf("секрет из тела ошибки утёк: err=%q out=%q", errText, out)
	}
}

func TestMinExpiry(t *testing.T) {
	cases := []struct {
		name     string
		expiries []int64
		want     int64
	}{
		{"пусто", nil, 0},
		{"нули пропускаются", []int64{0, 0}, 0},
		{"единственный", []int64{1796340345}, 1796340345},
		{"минимум из нескольких", []int64{1796349999, 1796340345, 1796350000}, 1796340345},
		{"нули не занижают минимум", []int64{0, 1796340345, -5}, 1796340345},
	}
	for _, tc := range cases {
		if got := minExpiry(tc.expiries); got != tc.want {
			t.Errorf("%s: minExpiry(%v) = %d, want %d", tc.name, tc.expiries, got, tc.want)
		}
	}
}

func TestApplyRemoteCredsWithExpiryTakesMinApplied(t *testing.T) {
	early := time.Now().Add(time.Hour).Unix()
	late := time.Now().Add(2 * time.Hour).Unix()
	payload := remoteCredsPayload{Hashes: map[string]remoteCredsEntry{
		"MinExpCode_A": {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: late},
		"MinExpCode_B": {User: "3:4", Pass: "q", URLs: []string{"turn:2.2.2.2:19302"}, Exp: early},
		// Не применённый набор (нет URL) не должен занижать min exp.
		"MinExpCode_bad": {User: "5:6", Pass: "r", Exp: 1},
	}}
	codes, n, gotExp := applyRemoteCredsWithExpiry(payload)
	if n != 2 || len(codes) != 2 {
		t.Fatalf("codes=%v n=%d", codes, n)
	}
	if gotExp != early {
		t.Fatalf("minExp = %d, want %d", gotExp, early)
	}
}

func TestFormatCredsStateOK(t *testing.T) {
	line := formatCredsState(true, 2, 1796340345, 1796339000, "")
	want := "CREDS_STATE|ok|2|1796340345|1796339000"
	if line != want {
		t.Fatalf("formatCredsState ok = %q, want %q", line, want)
	}
	// Нет exp и отрицательное число наборов — нормализуем, маркер не ломается.
	if got := formatCredsState(true, -1, 0, 42, ""); got != "CREDS_STATE|ok|0|0|42" {
		t.Fatalf("normalize = %q", got)
	}
}

func TestFormatCredsStateErrorSingleLine(t *testing.T) {
	line := formatCredsState(false, 0, 0, 0, "remote creds: fetch: dial tcp\nconnection refused|extra")
	if !strings.HasPrefix(line, credsStatePrefix+"error|") {
		t.Fatalf("prefix = %q", line)
	}
	body := strings.TrimPrefix(line, credsStatePrefix+"error|")
	if strings.ContainsAny(body, "\n|\r") {
		t.Fatalf("error body must stay single-line: %q", body)
	}
	if !strings.Contains(body, "connection refused") {
		t.Fatalf("error body = %q", body)
	}
	if got := formatCredsState(false, 0, 0, 0, "  "); got != "CREDS_STATE|error|причина не указана" {
		t.Fatalf("empty error = %q", got)
	}
}

func TestRefreshRemoteCredsPublishesMinExpInGlobals(t *testing.T) {
	early := time.Now().Add(time.Hour).Unix()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			"StateCode_A": {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: early},
		})
	}))
	defer srv.Close()
	if _, _, err := refreshRemoteCreds(context.Background(), remoteCredsConfig{URL: srv.URL}); err != nil {
		t.Fatalf("refreshRemoteCreds: %v", err)
	}
	remoteCredsMu.Lock()
	gotExp, gotErr, gotOK := remoteCredsExp, remoteCredsErr, remoteCredsLastOK
	remoteCredsMu.Unlock()
	if gotExp != early {
		t.Fatalf("remoteCredsExp = %d, want %d", gotExp, early)
	}
	if gotErr != "" {
		t.Fatalf("remoteCredsErr = %q, want empty", gotErr)
	}
	if gotOK.IsZero() {
		t.Fatal("remoteCredsLastOK must be set after a successful refresh")
	}
}

func TestRefreshRemoteCredsWithRetryRecoversAfterTransientFailure(t *testing.T) {
	const code = "RetryOK_1"
	invalidateInjectedTurnCreds(code)
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hits < 3 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	defer srv.Close()

	var err error
	var codes []string
	var n int
	out := captureStdout(t, func() {
		codes, n, err = refreshRemoteCredsWithRetry(context.Background(), remoteCredsConfig{URL: srv.URL}, 3, 5*time.Millisecond)
	})
	if err != nil {
		t.Fatalf("refreshRemoteCredsWithRetry: %v", err)
	}
	if hits != 3 || n != 1 || len(codes) != 1 || codes[0] != code {
		t.Fatalf("hits=%d n=%d codes=%v", hits, n, codes)
	}
	if strings.Count(out, "CREDS_STATE|ok|") != 1 || strings.Contains(out, "CREDS_STATE|error|") {
		t.Fatalf("unexpected stdout markers: %q", out)
	}
}

func TestRefreshRemoteCredsWithRetryDoesNotRetryClientError(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	var err error
	out := captureStdout(t, func() {
		_, _, err = refreshRemoteCredsWithRetry(context.Background(), remoteCredsConfig{URL: srv.URL}, 3, 5*time.Millisecond)
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("err = %v", err)
	}
	// 1 fetch + 1 фазовая проба после неудачного refresh: ретрай дал бы 3+
	// (maxAttempts=3), так что инвариант «401 не ретраится» сохраняется.
	if hits != 2 {
		t.Fatalf("hits = %d, want 2 (1 fetch + 1 phase probe, 401 must not be retried)", hits)
	}
	if strings.Count(out, "CREDS_STATE|error|") != 1 {
		t.Fatalf("unexpected stdout markers: %q", out)
	}
}

func TestRemoteCredsHTTPClientConfig(t *testing.T) {
	tr, ok := remoteCredsHTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport type = %T, want *http.Transport", remoteCredsHTTPClient.Transport)
	}
	if tr.TLSHandshakeTimeout != remoteCredsTLSHandshakeTimeout || tr.TLSHandshakeTimeout < 15*time.Second {
		t.Fatalf("TLSHandshakeTimeout = %s, want %s", tr.TLSHandshakeTimeout, remoteCredsTLSHandshakeTimeout)
	}
}

// resetLastMinterProbe сбрасывает снимок последней пробы: тесты проверяют
// запись/отсутствие записи, не наследуя состояние предыдущих тестов.
func resetLastMinterProbe() {
	lastMinterProbeMu.Lock()
	lastMinterProbeSet = false
	lastMinterProbeVal = minterProbe{}
	lastMinterProbeMu.Unlock()
}

func TestRefreshFailureEmitsCredsProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			"ProbeFailCode_1": {User: "1:2", Pass: "p", URLs: []string{"turn:1.1.1.1:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	closedURL := srv.URL + "/v1/creds"
	srv.Close() // порт закрыт: fetch падает на TCP-фазе, проба обязана опубликовать tcp

	resetLastMinterProbe()
	if stage, ms, ok := lastMinterProbeInfo(); ok || stage != "" || ms != -1 {
		t.Fatalf("до пробы lastMinterProbeInfo() = (%q, %d, %v), want (\"\", -1, false)", stage, ms, ok)
	}

	var err error
	out := captureStdout(t, func() {
		_, _, err = refreshRemoteCredsWithRetry(context.Background(), remoteCredsConfig{URL: closedURL}, 1, 0)
	})
	if err == nil {
		t.Fatal("ожидалась ошибка fetch к закрытому порту")
	}
	if !strings.Contains(out, "CREDS_PROBE|error|tcp|") {
		t.Fatalf("нет CREDS_PROBE|error|tcp| в stdout: %q", out)
	}
	if strings.Count(out, "CREDS_PROBE|") != 1 {
		t.Fatalf("ожидалась ровно одна проба, stdout: %q", out)
	}
	stage, ms, ok := lastMinterProbeInfo()
	if !ok || stage != "tcp" || ms < 0 {
		t.Fatalf("lastMinterProbeInfo() = (%q, %d, %v), want (tcp, >=0, true)", stage, ms, ok)
	}
}

func TestRefreshSuccessDoesNotEmitProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			"ProbeOKCode_1": {User: "3:4", Pass: "q", URLs: []string{"turn:2.2.2.2:19302"}, Exp: time.Now().Add(time.Hour).Unix()},
		})
	}))
	defer srv.Close()

	resetLastMinterProbe()

	var err error
	out := captureStdout(t, func() {
		_, _, err = refreshRemoteCredsWithRetry(context.Background(), remoteCredsConfig{URL: srv.URL + "/v1/creds"}, 1, 0)
	})
	if err != nil {
		t.Fatalf("refreshRemoteCredsWithRetry: %v", err)
	}
	if !strings.Contains(out, credsStatePrefix+"ok|") {
		t.Fatalf("нет CREDS_STATE|ok в stdout: %q", out)
	}
	if strings.Contains(out, "CREDS_PROBE") {
		t.Fatalf("успешный refresh не должен печатать CREDS_PROBE: %q", out)
	}
	if stage, ms, ok := lastMinterProbeInfo(); ok || stage != "" || ms != -1 {
		t.Fatalf("успех не должен записывать пробу: (%q, %d, %v)", stage, ms, ok)
	}
}

func TestNextBgRefreshRetryWait(t *testing.T) {
	// Без exp или когда до истечения меньше часа — быстрый повтор 60 с.
	if got := nextBgRefreshRetryWait(1, 0, false); got != remoteCredsRetryInterval {
		t.Fatalf("no exp: got %v, want %v", got, remoteCredsRetryInterval)
	}
	if got := nextBgRefreshRetryWait(3, 30*time.Minute, true); got != remoteCredsRetryInterval {
		t.Fatalf("low rem: got %v, want %v", got, remoteCredsRetryInterval)
	}
	// Свежий кэш (7 ч): backoff 5m -> 15m -> 30m.
	if got := nextBgRefreshRetryWait(1, 7*time.Hour, true); got != 5*time.Minute {
		t.Fatalf("streak 1: got %v, want 5m", got)
	}
	if got := nextBgRefreshRetryWait(2, 7*time.Hour, true); got != 15*time.Minute {
		t.Fatalf("streak 2: got %v, want 15m", got)
	}
	if got := nextBgRefreshRetryWait(3, 7*time.Hour, true); got != 30*time.Minute {
		t.Fatalf("streak 3: got %v, want 30m", got)
	}
	if got := nextBgRefreshRetryWait(10, 7*time.Hour, true); got != 30*time.Minute {
		t.Fatalf("streak 10: got %v, want 30m", got)
	}
}
