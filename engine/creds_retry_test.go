package main

// Тесты живучести стартового fetch кредов (creds_retry.go) и одноразового
// режима -probe-creds. captureStdout/resetLastMinterProbe/writeRemoteCredsJSON
// переиспользуются из creds_remote_test.go (тот же пакет) — не дублируются.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// retryTestServer — httptest-сервер: первые failFirst запросов отвечают 500,
// дальше — валидный payload кредов. Счётчик включает и фазовые пробы минтера,
// которые refreshRemoteCredsWithRetry делает после неудачного fetch.
func retryTestServer(t *testing.T, failFirst int32, code string) *httptest.Server {
	t.Helper()
	var hits int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) <= failFirst {
			http.Error(w, "temporary", http.StatusInternalServerError)
			return
		}
		writeRemoteCredsJSON(w, map[string]remoteCredsEntry{
			code: {
				User: "1:2",
				Pass: "p",
				URLs: []string{"turn:1.1.1.1:19302"},
				Exp:  time.Now().Add(time.Hour).Unix(),
			},
		})
	}))
}

func TestRetryStartupRemoteCredsSucceedsAfterRetries(t *testing.T) {
	resetLastMinterProbe()
	srv := retryTestServer(t, 2, "RetryCode_1")
	defer srv.Close()
	cfg := remoteCredsConfig{URL: srv.URL + "/v1/creds"}

	var codes []string
	var n int
	var err error
	out := captureStdout(t, func() {
		codes, n, err = retryStartupRemoteCredsPlan(
			context.Background(),
			cfg,
			errors.New("first"),
			[]time.Duration{time.Millisecond, time.Millisecond},
		)
	})
	if err != nil {
		t.Fatalf("retryStartupRemoteCredsPlan: %v", err)
	}
	if n != 1 || len(codes) != 1 || codes[0] != "RetryCode_1" {
		t.Fatalf("codes=%v n=%d, want [RetryCode_1] 1", codes, n)
	}
	if !strings.Contains(out, "CREDS_RETRY|2|8|") {
		t.Fatalf("нет CREDS_RETRY|2|8| в stdout: %q", out)
	}
	if !strings.Contains(out, "CREDS_RETRY|3|8|") {
		t.Fatalf("нет CREDS_RETRY|3|8| в stdout: %q", out)
	}
	if strings.Contains(out, "CREDS_RETRY|4|") {
		t.Fatalf("лишняя попытка CREDS_RETRY|4|: %q", out)
	}
}

func TestRetryStartupRemoteCredsExhaustsPlan(t *testing.T) {
	resetLastMinterProbe()
	srv := retryTestServer(t, 1<<30, "ExhaustCode_1")
	defer srv.Close()
	cfg := remoteCredsConfig{URL: srv.URL + "/v1/creds"}

	var err error
	out := captureStdout(t, func() {
		_, _, err = retryStartupRemoteCredsPlan(
			context.Background(),
			cfg,
			errors.New("first"),
			[]time.Duration{time.Millisecond, time.Millisecond, time.Millisecond},
		)
	})
	if err == nil {
		t.Fatal("ожидалась ошибка после исчерпания плана")
	}
	if got := strings.Count(out, "CREDS_RETRY|"); got != 3 {
		t.Fatalf("CREDS_RETRY строк = %d, want 3; stdout: %q", got, out)
	}
	for _, marker := range []string{"CREDS_RETRY|2|8|", "CREDS_RETRY|3|8|", "CREDS_RETRY|4|8|"} {
		if !strings.Contains(out, marker) {
			t.Fatalf("нет %q в stdout: %q", marker, out)
		}
	}
}

func TestRetryStartupRemoteCredsDisabled(t *testing.T) {
	credsStartupRetryEnabled = false
	defer func() { credsStartupRetryEnabled = true }()

	firstErr := errors.New("first failure")
	var err error
	out := captureStdout(t, func() {
		_, _, err = retryStartupRemoteCredsPlan(
			context.Background(),
			remoteCredsConfig{URL: "http://127.0.0.1:1/v1/creds"},
			firstErr,
			[]time.Duration{time.Millisecond},
		)
	})
	if !errors.Is(err, firstErr) {
		t.Fatalf("err = %v, want исходную firstErr", err)
	}
	if strings.Contains(out, "CREDS_RETRY") {
		t.Fatalf("при откате не должно быть CREDS_RETRY: %q", out)
	}
}

func TestRetryStartupRemoteCredsCancelledByCtx(t *testing.T) {
	resetLastMinterProbe()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var err error
	out := captureStdout(t, func() {
		_, _, err = retryStartupRemoteCredsPlan(
			ctx,
			remoteCredsConfig{URL: "http://127.0.0.1:1/v1/creds"},
			errors.New("first"),
			[]time.Duration{50 * time.Millisecond},
		)
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if strings.Contains(out, "CREDS_UNAVAILABLE") {
		t.Fatalf("отмена контекста не должна печатать CREDS_UNAVAILABLE: %q", out)
	}
}

func TestRunProbeCredsMode(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		srv := retryTestServer(t, 0, "ProbeCode_1")
		defer srv.Close()
		var code int
		out := captureStdout(t, func() {
			code = runProbeCredsMode(context.Background(), remoteCredsConfig{URL: srv.URL + "/v1/creds"})
		})
		if code != 0 {
			t.Fatalf("код = %d, want 0; stdout: %q", code, out)
		}
		if !strings.Contains(out, "CREDS_PROBE|ok|") {
			t.Fatalf("нет CREDS_PROBE|ok| в stdout: %q", out)
		}
	})

	t.Run("tcp", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := srv.URL + "/v1/creds"
		srv.Close() // порт закрыт: TCP-фаза обязана упасть
		var code int
		out := captureStdout(t, func() {
			code = runProbeCredsMode(context.Background(), remoteCredsConfig{URL: url})
		})
		if code != 1 {
			t.Fatalf("код = %d, want 1; stdout: %q", code, out)
		}
		if !strings.Contains(out, "CREDS_PROBE|error|tcp|") {
			t.Fatalf("нет CREDS_PROBE|error|tcp| в stdout: %q", out)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		var code int
		out := captureStdout(t, func() {
			code = runProbeCredsMode(context.Background(), remoteCredsConfig{})
		})
		if code != 1 {
			t.Fatalf("код = %d, want 1; stdout: %q", code, out)
		}
		if !strings.Contains(out, "CREDS_PROBE|error|disabled|") {
			t.Fatalf("нет CREDS_PROBE|error|disabled| в stdout: %q", out)
		}
	})
}
