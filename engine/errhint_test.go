package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestWorkerErrorHint(t *testing.T) {
	assertNoVPSOrPassword := func(t *testing.T, err error) string {
		t.Helper()
		hint := workerErrorHint(err)
		if hint == "" {
			t.Fatalf("expected non-empty hint for %q", err)
		}
		lower := strings.ToLower(hint)
		if strings.Contains(lower, "vps") || strings.Contains(lower, "пароль") {
			t.Fatalf("hint for %q must not blame VPS or password, got %q", err, hint)
		}
		return hint
	}

	t.Run("GETCONF timeout hints relay data-path", func(t *testing.T) {
		hint := assertNoVPSOrPassword(t, fmt.Errorf("конфиг: GETCONF: чтение ответа: i/o timeout"))
		if !strings.Contains(strings.ToLower(hint), "relay") {
			t.Fatalf("expected relay hint, got %q", hint)
		}
	})

	t.Run("GETCONF_RAW timeout hints relay data-path", func(t *testing.T) {
		hint := assertNoVPSOrPassword(t, fmt.Errorf("RAW-конфиг: GETCONF_RAW: чтение ответа: i/o timeout"))
		if !strings.Contains(strings.ToLower(hint), "relay") {
			t.Fatalf("expected relay hint, got %q", hint)
		}
	})

	t.Run("silent stream hints relay data-path", func(t *testing.T) {
		hint := assertNoVPSOrPassword(t, fmt.Errorf("поток не отвечает 15 с"))
		if !strings.Contains(strings.ToLower(hint), "relay") {
			t.Fatalf("expected relay hint, got %q", hint)
		}
	})

	t.Run("GETCONF non-auth non-timeout error avoids blaming VPS or password", func(t *testing.T) {
		hint := assertNoVPSOrPassword(t, fmt.Errorf("конфиг: GETCONF: неожиданный ответ"))
		if !strings.Contains(strings.ToLower(hint), "relay") {
			t.Fatalf("expected relay hint, got %q", hint)
		}
	})

	t.Run("GETCONF with FATAL_AUTH still hints password", func(t *testing.T) {
		hint := workerErrorHint(fmt.Errorf("конфиг: GETCONF: FATAL_AUTH: неверный пароль"))
		if !strings.Contains(strings.ToLower(hint), "пароль") {
			t.Fatalf("expected auth hint, got %q", hint)
		}
	})

	t.Run("TURN Allocate timeout hints TURN relay", func(t *testing.T) {
		hint := workerErrorHint(fmt.Errorf("TURN Allocate: timeout"))
		if !strings.Contains(hint, "TURN relay") {
			t.Fatalf("expected TURN relay hint, got %q", hint)
		}
	})

	t.Run("DTLS handshake deadline exceeded hints handshake timeout", func(t *testing.T) {
		hint := workerErrorHint(fmt.Errorf("DTLS хендшейк: context deadline exceeded"))
		if !strings.Contains(strings.ToLower(hint), "handshake") {
			t.Fatalf("expected handshake timeout hint, got %q", hint)
		}
	})

	t.Run("FATAL_AUTH hints invalid password", func(t *testing.T) {
		hint := workerErrorHint(fmt.Errorf("FATAL_AUTH: неверный пароль"))
		if !strings.Contains(strings.ToLower(hint), "неверный пароль") {
			t.Fatalf("expected auth hint, got %q", hint)
		}
	})

	t.Run("nil error returns empty string", func(t *testing.T) {
		if got := workerErrorHint(nil); got != "" {
			t.Fatalf("expected empty hint for nil, got %q", got)
		}
	})
}
