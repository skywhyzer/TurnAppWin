package main

import (
	"errors"
	"strings"
	"testing"
)

// Реальные тексты pion/turn/v5 при истёкших/неверных TURN-кредах.
func TestIsAuthErrorRecognizesTurnAuthFailures(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"401 unauthorized", errors.New("TURN Allocate: Allocate error response (error 401: Unauthorized)")},
		{"441 wrong credentials", errors.New("TURN Allocate: Allocate error response (error 441: Wrong Credentials)")},
		{"lowercase unauthorized", errors.New("turn allocate: unauthorized")},
		{"403 forbidden", errors.New("TURN Allocate: error 403: Forbidden")},
		{"forbidden text", errors.New("allocation forbidden by server")},
		{"inherited markers", errors.New("authentication failed")},
		{"invalid credential", errors.New("invalid credential")},
		{"stale nonce", errors.New("stale nonce")},
	}
	for _, tc := range cases {
		if !isAuthError(tc.err) {
			t.Errorf("%s: isAuthError(%q) = false, want true", tc.name, tc.err)
		}
	}

	notAuth := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"quota 486", errors.New("TURN Allocate: Allocate error response (error 486: Allocation Quota Reached)")},
		{"network timeout", errors.New("dial udp: i/o timeout")},
		{"context", errors.New("context canceled")},
	}
	for _, tc := range notAuth {
		if isAuthError(tc.err) {
			t.Errorf("%s: isAuthError(%v) = true, want false", tc.name, tc.err)
		}
	}
}

func TestTurnCredRefreshNeeded(t *testing.T) {
	cases := []struct {
		name    string
		errStr  string
		sessErr error
		want    bool
	}{
		{
			name:    "401 при Allocate",
			errStr:  "TURN Allocate: Allocate error response (error 401: Unauthorized)",
			sessErr: errors.New("TURN Allocate: Allocate error response (error 401: Unauthorized)"),
			want:    true,
		},
		{
			name:    "441 Wrong Credentials",
			errStr:  "TURN Allocate: Allocate error response (error 441: Wrong Credentials)",
			sessErr: errors.New("TURN Allocate: Allocate error response (error 441: Wrong Credentials)"),
			want:    true,
		},
		{
			name:    "403 Forbidden",
			errStr:  "TURN Allocate: error 403: Forbidden",
			sessErr: errors.New("TURN Allocate: error 403: Forbidden"),
			want:    true,
		},
		{
			name:    "attribute not found",
			errStr:  "TURN Allocate: attribute not found in Allocate response",
			sessErr: nil,
			want:    true,
		},
		{
			name:    "квота 486 не повод перевыпуска",
			errStr:  "TURN Allocate: Allocate error response (error 486: Allocation Quota Reached)",
			sessErr: errors.New("TURN Allocate: Allocate error response (error 486: Allocation Quota Reached)"),
			want:    false,
		},
		{
			name:    "сетевая ошибка не повод",
			errStr:  "dial udp 1.2.3.4:3478: i/o timeout",
			sessErr: errors.New("dial udp 1.2.3.4:3478: i/o timeout"),
			want:    false,
		},
	}
	for _, tc := range cases {
		if got := turnCredRefreshNeededByError(tc.errStr, tc.sessErr); got != tc.want {
			t.Errorf("%s: turnCredRefreshNeededByError(%q) = %v, want %v", tc.name, tc.errStr, got, tc.want)
		}
	}
}

func TestTurnCredRefreshNeededQuotaWinsOverAuthWord(t *testing.T) {
	// Строка с 486 и словом quota не должна стать cred-refresh даже если в
	// тексте случайно встретится «credential».
	errStr := "486 Allocation Quota Reached: credentials valid"
	if turnCredRefreshNeededByError(errStr, errors.New(strings.ToLower(errStr))) {
		t.Fatal("квота 486 не должна запускать перевыпуск кредов")
	}
}

func TestGetConfTimeoutTriggersCredsRefreshPolicy(t *testing.T) {
	if !isGetConfTimeoutError("конфиг: GETCONF: чтение ответа: i/o timeout") {
		t.Fatal("GETCONF i/o timeout должен распознаваться")
	}
	if !isGetConfTimeoutError("RAW-конфиг: GETCONF_RAW: context deadline exceeded") {
		t.Fatal("GETCONF_RAW deadline exceeded должен распознаваться")
	}
	if isGetConfTimeoutError("конфиг: GETCONF: FATAL_AUTH: неверный пароль") {
		t.Fatal("FATAL_AUTH не является таймаутом")
	}
	if isGetConfTimeoutError("dial udp 192.0.2.1:3478: i/o timeout") {
		t.Fatal("обычный dial timeout не является GETCONF timeout")
	}

	if shouldRefreshCredsOnGetConfTimeout(1, true, true) {
		t.Fatal("первый таймаут не должен сразу перевыпускать креды")
	}
	if !shouldRefreshCredsOnGetConfTimeout(2, true, true) {
		t.Fatal("два таймаута подряд при неполученном конфиге должны обновлять креды")
	}
	if shouldRefreshCredsOnGetConfTimeout(2, false, true) {
		t.Fatal("при уже полученном конфиге обновление не нужно")
	}
	if shouldRefreshCredsOnGetConfTimeout(2, true, false) {
		t.Fatal("при запрещённом автообновлении креды не перевыпускаются")
	}
}
