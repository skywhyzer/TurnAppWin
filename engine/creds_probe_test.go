package main

// Юнит-тесты фазовой пробы минтера кредов. Сеть — только loopback/заведомо
// несуществующий домен; таймауты в тестовых клиентах короткие (200-300 мс),
// чтобы не ждать 15-секундные константы продакшн-транспорта.

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newTestProbeHTTPClient — быстрый клиент для probeMinterEndpointWithClient:
// те же фазы, что у newMinterProbeClient, но с короткими таймаутами.
func newTestProbeHTTPClient(dialTimeout, tlsTimeout, headerTimeout, totalTimeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: dialTimeout}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   tlsTimeout,
			ResponseHeaderTimeout: headerTimeout,
			DisableKeepAlives:     true,
		},
		Timeout: totalTimeout,
	}
}

func TestProbeMinterEndpointOKPayload(t *testing.T) {
	const (
		key   = "device-key-1"
		token = "tok-1"
	)
	var gotAccept, gotAuth, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.URL.Query().Get("key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hashes":{}}`))
	}))
	defer srv.Close()

	cfg := remoteCredsConfig{URL: srv.URL + "/v1/creds", Key: key, Token: token}
	p, body := probeMinterEndpointWithClient(
		context.Background(),
		cfg,
		newTestProbeHTTPClient(300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 3*time.Second),
	)
	if !p.OK {
		t.Fatalf("OK = false, stage=%q err=%q", p.Stage, p.Err)
	}
	if p.Stage != "payload" {
		t.Fatalf("stage = %q, want payload", p.Stage)
	}
	if p.HTTPStatus != http.StatusOK {
		t.Fatalf("httpStatus = %d, want 200", p.HTTPStatus)
	}
	// 127.0.0.1 — IP-литерал: DNS-фаза не выполнялась, но это не ошибка.
	if p.DNSMs != 0 {
		t.Fatalf("dnsMs = %d, want 0 for an IP literal", p.DNSMs)
	}
	// plain http: TLS-фаза не выполнялась.
	if p.TLSMs != -1 {
		t.Fatalf("tlsMs = %d, want -1 for plain http", p.TLSMs)
	}
	if p.TCPMs < 0 || p.HTTPMs < 0 {
		t.Fatalf("tcpMs=%d httpMs=%d, want measured phases", p.TCPMs, p.HTTPMs)
	}
	if p.Err != "" {
		t.Fatalf("err = %q, want empty on success", p.Err)
	}
	if len(body) == 0 {
		t.Fatal("payload is empty")
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept = %q", gotAccept)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotKey != key {
		t.Fatalf("key query = %q", gotKey)
	}
}

func TestProbeMinterEndpointTCPRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"hashes":{}}`))
	}))
	addr := srv.URL
	srv.Close() // порт закрыт: TCP-коннект должен упасть

	p, body := probeMinterEndpointWithClient(
		context.Background(),
		remoteCredsConfig{URL: addr},
		newTestProbeHTTPClient(300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 2*time.Second),
	)
	if p.OK {
		t.Fatal("OK = true for a closed port")
	}
	if p.Stage != "tcp" {
		t.Fatalf("stage = %q, want tcp (err=%q)", p.Stage, p.Err)
	}
	if p.HTTPStatus != 0 {
		t.Fatalf("httpStatus = %d, want 0", p.HTTPStatus)
	}
	if p.Err == "" {
		t.Fatal("err is empty for a refused connection")
	}
	if p.DNSMs != 0 {
		t.Fatalf("dnsMs = %d, want 0 for an IP literal", p.DNSMs)
	}
	if body != nil {
		t.Fatalf("payload = %q, want nil without a response", string(body))
	}
}

func TestProbeMinterEndpointTLSSilentListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	// Голый listener: принимаем коннект и молчим — TLS-хендшейк обязан
	// упереться в TLSHandshakeTimeout.
	stop := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				<-stop
				_ = c.Close()
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
	})

	cfg := remoteCredsConfig{URL: "https://" + ln.Addr().String() + "/"}
	p, body := probeMinterEndpointWithClient(
		context.Background(),
		cfg,
		newTestProbeHTTPClient(200*time.Millisecond, 200*time.Millisecond, 500*time.Millisecond, 2*time.Second),
	)
	if p.OK {
		t.Fatal("OK = true for a silent TLS listener")
	}
	if p.Stage != "tls" {
		t.Fatalf("stage = %q, want tls (err=%q)", p.Stage, p.Err)
	}
	if p.HTTPStatus != 0 {
		t.Fatalf("httpStatus = %d, want 0", p.HTTPStatus)
	}
	if p.Err == "" {
		t.Fatal("err is empty for a failed TLS handshake")
	}
	if p.DNSMs != 0 {
		t.Fatalf("dnsMs = %d, want 0 for an IP literal", p.DNSMs)
	}
	if p.TLSMs <= 0 {
		t.Fatalf("tlsMs = %d, want a measured failed handshake duration", p.TLSMs)
	}
	if body != nil {
		t.Fatalf("payload = %q, want nil without a response", string(body))
	}
}

func TestProbeMinterEndpointSlowHeaders(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(800 * time.Millisecond):
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"hashes":{}}`))
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	// Заголовки не приходят за 200 мс — ResponseHeaderTimeout клиента.
	p, _ := probeMinterEndpointWithClient(
		context.Background(),
		remoteCredsConfig{URL: srv.URL},
		newTestProbeHTTPClient(200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, 2*time.Second),
	)
	if p.OK {
		t.Fatal("OK = true for a response without headers")
	}
	if p.Stage != "http" {
		t.Fatalf("stage = %q, want http (err=%q)", p.Stage, p.Err)
	}
	if p.HTTPStatus != 0 {
		t.Fatalf("httpStatus = %d, want 0 without response headers", p.HTTPStatus)
	}
	if p.Err == "" {
		t.Fatal("err is empty for a header timeout")
	}
	if p.HTTPMs <= 0 {
		t.Fatalf("httpMs = %d, want a measured header-timeout duration", p.HTTPMs)
	}
}

func TestProbeMinterEndpointHTTPStatuses(t *testing.T) {
	const subscriptionURL = "https://x.example/p?key=SEKR1&token=SEKR2"
	cases := []struct {
		name string
		code int
		body string
	}{
		{"unauthorized", http.StatusUnauthorized, "bad token: " + subscriptionURL},
		{"rate_limited", http.StatusTooManyRequests, "rate limited"},
		{"server_error", http.StatusInternalServerError, "boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			p, _ := probeMinterEndpointWithClient(
				context.Background(),
				remoteCredsConfig{URL: srv.URL},
				newTestProbeHTTPClient(300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 2*time.Second),
			)
			if p.OK {
				t.Fatalf("OK = true for HTTP %d", tc.code)
			}
			if p.Stage != "http" {
				t.Fatalf("stage = %q, want http", p.Stage)
			}
			if p.HTTPStatus != tc.code {
				t.Fatalf("httpStatus = %d, want %d", p.HTTPStatus, tc.code)
			}
			if p.Err == "" {
				t.Fatal("err is empty for a non-200 response")
			}
			marker := formatCredsProbe(p)
			fields := strings.Split(marker, "|")
			if len(fields) != 9 {
				t.Fatalf("marker fields = %d, want 9: %q", len(fields), marker)
			}
			if fields[7] != strconv.Itoa(tc.code) {
				t.Fatalf("marker httpStatus = %q, want %d: %q", fields[7], tc.code, marker)
			}
			for _, leak := range []string{"SEKR1", "SEKR2", "key=", "token="} {
				if strings.Contains(p.Err, leak) {
					t.Fatalf("p.Err leaks %q: %q", leak, p.Err)
				}
				if strings.Contains(marker, leak) {
					t.Fatalf("CREDS_PROBE leaks %q: %q", leak, marker)
				}
			}
		})
	}
}

func TestProbeMinterEndpointBadPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()

	p, _ := probeMinterEndpointWithClient(
		context.Background(),
		remoteCredsConfig{URL: srv.URL},
		newTestProbeHTTPClient(300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 2*time.Second),
	)
	if p.OK {
		t.Fatal("OK = true for a non-JSON payload")
	}
	if p.Stage != "payload" {
		t.Fatalf("stage = %q, want payload (err=%q)", p.Stage, p.Err)
	}
	if p.HTTPStatus != http.StatusOK {
		t.Fatalf("httpStatus = %d, want 200", p.HTTPStatus)
	}
	if p.Err == "" {
		t.Fatal("err is empty for a bad payload")
	}
}

func TestProbeMinterEndpointDNSFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	p, _ := probeMinterEndpointWithClient(
		ctx,
		remoteCredsConfig{URL: "https://host-nonexistent-probe-t1.invalid/"},
		newTestProbeHTTPClient(300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 4*time.Second),
	)
	if p.OK {
		t.Fatal("OK = true for a nonexistent host")
	}
	if p.Stage != "dns" {
		t.Fatalf("stage = %q, want dns (err=%q)", p.Stage, p.Err)
	}
	if p.HTTPStatus != 0 {
		t.Fatalf("httpStatus = %d, want 0", p.HTTPStatus)
	}
	if p.Err == "" {
		t.Fatal("err is empty for a DNS failure")
	}
}

func TestProbeMinterEndpointDisabled(t *testing.T) {
	fast := newTestProbeHTTPClient(200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond, time.Second)
	p, body := probeMinterEndpointWithClient(context.Background(), remoteCredsConfig{}, fast)
	if p.OK {
		t.Fatal("OK = true for a disabled minter")
	}
	if p.Stage != "disabled" {
		t.Fatalf("stage = %q, want disabled", p.Stage)
	}
	if p.DNSMs != -1 || p.TCPMs != -1 || p.TLSMs != -1 || p.HTTPMs != -1 {
		t.Fatalf("timings = %d/%d/%d/%d, want all -1", p.DNSMs, p.TCPMs, p.TLSMs, p.HTTPMs)
	}
	if p.HTTPStatus != 0 {
		t.Fatalf("httpStatus = %d, want 0", p.HTTPStatus)
	}
	if body != nil {
		t.Fatalf("payload = %q, want nil", string(body))
	}

	// Обёртка probeMinterEndpoint: пустой (пробельный) URL — тоже disabled,
	// сеть не трогаем.
	pw, _ := probeMinterEndpoint(context.Background(), remoteCredsConfig{URL: "   "})
	if pw.Stage != "disabled" || pw.OK {
		t.Fatalf("wrapper: stage=%q ok=%v, want disabled/false", pw.Stage, pw.OK)
	}
}

func TestFormatCredsProbe(t *testing.T) {
	p := minterProbe{
		OK:         false,
		Stage:      "tls",
		DNSMs:      3,
		TCPMs:      5,
		TLSMs:      -1,
		HTTPMs:     -1,
		HTTPStatus: 0,
		Err:        "boom\nline|tail",
	}
	got := formatCredsProbe(p)
	want := "CREDS_PROBE|error|tls|3|5|-1|-1|0|boom line/tail"
	if got != want {
		t.Fatalf("formatCredsProbe = %q, want %q", got, want)
	}
	if strings.Contains(got, "\n") || strings.Contains(got, "\r") {
		t.Fatalf("marker is not a single line: %q", got)
	}
	if strings.Count(got, "|") != 8 {
		t.Fatalf("marker has %d separators, want 8: %q", strings.Count(got, "|"), got)
	}

	ok := minterProbe{OK: true, Stage: "payload", DNSMs: 0, TCPMs: 1, TLSMs: -1, HTTPMs: 2, HTTPStatus: 200}
	if got := formatCredsProbe(ok); got != "CREDS_PROBE|ok|payload|0|1|-1|2|200|" {
		t.Fatalf("formatCredsProbe(ok) = %q", got)
	}
}

func TestFormatCredsUnavailable(t *testing.T) {
	p := minterProbe{Stage: "tcp", DNSMs: 0, TCPMs: -1, Err: "connection refused|raw"}
	got := formatCredsUnavailable(p)
	want := "CREDS_UNAVAILABLE|tcp|-1|connection refused/raw"
	if got != want {
		t.Fatalf("formatCredsUnavailable = %q, want %q", got, want)
	}
	if strings.Contains(got, "\n") || strings.Count(got, "|") != 3 {
		t.Fatalf("marker malformed: %q", got)
	}

	// Пустая причина подменяется заглушкой; payload-стадия отдаёт HTTPMs.
	noReason := minterProbe{Stage: "payload", HTTPMs: 7}
	if got := formatCredsUnavailable(noReason); got != "CREDS_UNAVAILABLE|payload|7|причина не указана" {
		t.Fatalf("formatCredsUnavailable(noReason) = %q", got)
	}

	// disabled: фаза не выполнялась — -1.
	disabled := minterProbe{Stage: "disabled", DNSMs: -1, TCPMs: -1, TLSMs: -1, HTTPMs: -1}
	if got := formatCredsUnavailable(disabled); got != "CREDS_UNAVAILABLE|disabled|-1|причина не указана" {
		t.Fatalf("formatCredsUnavailable(disabled) = %q", got)
	}
}

func TestCredsStartupRetryPlan(t *testing.T) {
	plan := credsStartupRetryPlan()
	if len(plan) != 7 {
		t.Fatalf("len(plan) = %d, want 7", len(plan))
	}
	want := []time.Duration{2, 3, 5, 8, 13, 20, 30}
	var total time.Duration
	for i, step := range plan {
		if step != want[i]*time.Second {
			t.Fatalf("plan[%d] = %v, want %v", i, step, want[i]*time.Second)
		}
		if i > 0 && step <= plan[i-1] {
			t.Fatalf("plan is not strictly increasing: %v", plan)
		}
		total += step
	}
	if total > 5*time.Minute {
		t.Fatalf("total retry plan = %v, want <= 5m", total)
	}
}

func TestNewMinterProbeClientDisablesKeepAlives(t *testing.T) {
	hc := newMinterProbeClient()
	if hc == nil {
		t.Fatal("nil client")
	}
	if want := remoteCredsRequestTimeout + remoteCredsTLSHandshakeTimeout; hc.Timeout != want {
		t.Fatalf("client timeout = %v, want %v", hc.Timeout, want)
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", hc.Transport)
	}
	if !tr.DisableKeepAlives {
		t.Fatal("DisableKeepAlives = false: probe must run the full DNS->TCP->TLS path")
	}
	if tr.DialContext == nil {
		t.Fatal("DialContext is nil")
	}
	if tr.TLSHandshakeTimeout != remoteCredsTLSHandshakeTimeout {
		t.Fatalf("TLSHandshakeTimeout = %v", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != remoteCredsRequestTimeout {
		t.Fatalf("ResponseHeaderTimeout = %v", tr.ResponseHeaderTimeout)
	}
}
