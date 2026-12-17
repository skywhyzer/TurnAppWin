package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeEncryptedAccountsTestFile(t *testing.T, dir string, key []byte, accounts []localAccount) string {
	t.Helper()
	plain, err := json.Marshal(localAccountsPayload{
		Version:  accountsPayloadVersion,
		Accounts: accounts,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	aead, err := encryptCredsAEAD(key, plain)
	if err != nil {
		t.Fatalf("encrypt payload: %v", err)
	}
	envBytes, err := json.Marshal(localAccountsEnvelope{
		Version: accountsEnvelopeVersion,
		SavedAt: time.Now().Unix(),
		AEAD:    aead,
	})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	p := filepath.Join(dir, "accounts.enc.json")
	if err := os.WriteFile(p, envBytes, 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	return p
}

func TestLoadLocalAccountsEncryptedAndRejectsPlaintext(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	path := writeEncryptedAccountsTestFile(t, dir, key, []localAccount{
		{
			ID:       "acc-vk-1",
			Kind:     accountKindVK,
			Label:    "VK Main",
			AuthKind: accountAuthCookie,
			Secret:   "remixsid=test_secret_cookie_value",
			Enabled:  true,
		},
	})

	loaded, err := loadLocalAccounts(path, key)
	if err != nil {
		t.Fatalf("loadLocalAccounts: %v", err)
	}
	if len(loaded) != 1 || loaded[0].ID != "acc-vk-1" || loaded[0].Kind != accountKindVK {
		t.Fatalf("unexpected loaded accounts: %+v", loaded)
	}

	// Wrong key must fail.
	wrongKey := make([]byte, 32)
	wrongKey[0] = ^key[0]
	if _, err := loadLocalAccounts(path, wrongKey); err == nil {
		t.Fatalf("expected error with wrong key")
	}

	// Plaintext file must be rejected.
	plainPath := filepath.Join(dir, "plain.json")
	if err := os.WriteFile(plainPath, []byte(`{"version":1,"accounts":[]}`), 0o600); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	if _, err := loadLocalAccounts(plainPath, key); err == nil {
		t.Fatalf("expected error for plaintext accounts file")
	}
}

func TestVKLocalAccountSourceCookieFlow(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	expUnix := now.Add(8 * time.Hour).Unix()

	var okcdnSrv *httptest.Server
	okcdnSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.FormValue("method") {
		case "auth.anonymLogin":
			if r.FormValue("application_key") != "CFJCCIJGDIHBABABA" {
				t.Errorf("unexpected app key: %s", r.FormValue("application_key"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_key":      "sk_vk_test",
				"external_user_id": "910741135000",
			})
		case "vchat.joinConversationByLink":
			if r.FormValue("joinLink") != "vkCallCode123" {
				t.Errorf("unexpected joinLink: %s", r.FormValue("joinLink"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"turn_server": map[string]any{
					"username":   fmt.Sprintf("%d:910741135000", expUnix),
					"credential": "turn_pass_vk",
					"urls":       []string{"turn:198.51.100.10:19302?transport=udp"},
				},
			})
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
	defer okcdnSrv.Close()

	vkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("act") == "web_token":
			if !strings.Contains(r.Header.Get("Cookie"), "remixsid=abc123456789") {
				t.Errorf("missing cookie header: %q", r.Header.Get("Cookie"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "okay",
				"data": map[string]any{
					"access_token": "vk1.a.test_web_token",
					"user_id":      910741135000,
					"expires":      now.Add(1 * time.Hour).Unix(),
				},
			})
		case r.URL.Path == "/method/calls.getSettings":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"response": map[string]any{
					"settings": map[string]any{"public_key": "CFJCCIJGDIHBABABA"},
				},
			})
		case r.URL.Path == "/method/messages.getCallToken":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"response": map[string]any{
					"token":        "call_tok_vk",
					"api_base_url": okcdnSrv.URL,
				},
			})
		case r.URL.Path == "/method/calls.start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"response": map[string]any{
					"join_link": "https://vk.com/call/join/vkCallCode123",
				},
			})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer vkSrv.Close()

	src := &vkLocalAccountSource{
		LoginVKBase: vkSrv.URL,
		APIVKBase:   vkSrv.URL,
		OKCDNBase:   okcdnSrv.URL,
		HTTP:        vkSrv.Client(),
		Now:         func() time.Time { return now },
	}
	res, stage, err := src.Mint(context.Background(), localAccount{
		ID:       "vk1",
		Kind:     accountKindVK,
		AuthKind: accountAuthCookie,
		Secret:   `[{"name":"remixsid","value":"abc123456789"}]`,
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("VK Mint failed (stage=%s): %v", stage, err)
	}
	if res.Code != "vkCallCode123" || res.RawCallLink != "vkCallCode123" {
		t.Fatalf("unexpected code/link: %+v", res)
	}
	if res.MaskedUID != "910***000" {
		t.Fatalf("unexpected maskedUID: %q", res.MaskedUID)
	}
	if res.Creds.Pass != "turn_pass_vk" || res.Creds.Exp != expUnix || len(res.Creds.URLs) != 1 {
		t.Fatalf("unexpected creds: %+v", res.Creds)
	}
}

func TestOKLocalAccountSourceCookieAndSyntheticKey(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	expUnix := now.Add(8 * time.Hour).Unix()

	okcdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		switch r.FormValue("method") {
		case "auth.anonymLogin":
			if r.FormValue("application_key") != "CPCCMQKGDIHBABABA" {
				t.Errorf("unexpected OK app key: %s", r.FormValue("application_key"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_key": "sk_ok_test",
				"uid":         "572001234567",
			})
		case "vchat.startConversation":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"join_link": "https://ok.ru/joincall/okRoomTokenXYZ",
				"turn_server": map[string]any{
					"username":   fmt.Sprintf("%d:572001234567", expUnix),
					"credential": "turn_pass_ok",
					"urls":       []string{"turn:203.0.113.20:19302?transport=udp"},
				},
			})
		default:
			http.Error(w, "unknown okcdn method", http.StatusBadRequest)
		}
	}))
	defer okcdnSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/web-api/v2/videochat/getCallToken":
			// Simulate 404 to test fallback to /videochat/getCallToken
			http.NotFound(w, r)
		case "/videochat/getCallToken":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"token":  "$uumk_test_ok_token",
					"apiUrl": okcdnSrv.URL,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer okSrv.Close()

	src := &okLocalAccountSource{
		OKBase:    okSrv.URL,
		OKCDNBase: okcdnSrv.URL,
		HTTP:      okSrv.Client(),
		Now:       func() time.Time { return now },
	}
	res, stage, err := src.Mint(context.Background(), localAccount{
		ID:       "ok1",
		Kind:     accountKindOK,
		AuthKind: accountAuthCookie,
		Secret:   "AUTHCODE=secret_auth; JSESSIONID=js_val",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("OK Mint failed (stage=%s): %v", stage, err)
	}
	if len(res.Code) != 56 {
		t.Fatalf("expected 56-char synthetic OK key, got len=%d (%q)", len(res.Code), res.Code)
	}
	if isOKCallLink(res.Code) {
		t.Fatalf("synthetic OK key must NOT match isOKCallLink: %q", res.Code)
	}
	if res.RawCallLink != "okRoomTokenXYZ" || res.MaskedUID != "572***567" {
		t.Fatalf("unexpected OK result: %+v", res)
	}
}

func TestOKLocalAccountSourceExpiredRedirect(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://ok.ru/dk?st.cmd=anonymMain")
		w.WriteHeader(http.StatusFound)
	}))
	defer okSrv.Close()

	src := &okLocalAccountSource{
		OKBase: okSrv.URL,
		HTTP:   okSrv.Client(),
	}
	_, stage, err := src.Mint(context.Background(), localAccount{
		ID:       "ok_exp",
		Kind:     accountKindOK,
		AuthKind: accountAuthCookie,
		Secret:   "AUTHCODE=expired",
		Enabled:  true,
	})
	if !errors.Is(err, errLocalAccountAuthExpired) {
		t.Fatalf("expected errLocalAccountAuthExpired, got stage=%s err=%v", stage, err)
	}
}

type stubLocalSource struct {
	kind string
	fn   func(ctx context.Context, acc localAccount) (accountMintResult, string, error)
}

func (s *stubLocalSource) Kind() string { return s.kind }
func (s *stubLocalSource) Mint(ctx context.Context, acc localAccount) (accountMintResult, string, error) {
	return s.fn(ctx, acc)
}

func TestAccountsManagerFailoverAndTestCommand(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	expUnix := now.Add(8 * time.Hour).Unix()
	mgr := &localAccountsManager{
		sources: map[string]LocalAccountSource{
			accountKindVK: &stubLocalSource{
				kind: accountKindVK,
				fn: func(_ context.Context, _ localAccount) (accountMintResult, string, error) {
					return accountMintResult{Provider: accountKindVK}, "web_token", errLocalAccountAuthExpired
				},
			},
			accountKindOK: &stubLocalSource{
				kind: accountKindOK,
				fn: func(_ context.Context, acc localAccount) (accountMintResult, string, error) {
					return accountMintResult{
						Code:        syntheticOKAccountHashKey(acc.ID, "room1"),
						RawCallLink: "room1",
						MaskedUID:   "572***999",
						Provider:    accountKindOK,
						Creds: remoteCredsEntry{
							User: fmt.Sprintf("%d:572000999", expUnix),
							Pass: "ok_pass",
							URLs: []string{"turn:203.0.113.5:19302?transport=udp"},
							Exp:  expUnix,
						},
					}, "", nil
				},
			},
		},
		now:      func() time.Time { return now },
		runtimes: make(map[string]*localAccountRuntime),
	}

	// Test failover: VK expired -> OK succeeds.
	dir := t.TempDir()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	_ = setLocalAccountsKeyHex(hex.EncodeToString(key))
	defer func() { _ = setLocalAccountsKeyHex("") }()

	accPath := writeEncryptedAccountsTestFile(t, dir, key, []localAccount{
		{ID: "vk-dead", Kind: accountKindVK, AuthKind: accountAuthCookie, Secret: "remixsid=dead", Enabled: true},
		{ID: "ok-live", Kind: accountKindOK, AuthKind: accountAuthCookie, Secret: "AUTHCODE=live", Enabled: true},
	})

	cachePath := filepath.Join(dir, "creds.json")
	codes, n, minExp, provider, err := refreshLocalAccountCredsWithManager(
		context.Background(),
		remoteCredsConfig{CachePath: cachePath},
		localAccountsConfig{FilePath: accPath, Mode: accountsModePriority},
		mgr,
	)
	if err != nil {
		t.Fatalf("expected failover to OK, got err: %v", err)
	}
	if n != 1 || len(codes) != 1 || provider != accountKindOK || minExp <= now.Unix() {
		t.Fatalf("unexpected failover result: codes=%v n=%d provider=%s exp=%d", codes, n, provider, minExp)
	}

	// Test -test-account command with stubbed TURN probe.
	origProbe := probeTURNWithCredsFunc
	defer func() { probeTURNWithCredsFunc = origProbe }()
	probeTURNWithCredsFunc = func(_ context.Context, _ *TurnParams, u, p string, urls []string, _ int) error {
		if u == "" || p == "" || len(urls) == 0 {
			return errors.New("empty turn creds")
		}
		return nil
	}

	accJSON, _ := json.Marshal(localAccount{
		ID:       "ok-live",
		Kind:     accountKindOK,
		AuthKind: accountAuthCookie,
		Secret:   "AUTHCODE=live",
		Enabled:  true,
	})
	origStdout := os.Stdout
	rPipe, wPipe, _ := os.Pipe()
	os.Stdout = wPipe
	exitCode := runTestAccountWithReader(context.Background(), bytes.NewReader(accJSON), cachePath, &TurnParams{Transport: turnTransportUDP}, mgr)
	_ = wPipe.Close()
	os.Stdout = origStdout
	outBytes, _ := io.ReadAll(rPipe)
	outStr := string(outBytes)

	if exitCode != 0 {
		t.Fatalf("expected exit 0, got %d, stdout=%s", exitCode, outStr)
	}
	if !strings.Contains(outStr, "ACCOUNT_CHECK|ok|allocate|") || !strings.Contains(outStr, "|572***999|room1|") {
		t.Fatalf("unexpected ACCOUNT_CHECK output: %s", outStr)
	}
}

func TestSanitizeAccountErrTextMasksSecrets(t *testing.T) {
	raw := "failed Cookie: remixsid=1_supersecretvalue; AUTHCODE=oksecret123; token=vk1.a.veryLongSecretToken123456 and $uumk_another_secret_ok"
	clean := sanitizeAccountErrText(raw)
	for _, secret := range []string{"1_supersecretvalue", "oksecret123", "veryLongSecretToken123456", "_another_secret_ok"} {
		if strings.Contains(clean, secret) {
			t.Fatalf("secret %q leaked in sanitized text: %q", secret, clean)
		}
	}
}
