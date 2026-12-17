package main

// Локальное шифрованное хранилище личных аккаунтов пользователя (VK / OK и
// будущие провайдеры) на устройстве.
//
// Формат файла на диске совпадает с creds_cache.go (envelope v2, AES-256-GCM):
//
//	{"version":2,"saved_at":...,"aead":"v1:<b64iv>:<b64ct||tag>"}
//
// Ключ шифрования (64 hex-символа = 32 байта) передаётся ТОЛЬКО через переменную
// окружения TURNPLUS_ACCOUNTS_KEY (никогда через аргументы CLI, чтобы не светить
// в /proc/<pid>/cmdline). Plaintext-файл аккаунтов строго запрещён.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	tlsprofiles "github.com/bogdanfinn/tls-client/profiles"
)

const (
	accountsModeOff      = "off"
	accountsModePriority = "priority"
	accountsModeFallback = "fallback"

	accountsEnvKeyName        = "TURNPLUS_ACCOUNTS_KEY"
	accountsEnvelopeVersion   = 2
	accountsPayloadVersion    = 1
	accountsFileMaxBytes      = 1 << 20
	accountsKeyBytes          = 32
	accountRequestTimeoutSec  = 20
	accountCooldownDuration   = 15 * time.Minute
	accountTransientCooldown  = 2 * time.Minute
	accountDefaultCredsTTL    = 7 * time.Hour

	accountKindVK = "vk"
	accountKindOK = "ok"

	accountAuthCookie    = "cookie"
	accountAuthOAuth     = "oauth"
	accountAuthCallToken = "call_token"

	accountStatusActive   = "ACTIVE"
	accountStatusExpired  = "EXPIRED"
	accountStatusCooldown = "COOLDOWN"
	accountStatusError    = "ERROR"

	accountStatusPrefix = "ACCOUNT_STATUS|"
	accountCheckPrefix  = "ACCOUNT_CHECK|"

	accountChrome133UA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	accountChrome133SecChUA = `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`
)

var (
	errLocalAccountAuthExpired     = errors.New("account authentication expired")
	errLocalAccountRateLimited     = errors.New("account rate limited")
	errLocalAccountCallUnavailable = errors.New("account call link unavailable")
	errLocalAccountAPI             = errors.New("account api error")
	errNoEnabledLocalAccounts      = errors.New("no enabled local accounts")
)

type localAccountsConfig struct {
	FilePath string
	Mode     string // off | priority | fallback
}

func normalizeAccountsMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case accountsModePriority:
		return accountsModePriority
	case accountsModeFallback:
		return accountsModeFallback
	default:
		return accountsModeOff
	}
}

func (c localAccountsConfig) enabled() bool {
	return strings.TrimSpace(c.FilePath) != "" && normalizeAccountsMode(c.Mode) != accountsModeOff
}

func (c localAccountsConfig) isPriority() bool {
	return c.enabled() && normalizeAccountsMode(c.Mode) == accountsModePriority
}

func (c localAccountsConfig) isFallback() bool {
	return c.enabled() && normalizeAccountsMode(c.Mode) == accountsModeFallback
}

// localAccount — запись одного личного аккаунта из зашифрованного хранилища.
// Поле Meta зарезервировано под расширяемые метаданные провайдеров (например,
// ссылки созданных комнат Сбер Джазз / Яндекс Телемост в будущих версиях).
type localAccount struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Label     string            `json:"label,omitempty"`
	AuthKind  string            `json:"authKind"`
	Secret    string            `json:"secret"`
	CallLink  string            `json:"callLink,omitempty"`
	MaskedUID string            `json:"maskedUid,omitempty"`
	Enabled   bool              `json:"enabled"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type localAccountsPayload struct {
	Version  int            `json:"version"`
	Accounts []localAccount `json:"accounts"`
}

type localAccountsEnvelope struct {
	Version int    `json:"version"`
	SavedAt int64  `json:"saved_at"`
	AEAD    string `json:"aead"`
}

// accountMintResult — результат получения TURN-кредов с одного аккаунта.
type accountMintResult struct {
	Code        string
	RawCallLink string
	MaskedUID   string
	Provider    string
	Creds       remoteCredsEntry
}

// LocalAccountSource — подключаемый провайдер добычи кредов с локального
// аккаунта (сейчас vk и ok; далее сюда же подключаются yandex, salutejazz и др.).
type LocalAccountSource interface {
	Kind() string
	Mint(ctx context.Context, acc localAccount) (res accountMintResult, stage string, err error)
}

var (
	localAccountsCfgMu sync.RWMutex
	localAccountsCfg   localAccountsConfig
	localAccountsKey   []byte
)

func setLocalAccountsConfig(cfg localAccountsConfig) {
	cfg.FilePath = strings.TrimSpace(cfg.FilePath)
	cfg.Mode = normalizeAccountsMode(cfg.Mode)
	localAccountsCfgMu.Lock()
	localAccountsCfg = cfg
	localAccountsCfgMu.Unlock()
}

func getLocalAccountsConfig() localAccountsConfig {
	localAccountsCfgMu.RLock()
	defer localAccountsCfgMu.RUnlock()
	return localAccountsCfg
}

func setLocalAccountsKeyHex(hexKey string) error {
	raw := strings.TrimSpace(hexKey)
	if raw == "" {
		localAccountsCfgMu.Lock()
		localAccountsKey = nil
		localAccountsCfgMu.Unlock()
		return nil
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", accountsEnvKeyName, err)
	}
	if len(key) != accountsKeyBytes {
		return fmt.Errorf("invalid %s length: want %d bytes, got %d", accountsEnvKeyName, accountsKeyBytes, len(key))
	}
	localAccountsCfgMu.Lock()
	localAccountsKey = key
	localAccountsCfgMu.Unlock()
	return nil
}

func getLocalAccountsKey() []byte {
	localAccountsCfgMu.RLock()
	defer localAccountsCfgMu.RUnlock()
	if len(localAccountsKey) != accountsKeyBytes {
		return nil
	}
	out := make([]byte, len(localAccountsKey))
	copy(out, localAccountsKey)
	return out
}

// loadLocalAccounts читает и расшифровывает accounts.enc.json.
// Plaintext-файлы без AEAD строго отвергаются.
func loadLocalAccounts(path string, key []byte) ([]localAccount, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	if len(key) != accountsKeyBytes {
		return nil, fmt.Errorf("accounts key is not set")
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("open accounts store: %w", err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, accountsFileMaxBytes))
	if err != nil {
		return nil, fmt.Errorf("read accounts store: %w", err)
	}
	var env localAccountsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode accounts envelope: %w", err)
	}
	if env.Version != accountsEnvelopeVersion || strings.TrimSpace(env.AEAD) == "" {
		return nil, fmt.Errorf("accounts store must use encrypted envelope v%d", accountsEnvelopeVersion)
	}
	plain, err := decryptCredsAEAD(key, env.AEAD)
	if err != nil {
		return nil, fmt.Errorf("decrypt accounts store: %w", err)
	}
	var payload localAccountsPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("decode accounts payload: %w", err)
	}
	if payload.Version != 0 && payload.Version != accountsPayloadVersion {
		return nil, fmt.Errorf("unsupported accounts payload version %d", payload.Version)
	}
	out := make([]localAccount, 0, len(payload.Accounts))
	for _, acc := range payload.Accounts {
		acc.ID = strings.TrimSpace(acc.ID)
		acc.Kind = strings.ToLower(strings.TrimSpace(acc.Kind))
		acc.AuthKind = strings.ToLower(strings.TrimSpace(acc.AuthKind))
		acc.Secret = strings.TrimSpace(acc.Secret)
		acc.CallLink = strings.TrimSpace(acc.CallLink)
		acc.MaskedUID = strings.TrimSpace(acc.MaskedUID)
		if acc.ID == "" || acc.Kind == "" || acc.Secret == "" {
			continue
		}
		out = append(out, acc)
	}
	return out, nil
}

// ─── Chrome_133 HTTP-клиент (VK/OK режут Go net/http по TLS-отпечатку) ───

type accountChromeClient struct {
	HTTP *http.Client

	mu        sync.Mutex
	tlsClient tlsclient.HttpClient
}

func (c *accountChromeClient) ensureTLS() (tlsclient.HttpClient, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tlsClient != nil {
		return c.tlsClient, nil
	}
	tc, err := tlsclient.NewHttpClient(
		tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(accountRequestTimeoutSec),
		tlsclient.WithClientProfile(tlsprofiles.Chrome_133),
		tlsclient.WithNotFollowRedirects(),
	)
	if err != nil {
		return nil, fmt.Errorf("init Chrome_133 tls client: %w", err)
	}
	c.tlsClient = tc
	return tc, nil
}

func accountChrome133Headers(contentType, origin, referer string, extra map[string]string, withEncoding bool) map[string]string {
	hdr := map[string]string{
		"User-Agent":         accountChrome133UA,
		"Accept":             "application/json, text/plain, */*",
		"Accept-Language":    "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
		"Content-Type":       contentType,
		"sec-ch-ua":          accountChrome133SecChUA,
		"sec-ch-ua-mobile":   "?0",
		"sec-ch-ua-platform": `"Windows"`,
		"Sec-Fetch-Dest":     "empty",
		"Sec-Fetch-Mode":     "cors",
		"Sec-Fetch-Site":     "same-site",
	}
	if origin != "" {
		hdr["Origin"] = origin
	}
	if referer != "" {
		hdr["Referer"] = referer
	}
	if withEncoding {
		hdr["Accept-Encoding"] = "gzip, deflate, br, zstd"
	}
	for k, v := range extra {
		hdr[k] = v
	}
	return hdr
}

// postRaw выполняет POST без авто-редиректов и возвращает (status, location, dateHeader, body).
func (c *accountChromeClient) postRaw(
	ctx context.Context,
	endpoint, contentType, bodyStr, origin, referer string,
	extra map[string]string,
) (int, string, string, []byte, error) {
	if c.HTTP != nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(bodyStr))
		if err != nil {
			return 0, "", "", nil, fmt.Errorf("build request: %w", err)
		}
		for k, v := range accountChrome133Headers(contentType, origin, referer, extra, false) {
			req.Header.Set(k, v)
		}
		clientCopy := *c.HTTP
		if clientCopy.CheckRedirect == nil {
			clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		resp, err := clientCopy.Do(req)
		if err != nil {
			return 0, "", "", nil, fmt.Errorf("http: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Date"), nil, fmt.Errorf("read body: %w", err)
		}
		return resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Date"), body, nil
	}

	tc, err := c.ensureTLS()
	if err != nil {
		return 0, "", "", nil, err
	}
	req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodPost, endpoint, strings.NewReader(bodyStr))
	if err != nil {
		return 0, "", "", nil, fmt.Errorf("build request: %w", err)
	}
	for k, v := range accountChrome133Headers(contentType, origin, referer, extra, true) {
		req.Header.Set(k, v)
	}
	resp, err := tc.Do(req)
	if err != nil {
		return 0, "", "", nil, fmt.Errorf("http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Date"), nil, fmt.Errorf("read body: %w", err)
	}
	body := raw
	if enc := resp.Header.Get("Content-Encoding"); enc != "" {
		if decoded, decErr := okCallsDecodeBody(raw, enc); decErr == nil {
			body = decoded
		}
	}
	return resp.StatusCode, resp.Header.Get("Location"), resp.Header.Get("Date"), body, nil
}

// ─── Утилиты нормализации, маскирования и маркеров ───

func normalizeAccountCookieHeader(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "[") {
		var list []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal([]byte(s), &list); err == nil && len(list) > 0 {
			parts := make([]string, 0, len(list))
			for _, item := range list {
				n := strings.TrimSpace(item.Name)
				v := strings.TrimSpace(item.Value)
				if n != "" && v != "" {
					parts = append(parts, n+"="+v)
				}
			}
			return strings.Join(parts, "; ")
		}
	}
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "; ")
	s = strings.TrimPrefix(s, "Cookie:")
	s = strings.TrimPrefix(s, "cookie:")
	parts := strings.Split(s, ";")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" && strings.Contains(p, "=") {
			cleaned = append(cleaned, p)
		}
	}
	return strings.Join(cleaned, "; ")
}

func extractAccountOAuthToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "access_token="); idx >= 0 {
		rest := s[idx+len("access_token="):]
		if amp := strings.IndexAny(rest, "& \r\n"); amp >= 0 {
			rest = rest[:amp]
		}
		return strings.TrimSpace(rest)
	}
	return s
}

func maskAccountUID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "***"
	}
	if len(s) <= 6 {
		return s[:1] + "***" + s[len(s)-1:]
	}
	return s[:3] + "***" + s[len(s)-3:]
}

var (
	accountCookieSecretRe = regexp.MustCompile(`(?i)\b(remixsid|remixnsid|remixdsid|AUTHCODE|JSESSIONID|tkn|BSSID|access_token)=[^;\s"'<>]+`)
	accountVKTokenRe      = regexp.MustCompile(`vk1\.[a-zA-Z0-9._-]{12,}`)
	accountOKTokenRe      = regexp.MustCompile(`\$uumk[a-zA-Z0-9._~+/=-]{8,}`)
)

func sanitizeAccountErrText(text string) string {
	if text == "" {
		return ""
	}
	clean := sanitizeCredsErrText(text)
	clean = accountCookieSecretRe.ReplaceAllString(clean, "$1=***")
	clean = accountVKTokenRe.ReplaceAllString(clean, "vk1.***")
	clean = accountOKTokenRe.ReplaceAllString(clean, "$uumk***")
	return sanitizeHashCheckMessage(clean)
}

func formatAccountStatus(id, status, maskedUID, callLink, detail string) string {
	cleanID := sanitizeHashCheckMessage(strings.TrimSpace(id))
	cleanStatus := strings.ToUpper(strings.TrimSpace(status))
	switch cleanStatus {
	case accountStatusActive, accountStatusExpired, accountStatusCooldown, accountStatusError:
	default:
		cleanStatus = accountStatusError
	}
	cleanUID := sanitizeHashCheckMessage(strings.TrimSpace(maskedUID))
	cleanLink := sanitizeHashCheckMessage(strings.TrimSpace(callLink))
	cleanDetail := sanitizeAccountErrText(detail)
	return fmt.Sprintf("%s%s|%s|%s|%s|%s", accountStatusPrefix, cleanID, cleanStatus, cleanUID, cleanLink, cleanDetail)
}

func emitAccountStatus(id, status, maskedUID, callLink, detail string) {
	if strings.TrimSpace(id) == "" {
		return
	}
	fmt.Printf("%s\n", formatAccountStatus(id, status, maskedUID, callLink, detail))
}

func formatCredsStateFromAccount(sets int, expUnix, refreshedAtUnix int64, provider string) string {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		p = "local"
	}
	return fmt.Sprintf("%s|account:%s", formatCredsState(true, sets, expUnix, refreshedAtUnix, ""), p)
}

func emitCredsStateFromAccount(sets int, expUnix, refreshedAtUnix int64, provider string) {
	fmt.Printf("%s\n", formatCredsStateFromAccount(sets, expUnix, refreshedAtUnix, provider))
}

func decodeAccountAPIJSON(status int, body []byte) (map[string]any, error) {
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("%w: HTTP %d non-JSON (%d bytes)", errLocalAccountAPI, status, len(body))
	}
	if status != http.StatusOK {
		if code, msg := accountOKErrorOf(resp); code != 0 || msg != "" {
			return resp, nil
		}
		return nil, fmt.Errorf("%w: HTTP %d (%s)", errLocalAccountAPI, status, vkTeamsSafeJSONSummary(resp))
	}
	return resp, nil
}

func accountOKErrorOf(resp map[string]any) (int, string) {
	var code int
	if v, ok := resp["error_code"].(float64); ok {
		code = int(v)
	}
	msg, _ := resp["error_msg"].(string)
	if code == 0 && msg == "" {
		if s, ok := resp["error"].(string); ok && s != "" {
			msg = s
		}
	}
	return code, msg
}

func classifyAccountOKCDNError(resp map[string]any, isJoin bool) error {
	code, msg := accountOKErrorOf(resp)
	if code == 0 && msg == "" {
		return nil
	}
	low := strings.ToLower(msg)
	switch {
	case code == 401 || code == 102 || code == 103 || code == 5 || code == 457:
		return fmt.Errorf("%w: okcdn error_code=%d %s", errLocalAccountAuthExpired, code, msg)
	case code == 29 || code == 6 || code == 9 || strings.Contains(low, "rate limit") || strings.Contains(low, "flood"):
		return fmt.Errorf("%w: okcdn error_code=%d %s", errLocalAccountRateLimited, code, msg)
	case isJoin && (code == 951 || code == 954 || code == 1114 || (code >= 9000 && code <= 9999) ||
		strings.Contains(low, "not found") || strings.Contains(low, "invalid") || strings.Contains(low, "ended")):
		return fmt.Errorf("%w: okcdn error_code=%d %s", errLocalAccountCallUnavailable, code, msg)
	default:
		return fmt.Errorf("%w: okcdn error_code=%d %s", errLocalAccountAPI, code, msg)
	}
}

func parseAccountConversationTurn(resp map[string]any, now time.Time, skew time.Duration) (remoteCredsEntry, string, error) {
	user, _ := vkTeamsDigString(resp, "turn_server", "username")
	pass, _ := vkTeamsDigString(resp, "turn_server", "credential")
	urls := vkTeamsStringList(vkTeamsDig(resp, "turn_server", "urls"))
	if user == "" || pass == "" || len(urls) == 0 {
		return remoteCredsEntry{}, "", fmt.Errorf("%w: incomplete turn_server (%s)", errLocalAccountAPI, vkTeamsSafeJSONSummary(resp))
	}
	expUnix := adjustCredExpiryLocal(parseVKTeamsCredExpiry(user, now), now, skew)
	joinLink, _ := resp["join_link"].(string)
	return remoteCredsEntry{
		User: user,
		Pass: pass,
		URLs: urls,
		Exp:  expUnix,
	}, joinLink, nil
}
