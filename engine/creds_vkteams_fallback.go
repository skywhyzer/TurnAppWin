package main

// Автономный резервный путь получения TURN-кредов (Layer 3A):
// если дисковый кэш пуст/просрочен И основной минтер подписки
// недоступен (белые списки > 8 ч или ТСПУ), клиент сам проходит гостевую
// цепочку VK Teams (u.myteam.vmailru.net + calls.okcdn.ru), получает свежие
// 8-часовые креды и сохраняет их в кэш.
//
// Инвариант безопасности: при HTTP 401/403 (отозванный/просроченный токен
// подписки) автономный fallback СТРОГО запрещён.

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	tlsprofiles "github.com/bogdanfinn/tls-client/profiles"
)

const (
	vkTeamsMyteamBase     = "https://u.myteam.vmailru.net"
	vkTeamsOKCDNBase      = "https://calls.okcdn.ru"
	vkTeamsAPIVersion     = "v149"
	vkTeamsAppKey         = "CIAPPDKGDIHBABABA"
	vkTeamsClientType     = "SDK_JS"
	vkTeamsClientVersion  = "1.1"
	vkTeamsGuestScope     = "calls/probe"
	vkTeamsTeamCaps       = "094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"
	vkTeamsSessionTimeout = "2592000"

	vkTeamsFallbackTimeout        = 40 * time.Second
	vkTeamsFallbackRequestTimeout = 20 * time.Second
	vkTeamsBgFallbackThreshold    = 30 * time.Minute
)

// vkTeamsChrome146Profiles — согласованные заголовки Chrome 146 под TLS-профиль
// profiles.Chrome_146 (Windows/macOS/Linux), чтобы JA3/JA4, HTTP/2 и Client Hints
// не противоречили друг другу.
var vkTeamsChrome146Profiles = []Profile{
	{
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
		SecChUa:         `"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"Windows"`,
	},
	{
		UserAgent:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
		SecChUa:         `"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"macOS"`,
	},
	{
		UserAgent:       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
		SecChUa:         `"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"`,
		SecChUaMobile:   "?0",
		SecChUaPlatform: `"Linux"`,
	},
}

func pickVKTeamsBrowserProfile() Profile {
	idx := vkTeamsCryptoIntn(len(vkTeamsChrome146Profiles))
	return vkTeamsChrome146Profiles[idx]
}

func vkTeamsCryptoIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int(binary.BigEndian.Uint32(b[:]) % uint32(n))
}

func vkTeamsReqID(now time.Time) string {
	prefix := 10000 + vkTeamsCryptoIntn(89000)
	return fmt.Sprintf("%d-%d", prefix, now.Unix())
}

// credsAutonomousFallbackEnabled — переключатель автономного fallback на гостевой
// VK Teams при недоступности минтера (откат одной правкой: выставить false).
var credsAutonomousFallbackEnabled = true

// localAutonomousCredsActive показывает, что текущая сессия запущена в локальном
// режиме (минтер выключен, креды получены напрямую через гостевой звонок VK Teams).
// Используется при переполучении кредов после истечения/401, чтобы не уходить в
// интерактивный VK_AUTH_REQUIRED.
var localAutonomousCredsActive atomic.Bool

type autonomousCredClient struct {
	// HTTP — опциональный stdlib-клиент (используется в юнит-тестах httptest).
	// Если HTTP == nil и BrowserTLS == true (продакшн по умолчанию), каждый
	// цикл mintPayload использует браузерный tls-client с профилем Chrome_146.
	HTTP       *http.Client
	BrowserTLS bool
	MyteamBase string
	OKCDNBase  string
	Now        func() time.Time

	// Расхождение часов с сервером по HTTP Date последнего ответа: exp TURN
	// креда выдан по часам VK/OK, и без поправки телефон с уехавшими часами
	// отверг бы свежий набор (P2-3).
	skewMu   sync.Mutex
	lastSkew time.Duration
}

type vkTeamsRequestSession struct {
	tlsClient tlsclient.HttpClient
	profile   Profile
}

var defaultVKTeamsFallbackClient = newVKTeamsFallbackClient()

func newVKTeamsFallbackClient() *autonomousCredClient {
	return &autonomousCredClient{
		BrowserTLS: true,
		MyteamBase: vkTeamsMyteamBase,
		OKCDNBase:  vkTeamsOKCDNBase,
		Now:        time.Now,
	}
}

// isAutonomousFallbackAllowed разрешает автономное получение кредов ТОЛЬКО при
// транспортных/серверных сбоях минтера (таймауты, отказ соединения, 5xx, 429).
// При HTTP 401/403 (отзыв или истечение подписки) fallback строго запрещён.
func isAutonomousFallbackAllowed(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, "HTTP 401") ||
		strings.Contains(msg, "HTTP 403") ||
		strings.Contains(msg, "HTTP 404") ||
		strings.Contains(msg, "HTTP 400") ||
		strings.HasPrefix(msg, "remote creds: no URL") ||
		strings.HasPrefix(msg, "remote creds: bad URL") ||
		strings.HasPrefix(msg, "remote creds: bad payload") {
		return false
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "remote creds: fetch:") ||
		strings.Contains(low, "remote creds: read:") ||
		strings.Contains(low, "remote creds: http 5") ||
		strings.Contains(low, "remote creds: http 429") ||
		strings.Contains(low, "timeout") ||
		strings.Contains(low, "deadline") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "refused") ||
		strings.Contains(low, "reset") ||
		strings.Contains(low, "unreachable")
}

// formatCredsStateFromFallback собирает маркер успешного автономного получения кредов.
func formatCredsStateFromFallback(sets int, expUnix, refreshedAtUnix int64) string {
	return fmt.Sprintf("%s|fallback", formatCredsState(true, sets, expUnix, refreshedAtUnix, ""))
}

// emitCredsStateFromFallback печатает CREDS_STATE|ok|...|fallback в stdout.
func emitCredsStateFromFallback(sets int, expUnix, refreshedAtUnix int64) {
	fmt.Printf("%s\n", formatCredsStateFromFallback(sets, expUnix, refreshedAtUnix))
}

// refreshAutonomousFallbackCreds получает свежие TURN-креды напрямую через
// гостевой VK Teams, инжектирует их, сохраняет в кэш (если задан) и обновляет пул.
func refreshAutonomousFallbackCreds(ctx context.Context, cfg remoteCredsConfig) ([]string, int, int64, error) {
	return refreshAutonomousFallbackCredsWithClient(ctx, cfg, defaultVKTeamsFallbackClient)
}

func refreshAutonomousFallbackCredsWithClient(
	ctx context.Context,
	cfg remoteCredsConfig,
	client *autonomousCredClient,
) ([]string, int, int64, error) {
	if client == nil {
		return nil, 0, 0, errors.New("autonomous fallback: nil client")
	}
	payload, err := client.mintPayload(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	codes, injected, minExp := applyRemoteCredsWithExpiry(payload)
	if injected == 0 {
		return nil, 0, 0, errors.New("autonomous fallback: no usable credential sets")
	}
	now := client.now()
	if strings.TrimSpace(cfg.CachePath) != "" {
		if err := saveRemoteCredsCache(cfg.CachePath, payload, now); err != nil {
			log.Printf("[CREDS] не удалось сохранить автономные креды в кэш: %v", err)
		}
	}
	if pool := currentGlobalHashPool(); pool != nil {
		pool.updateSlots(codes)
	}
	remoteCredsMu.Lock()
	remoteCredsLastOK = now
	remoteCredsExp = minExp
	remoteCredsErr = ""
	remoteCredsMu.Unlock()

	applyCredsToActiveGroups(codes)
	emitCredsStateFromFallback(injected, minExp, now.Unix())
	return codes, injected, minExp, nil
}

func (c *autonomousCredClient) newRequestSession() (*vkTeamsRequestSession, error) {
	sess := &vkTeamsRequestSession{
		profile: pickVKTeamsBrowserProfile(),
	}
	if c.HTTP == nil && c.BrowserTLS {
		timeoutSec := int(vkTeamsFallbackRequestTimeout / time.Second)
		if timeoutSec <= 0 {
			timeoutSec = 20
		}
		tc, err := tlsclient.NewHttpClient(
			tlsclient.NewNoopLogger(),
			tlsclient.WithTimeoutSeconds(timeoutSec),
			tlsclient.WithClientProfile(tlsprofiles.Chrome_146),
			tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
		)
		if err != nil {
			return nil, fmt.Errorf("autonomous fallback: init browser tls client: %w", err)
		}
		sess.tlsClient = tc
	}
	return sess, nil
}

func (c *autonomousCredClient) mintPayload(ctx context.Context) (remoteCredsPayload, error) {
	sess, err := c.newRequestSession()
	if err != nil {
		return remoteCredsPayload{}, err
	}
	now := c.now()
	deviceID, err := vkTeamsRandomUUID()
	if err != nil {
		return remoteCredsPayload{}, err
	}
	guestName := generateName()

	// 1. Гостевая сессия VK Teams (аккаунт не требуется).
	guestBody, err := json.Marshal(map[string]any{
		"reqId": vkTeamsReqID(now),
		"params": map[string]any{
			"name":   guestName,
			"scopes": []string{vkTeamsGuestScope},
		},
	})
	if err != nil {
		return remoteCredsPayload{}, err
	}
	guestResp, err := c.postJSON(ctx, sess, c.myteam("/api/"+vkTeamsAPIVersion+"/rapi/auth/guest"), guestBody, nil)
	if err != nil {
		return remoteCredsPayload{}, err
	}
	token, _ := vkTeamsDigString(guestResp, "results", "token")
	sn, _ := vkTeamsDigString(guestResp, "results", "sn")
	if token == "" {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: no guest token in %s", vkTeamsSafeJSONSummary(guestResp))
	}

	// 2. WIM-сессия -> aimsid.
	form := url.Values{}
	form.Set("ts", strconv.FormatInt(now.Unix(), 10))
	form.Set("a", token)
	form.Set("userSn", sn)
	form.Set("k", "ic1zmlWFTdkiTnkL")
	form.Set("view", "online")
	form.Set("clientName", "webVKTeams")
	form.Set("language", "ru-RU")
	form.Set("deviceId", deviceID)
	form.Set("sessionTimeout", vkTeamsSessionTimeout)
	form.Set("assertCaps", vkTeamsTeamCaps)
	form.Set("events", "myInfo,presence,webrtcMsg")
	sessionResp, err := c.postForm(ctx, sess, c.myteam("/api/"+vkTeamsAPIVersion+"/wim/aim/startSession"), form)
	if err != nil {
		return remoteCredsPayload{}, err
	}
	aimsid, _ := vkTeamsDigString(sessionResp, "response", "data", "aimsid")
	if aimsid == "" {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: no aimsid in %s", vkTeamsSafeJSONSummary(sessionResp))
	}

	// 3. Call auth token.
	callBody, err := json.Marshal(map[string]any{
		"reqId":  vkTeamsReqID(now),
		"aimsid": aimsid,
	})
	if err != nil {
		return remoteCredsPayload{}, err
	}
	callResp, err := c.postJSON(
		ctx,
		sess,
		c.myteam("/api/"+vkTeamsAPIVersion+"/rapi/okcalls/getAuthToken"),
		callBody,
		map[string]string{"X-Teams-Aimsid": aimsid},
	)
	if err != nil {
		return remoteCredsPayload{}, err
	}
	callsToken, _ := vkTeamsDigString(callResp, "results", "token")
	if callsToken == "" {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: no calls token in %s", vkTeamsSafeJSONSummary(callResp))
	}

	// 4. OK Calls auth.anonymLogin -> session_key.
	sessionData, err := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      deviceID,
		"client_version": vkTeamsClientVersion,
		"client_type":    vkTeamsClientType,
		"auth_token":     callsToken,
	})
	if err != nil {
		return remoteCredsPayload{}, err
	}
	loginForm := url.Values{}
	loginForm.Set("method", "auth.anonymLogin")
	loginForm.Set("application_key", vkTeamsAppKey)
	loginForm.Set("format", "JSON")
	loginForm.Set("session_data", string(sessionData))
	loginResp, err := c.postForm(ctx, sess, c.okcdn("/fb.do"), loginForm)
	if err != nil {
		return remoteCredsPayload{}, err
	}
	if apiErr := vkTeamsClassifyOKError(loginResp); apiErr != nil {
		return remoteCredsPayload{}, apiErr
	}
	sessionKey, _ := vkTeamsDigString(loginResp, "session_key")
	if sessionKey == "" {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: no session_key in %s", vkTeamsSafeJSONSummary(loginResp))
	}

	// 5. vchat.startConversation -> join_link + turn_server.
	conversationID, err := vkTeamsRandomUUID()
	if err != nil {
		return remoteCredsPayload{}, err
	}
	startForm := url.Values{}
	startForm.Set("method", "vchat.startConversation")
	startForm.Set("application_key", vkTeamsAppKey)
	startForm.Set("format", "JSON")
	startForm.Set("session_key", sessionKey)
	startForm.Set("anonymToken", callsToken)
	startForm.Set("conversationId", conversationID)
	startForm.Set("isVideo", "true")
	startForm.Set("protocolVersion", "6")
	startForm.Set("createJoinLink", "true")
	convResp, err := c.postForm(ctx, sess, c.okcdn("/fb.do"), startForm)
	if err != nil {
		return remoteCredsPayload{}, err
	}
	if apiErr := vkTeamsClassifyOKError(convResp); apiErr != nil {
		return remoteCredsPayload{}, apiErr
	}

	joinLink, _ := convResp["join_link"].(string)
	code := normalizeVKJoinHash(joinLink)
	if code == "" {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: missing join_link in %s", vkTeamsSafeJSONSummary(convResp))
	}
	user, _ := vkTeamsDigString(convResp, "turn_server", "username")
	pass, _ := vkTeamsDigString(convResp, "turn_server", "credential")
	urls := vkTeamsStringList(vkTeamsDig(convResp, "turn_server", "urls"))
	if user == "" || pass == "" || len(urls) == 0 {
		return remoteCredsPayload{}, fmt.Errorf("autonomous fallback: incomplete turn_server in %s", vkTeamsSafeJSONSummary(convResp))
	}
	expUnix := adjustCredExpiryLocal(parseVKTeamsCredExpiry(user, now), now, c.serverSkew())

	return remoteCredsPayload{
		Hashes: map[string]remoteCredsEntry{
			code: {
				User: user,
				Pass: pass,
				URLs: urls,
				Exp:  expUnix,
			},
		},
	}, nil
}

func parseVKTeamsCredExpiry(username string, now time.Time) int64 {
	head, _, ok := strings.Cut(strings.TrimSpace(username), ":")
	if ok && head != "" {
		if sec, err := strconv.ParseInt(head, 10, 64); err == nil && sec >= 1_600_000_000 && sec <= 4_100_000_000 {
			return sec
		}
	}
	return now.Add(7 * time.Hour).Unix()
}

func (c *autonomousCredClient) myteam(path string) string {
	base := strings.TrimSpace(c.MyteamBase)
	if base == "" {
		base = vkTeamsMyteamBase
	}
	return strings.TrimRight(base, "/") + path
}

func (c *autonomousCredClient) okcdn(path string) string {
	base := strings.TrimSpace(c.OKCDNBase)
	if base == "" {
		base = vkTeamsOKCDNBase
	}
	return strings.TrimRight(base, "/") + path
}

func (c *autonomousCredClient) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func vkTeamsBrowserHeaders(profile Profile, contentType string, extra map[string]string, withAcceptEncoding bool) map[string]string {
	hdr := map[string]string{
		"User-Agent":         profile.UserAgent,
		"Accept":             "*/*",
		"Accept-Language":    "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
		"Content-Type":       contentType,
		"Origin":             "https://myteam.mail.ru",
		"Referer":            "https://myteam.mail.ru/",
		"sec-ch-ua":          profile.SecChUa,
		"sec-ch-ua-mobile":   profile.SecChUaMobile,
		"sec-ch-ua-platform": profile.SecChUaPlatform,
		"Sec-Fetch-Dest":     "empty",
		"Sec-Fetch-Mode":     "cors",
		"Sec-Fetch-Site":     "cross-site",
	}
	if withAcceptEncoding {
		hdr["Accept-Encoding"] = "gzip, deflate, br, zstd"
	}
	for k, v := range extra {
		hdr[k] = v
	}
	return hdr
}

func (c *autonomousCredClient) postJSON(ctx context.Context, sess *vkTeamsRequestSession, endpoint string, body []byte, hdr map[string]string) (map[string]any, error) {
	return c.doRequest(ctx, sess, endpoint, "application/json", string(body), hdr)
}

func (c *autonomousCredClient) postForm(ctx context.Context, sess *vkTeamsRequestSession, endpoint string, form url.Values) (map[string]any, error) {
	return c.doRequest(ctx, sess, endpoint, "application/x-www-form-urlencoded", form.Encode(), nil)
}

func (c *autonomousCredClient) doRequest(ctx context.Context, sess *vkTeamsRequestSession, endpoint, contentType, bodyStr string, extra map[string]string) (map[string]any, error) {
	profile := pickVKTeamsBrowserProfile()
	if sess != nil && sess.profile.UserAgent != "" {
		profile = sess.profile
	}

	if sess != nil && sess.tlsClient != nil {
		req, err := fhttp.NewRequestWithContext(ctx, fhttp.MethodPost, endpoint, strings.NewReader(bodyStr))
		if err != nil {
			return nil, err
		}
		for k, v := range vkTeamsBrowserHeaders(profile, contentType, extra, true) {
			req.Header.Set(k, v)
		}
		resp, err := sess.tlsClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("autonomous fallback: http: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("autonomous fallback: read: %w", err)
		}
		body := raw
		if enc := resp.Header.Get("Content-Encoding"); enc != "" {
			if decoded, decErr := okCallsDecodeBody(raw, enc); decErr == nil {
				body = decoded
			}
		}
		return c.decodeResponse(resp.StatusCode, resp.Header.Get("Date"), body)
	}

	if c.HTTP == nil {
		return nil, errors.New("autonomous fallback: no HTTP client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(bodyStr))
	if err != nil {
		return nil, err
	}
	for k, v := range vkTeamsBrowserHeaders(profile, contentType, extra, false) {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("autonomous fallback: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("autonomous fallback: read: %w", err)
	}
	return c.decodeResponse(resp.StatusCode, resp.Header.Get("Date"), body)
}

func (c *autonomousCredClient) decodeResponse(statusCode int, dateHeader string, body []byte) (map[string]any, error) {
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		// Тело ответа может содержать токены — в ошибку попадает только размер.
		return nil, fmt.Errorf("autonomous fallback: status %d, non-JSON body %d байт", statusCode, len(body))
	}
	if statusCode != http.StatusOK {
		return nil, fmt.Errorf("autonomous fallback: status %d body %s", statusCode, vkTeamsSafeJSONSummary(decoded))
	}
	c.noteServerDate(dateHeader)
	return decoded, nil
}

// noteServerDate запоминает расхождение локальных часов с сервером по Date.
func (c *autonomousCredClient) noteServerDate(dateHeader string) {
	skew := minterClockSkew(dateHeader, c.now())
	c.skewMu.Lock()
	c.lastSkew = skew
	c.skewMu.Unlock()
}

// serverSkew — расхождение локальных часов с сервером из последнего ответа.
func (c *autonomousCredClient) serverSkew() time.Duration {
	c.skewMu.Lock()
	defer c.skewMu.Unlock()
	return c.lastSkew
}

func vkTeamsClassifyOKError(resp map[string]any) error {
	var code int
	if v, ok := resp["error_code"].(float64); ok {
		code = int(v)
	}
	msg, _ := resp["error_msg"].(string)
	if code == 0 && msg == "" {
		return nil
	}
	if code == 29 || strings.Contains(strings.ToLower(msg), "rate limit") {
		return fmt.Errorf("autonomous fallback: rate limited (error_code=%d %s)", code, msg)
	}
	return fmt.Errorf("autonomous fallback: api error_code=%d %s", code, msg)
}

func vkTeamsDig(m map[string]any, path ...string) any {
	var cur any = m
	for _, key := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[key]
	}
	return cur
}

func vkTeamsDigString(m map[string]any, path ...string) (string, bool) {
	v, ok := vkTeamsDig(m, path...).(string)
	return v, ok && v != ""
}

func vkTeamsStringList(v any) []string {
	switch list := v.(type) {
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if list != "" {
			return []string{list}
		}
	}
	return nil
}

func vkTeamsRandomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("autonomous fallback: random uuid: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// vkTeamsSafeJSONSummary — безопасное описание ответа сервиса для логов и
// текстов ошибок: только имена ключей верхнего уровня, без значений. В
// значениях едут токены гостевой сессии, aimsid, session_key и TURN-пароль,
// поэтому сырой JSON в логи/ошибки не попадает (P1-8).
func vkTeamsSafeJSONSummary(v map[string]any) string {
	if len(v) == 0 {
		return "<пустой ответ>"
	}
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "ключи ответа: " + strings.Join(keys, ",")
}
