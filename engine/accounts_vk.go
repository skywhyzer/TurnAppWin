package main

// Локальный источник TURN-кредов на базе личного VK-аккаунта пользователя.
// Портировано с проверенного turnplus-server/internal/credminter/source_vk.go:
//   1. cookie -> POST login.vk.ru/?act=web_token (Chrome_133 TLS) -> access_token
//      (либо прямой OAuth-токен со scope messages)
//   2. POST api.vk.ru/method/calls.getSettings -> public_key (CFJCCIJGDIHBABABA)
//   3. POST api.vk.ru/method/messages.getCallToken -> call_token + api_base_url
//   4. callLink (либо calls.start, если ссылки ещё нет или старая умерла)
//   5. POST calls.okcdn.ru/fb.do auth.anonymLogin (v3, SDK_JS) -> session_key
//   6. POST calls.okcdn.ru/fb.do vchat.joinConversationByLink -> turn_server (client_type=VK)

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultAccountVKLoginBase = "https://login.vk.ru"
	defaultAccountVKAPIBase   = "https://api.vk.ru"
	defaultAccountOKCDNBase   = "https://calls.okcdn.ru"

	accountVKWebAppID      = "6287487"
	accountVKAPIVersion    = "5.276"
	accountVKDefaultAppKey = "CFJCCIJGDIHBABABA"
)

type vkCachedWebToken struct {
	token     string
	exp       time.Time
	maskedUID string
}

type vkLocalAccountSource struct {
	LoginVKBase string
	APIVKBase   string
	OKCDNBase   string
	HTTP        *http.Client
	Now         func() time.Time

	httpc accountChromeClient

	mu        sync.Mutex
	webTokens map[string]vkCachedWebToken
}

func newVKLocalAccountSource() *vkLocalAccountSource {
	return &vkLocalAccountSource{
		LoginVKBase: defaultAccountVKLoginBase,
		APIVKBase:   defaultAccountVKAPIBase,
		OKCDNBase:   defaultAccountOKCDNBase,
		Now:         time.Now,
		webTokens:   make(map[string]vkCachedWebToken),
	}
}

func (s *vkLocalAccountSource) Kind() string { return accountKindVK }

func (s *vkLocalAccountSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *vkLocalAccountSource) loginBase() string {
	if v := strings.TrimSpace(s.LoginVKBase); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAccountVKLoginBase
}

func (s *vkLocalAccountSource) apiBase() string {
	if v := strings.TrimSpace(s.APIVKBase); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAccountVKAPIBase
}

func (s *vkLocalAccountSource) okcdnBase(apiHint string) string {
	if v := strings.TrimSpace(s.OKCDNBase); v != "" && v != defaultAccountOKCDNBase {
		return strings.TrimRight(v, "/")
	}
	if h := strings.TrimSpace(apiHint); h != "" && (strings.HasPrefix(h, "https://") || strings.HasPrefix(h, "http://")) {
		return strings.TrimRight(h, "/")
	}
	return defaultAccountOKCDNBase
}

func (s *vkLocalAccountSource) post(
	ctx context.Context,
	endpoint, contentType, bodyStr, origin, referer string,
	extra map[string]string,
) (int, string, string, []byte, error) {
	s.httpc.HTTP = s.HTTP
	return s.httpc.postRaw(ctx, endpoint, contentType, bodyStr, origin, referer, extra)
}

func (s *vkLocalAccountSource) Mint(ctx context.Context, acc localAccount) (accountMintResult, string, error) {
	accessToken, maskedUID, err := s.resolveAccessToken(ctx, acc, false)
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "web_token", err
	}
	if maskedUID == "" {
		maskedUID = acc.MaskedUID
	}

	// Шаг 1: calls.getSettings -> public_key (при error_code=5 на cookie — 1 ретрай с обновлением web_token).
	publicKey, err := s.callsGetSettings(ctx, accessToken)
	if err != nil && errors.Is(err, errLocalAccountAuthExpired) && acc.AuthKind == accountAuthCookie {
		s.dropCachedWebToken(acc.ID)
		accessToken, maskedUID, err = s.resolveAccessToken(ctx, acc, true)
		if err != nil {
			return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "web_token", err
		}
		publicKey, err = s.callsGetSettings(ctx, accessToken)
	}
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "call_token", err
	}
	if publicKey == "" {
		publicKey = accountVKDefaultAppKey
	}

	// Шаг 2: messages.getCallToken -> call_token + api_base_url.
	callToken, apiBaseURL, err := s.messagesGetCallToken(ctx, accessToken)
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "call_token", err
	}

	// Шаг 3: joinCode (берём сохранённый callLink или создаём через calls.start).
	joinCode := normalizeAccountVKJoinCode(acc.CallLink)
	createdNew := false
	if joinCode == "" {
		joinCode, err = s.callsStart(ctx, accessToken)
		if err != nil {
			return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "call_token", err
		}
		createdNew = true
	}

	// Шаг 4: okcdn auth.anonymLogin (v3, SDK_JS) -> session_key, uid.
	okcdnURL := s.okcdnBase(apiBaseURL)
	sessionKey, okUID, err := s.okcdnAnonymLogin(ctx, okcdnURL, publicKey, callToken)
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "okcdn", err
	}
	if maskedUID == "" && okUID != "" {
		maskedUID = maskAccountUID(okUID)
	}

	// Шаг 5: okcdn vchat.joinConversationByLink -> TURN creds.
	creds, err := s.okcdnJoinByLink(ctx, okcdnURL, publicKey, sessionKey, joinCode)
	if err != nil && errors.Is(err, errLocalAccountCallUnavailable) && !createdNew {
		if freshCode, startErr := s.callsStart(ctx, accessToken); startErr == nil && freshCode != "" {
			joinCode = freshCode
			creds, err = s.okcdnJoinByLink(ctx, okcdnURL, publicKey, sessionKey, joinCode)
		}
	}
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindVK}, "okcdn", err
	}

	return accountMintResult{
		Code:        joinCode,
		RawCallLink: joinCode,
		MaskedUID:   maskedUID,
		Provider:    accountKindVK,
		Creds:       creds,
	}, "", nil
}

func (s *vkLocalAccountSource) dropCachedWebToken(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	delete(s.webTokens, id)
	s.mu.Unlock()
}

func (s *vkLocalAccountSource) resolveAccessToken(ctx context.Context, acc localAccount, forceRefresh bool) (string, string, error) {
	switch acc.AuthKind {
	case accountAuthOAuth:
		tok := extractAccountOAuthToken(acc.Secret)
		if tok == "" {
			return "", "", fmt.Errorf("%w: пустой OAuth-токен VK", errLocalAccountAuthExpired)
		}
		return tok, acc.MaskedUID, nil

	case accountAuthCookie:
		now := s.now()
		if !forceRefresh && acc.ID != "" {
			s.mu.Lock()
			cached, ok := s.webTokens[acc.ID]
			s.mu.Unlock()
			if ok && cached.token != "" && (cached.exp.IsZero() || now.Add(2*time.Minute).Before(cached.exp)) {
				return cached.token, cached.maskedUID, nil
			}
		}
		cookieHeader := normalizeAccountCookieHeader(acc.Secret)
		if cookieHeader == "" {
			return "", "", fmt.Errorf("%w: пустые cookies VK", errLocalAccountAuthExpired)
		}
		form := url.Values{}
		form.Set("version", "1")
		form.Set("app_id", accountVKWebAppID)
		status, _, _, body, err := s.post(
			ctx,
			s.loginBase()+"/?act=web_token",
			"application/x-www-form-urlencoded",
			form.Encode(),
			"https://vk.ru",
			"https://vk.ru/",
			map[string]string{"Cookie": cookieHeader},
		)
		if err != nil {
			return "", "", err
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return "", "", fmt.Errorf("%w: web_token HTTP %d", errLocalAccountAuthExpired, status)
		}
		var resp map[string]any
		if err := json.Unmarshal(body, &resp); err != nil {
			return "", "", fmt.Errorf("%w: web_token invalid JSON (HTTP %d)", errLocalAccountAPI, status)
		}
		typ, _ := resp["type"].(string)
		if typ != "okay" {
			errInfo, _ := vkTeamsDigString(resp, "error_info")
			if errInfo == "" {
				errInfo, _ = vkTeamsDigString(resp, "error")
			}
			if errInfo == "" {
				errInfo = "type=" + typ
			}
			return "", "", fmt.Errorf("%w: web_token отклонён (%s)", errLocalAccountAuthExpired, errInfo)
		}
		tok, _ := vkTeamsDigString(resp, "data", "access_token")
		if tok == "" {
			return "", "", fmt.Errorf("%w: web_token не вернул access_token", errLocalAccountAuthExpired)
		}
		var maskedUID string
		if uidNum, ok := vkTeamsDig(resp, "data", "user_id").(float64); ok && uidNum > 0 {
			maskedUID = maskAccountUID(strconv.FormatInt(int64(uidNum), 10))
		} else if uidStr, ok := vkTeamsDigString(resp, "data", "user_id"); ok {
			maskedUID = maskAccountUID(uidStr)
		}
		exp := now.Add(45 * time.Minute)
		if expNum, ok := vkTeamsDig(resp, "data", "expires").(float64); ok && expNum > 0 {
			exp = time.Unix(int64(expNum), 0)
		}
		if acc.ID != "" {
			s.mu.Lock()
			if s.webTokens == nil {
				s.webTokens = make(map[string]vkCachedWebToken)
			}
			s.webTokens[acc.ID] = vkCachedWebToken{token: tok, exp: exp, maskedUID: maskedUID}
			s.mu.Unlock()
		}
		return tok, maskedUID, nil

	default:
		return "", "", fmt.Errorf("неподдерживаемый тип входа VK: %q", acc.AuthKind)
	}
}

func (s *vkLocalAccountSource) callVKMethod(ctx context.Context, method, accessToken string, params url.Values) (map[string]any, error) {
	if params == nil {
		params = url.Values{}
	}
	params.Set("v", accountVKAPIVersion)
	params.Set("access_token", accessToken)
	status, _, _, body, err := s.post(
		ctx,
		s.apiBase()+"/method/"+method,
		"application/x-www-form-urlencoded",
		params.Encode(),
		"https://vk.ru",
		"https://vk.ru/",
		map[string]string{"Authorization": "Bearer " + accessToken},
	)
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("%w: %s HTTP %d invalid JSON", errLocalAccountAPI, method, status)
	}
	if errObj, ok := decoded["error"].(map[string]any); ok {
		code := 0
		if f, ok := errObj["error_code"].(float64); ok {
			code = int(f)
		}
		msg, _ := errObj["error_msg"].(string)
		switch code {
		case 5, 1117:
			return nil, fmt.Errorf("%w: %s error_code=%d %s", errLocalAccountAuthExpired, method, code, msg)
		case 6, 9, 29:
			return nil, fmt.Errorf("%w: %s error_code=%d %s", errLocalAccountRateLimited, method, code, msg)
		case 3:
			return nil, fmt.Errorf("%w: %s error_code=3 (нет прав messages?): %s", errLocalAccountAPI, method, msg)
		default:
			return nil, fmt.Errorf("%w: %s error_code=%d %s", errLocalAccountAPI, method, code, msg)
		}
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: %s HTTP %d", errLocalAccountAPI, method, status)
	}
	return decoded, nil
}

func (s *vkLocalAccountSource) callsGetSettings(ctx context.Context, accessToken string) (string, error) {
	resp, err := s.callVKMethod(ctx, "calls.getSettings", accessToken, nil)
	if err != nil {
		return "", err
	}
	pk, _ := vkTeamsDigString(resp, "response", "settings", "public_key")
	if pk == "" {
		pk, _ = vkTeamsDigString(resp, "response", "public_key")
	}
	return pk, nil
}

func (s *vkLocalAccountSource) messagesGetCallToken(ctx context.Context, accessToken string) (string, string, error) {
	params := url.Values{}
	params.Set("env", "production")
	resp, err := s.callVKMethod(ctx, "messages.getCallToken", accessToken, params)
	if err != nil {
		return "", "", err
	}
	token, _ := vkTeamsDigString(resp, "response", "token")
	if token == "" {
		return "", "", fmt.Errorf("%w: messages.getCallToken вернул пустой токен", errLocalAccountAPI)
	}
	apiBaseURL, _ := vkTeamsDigString(resp, "response", "api_base_url")
	return token, apiBaseURL, nil
}

func (s *vkLocalAccountSource) callsStart(ctx context.Context, accessToken string) (string, error) {
	resp, err := s.callVKMethod(ctx, "calls.start", accessToken, nil)
	if err != nil {
		return "", err
	}
	joinLink, _ := vkTeamsDigString(resp, "response", "join_link")
	code := normalizeAccountVKJoinCode(joinLink)
	if code == "" {
		return "", fmt.Errorf("%w: calls.start не вернул join_link", errLocalAccountAPI)
	}
	return code, nil
}

func (s *vkLocalAccountSource) okcdnAnonymLogin(ctx context.Context, okcdnBase, appKey, callToken string) (string, string, error) {
	deviceID, err := vkTeamsRandomUUID()
	if err != nil {
		return "", "", err
	}
	sessionData, err := json.Marshal(map[string]any{
		"version":        3,
		"device_id":      deviceID,
		"client_version": vkTeamsClientVersion,
		"client_type":    vkTeamsClientType,
		"auth_token":     callToken,
	})
	if err != nil {
		return "", "", err
	}
	form := url.Values{}
	form.Set("method", "auth.anonymLogin")
	form.Set("application_key", appKey)
	form.Set("format", "JSON")
	form.Set("session_data", string(sessionData))
	status, _, _, body, err := s.post(
		ctx,
		okcdnBase+"/fb.do",
		"application/x-www-form-urlencoded",
		form.Encode(),
		"https://vk.ru",
		"https://vk.ru/",
		nil,
	)
	if err != nil {
		return "", "", err
	}
	resp, err := decodeAccountAPIJSON(status, body)
	if err != nil {
		return "", "", err
	}
	if apiErr := classifyAccountOKCDNError(resp, false); apiErr != nil {
		return "", "", apiErr
	}
	sk, _ := vkTeamsDigString(resp, "session_key")
	if sk == "" {
		return "", "", fmt.Errorf("%w: okcdn auth.anonymLogin не вернул session_key", errLocalAccountAPI)
	}
	uid, _ := vkTeamsDigString(resp, "external_user_id")
	if uid == "" {
		uid, _ = vkTeamsDigString(resp, "uid")
	}
	return sk, uid, nil
}

func (s *vkLocalAccountSource) okcdnJoinByLink(ctx context.Context, okcdnBase, appKey, sessionKey, joinCode string) (remoteCredsEntry, error) {
	form := url.Values{}
	form.Set("method", "vchat.joinConversationByLink")
	form.Set("application_key", appKey)
	form.Set("format", "JSON")
	form.Set("session_key", sessionKey)
	form.Set("joinLink", joinCode)
	form.Set("isVideo", "true")
	form.Set("protocolVersion", "6")
	form.Set("capabilities", "253F")
	status, _, dateHdr, body, err := s.post(
		ctx,
		okcdnBase+"/fb.do",
		"application/x-www-form-urlencoded",
		form.Encode(),
		"https://vk.ru",
		"https://vk.ru/",
		nil,
	)
	if err != nil {
		return remoteCredsEntry{}, err
	}
	resp, err := decodeAccountAPIJSON(status, body)
	if err != nil {
		return remoteCredsEntry{}, err
	}
	if apiErr := classifyAccountOKCDNError(resp, true); apiErr != nil {
		return remoteCredsEntry{}, apiErr
	}
	now := s.now()
	skew := minterClockSkew(dateHdr, now)
	creds, _, err := parseAccountConversationTurn(resp, now, skew)
	return creds, err
}

func normalizeAccountVKJoinCode(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if idx := strings.Index(low, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if idx := strings.Index(low, "/join/"); idx >= 0 {
		s = s[idx+len("/join/"):]
	}
	if i := strings.IndexAny(s, "?#/"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
