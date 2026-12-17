package main

// Локальный источник TURN-кредов на базе личного ОК-аккаунта пользователя.
// Портировано с проверенного turnplus-server/internal/credminter/source_ok.go:
//   1. cookie -> POST ok.ru/web-api/v2/videochat/getCallToken (fallback /videochat/getCallToken)
//      с Chrome_133 TLS (либо прямой call_token $uumk...)
//   2. POST calls.okcdn.ru/fb.do auth.anonymLogin (v3, SDK_JS, CPCCMQKGDIHBABABA) -> session_key, uid
//   3. vchat.joinConversationByLink (если есть callLink) или vchat.startConversation -> turn_server (PORTAL)
//   4. Ключ кэша/пула — детерминированный 56-символьный синтетический base64url
//      (никогда ok.ru/joincall/..., чтобы не срабатывал isOKCallLink в creds.go).

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultAccountOKBase = "https://ok.ru"
	accountOKPortalKey   = "CPCCMQKGDIHBABABA"
)

// syntheticOKAccountHashKey возвращает детерминированный 56-символьный
// base64url-ключ (42 байта), безопасный для пула хешей и кэша: isOKCallLink
// на него не срабатывает, поэтому инжектированные TURN-креды используются напрямую.
func syntheticOKAccountHashKey(accountID, joinToken string) string {
	seed := strings.TrimSpace(accountID) + "|" + strings.TrimSpace(joinToken)
	h1 := sha256.Sum256([]byte("turnplus-ok-synth-key-v1-a:" + seed))
	h2 := sha256.Sum256([]byte("turnplus-ok-synth-key-v1-b:" + seed))
	var buf [42]byte
	copy(buf[:32], h1[:])
	copy(buf[32:], h2[:10])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

type okLocalAccountSource struct {
	OKBase    string
	OKCDNBase string
	HTTP      *http.Client
	Now       func() time.Time

	httpc accountChromeClient
}

func newOKLocalAccountSource() *okLocalAccountSource {
	return &okLocalAccountSource{
		OKBase:    defaultAccountOKBase,
		OKCDNBase: defaultAccountOKCDNBase,
		Now:       time.Now,
	}
}

func (s *okLocalAccountSource) Kind() string { return accountKindOK }

func (s *okLocalAccountSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *okLocalAccountSource) okBase() string {
	if v := strings.TrimSpace(s.OKBase); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAccountOKBase
}

func (s *okLocalAccountSource) okcdnBase(apiHint string) string {
	if v := strings.TrimSpace(s.OKCDNBase); v != "" && v != defaultAccountOKCDNBase {
		return strings.TrimRight(v, "/")
	}
	if h := strings.TrimSpace(apiHint); h != "" && (strings.HasPrefix(h, "https://") || strings.HasPrefix(h, "http://")) {
		return strings.TrimRight(h, "/")
	}
	return defaultAccountOKCDNBase
}

func (s *okLocalAccountSource) post(
	ctx context.Context,
	endpoint, contentType, bodyStr, origin, referer string,
	extra map[string]string,
) (int, string, string, []byte, error) {
	s.httpc.HTTP = s.HTTP
	return s.httpc.postRaw(ctx, endpoint, contentType, bodyStr, origin, referer, extra)
}

func (s *okLocalAccountSource) Mint(ctx context.Context, acc localAccount) (accountMintResult, string, error) {
	callToken, apiURL, err := s.resolveCallToken(ctx, acc)
	if err != nil {
		return accountMintResult{MaskedUID: acc.MaskedUID, Provider: accountKindOK}, "call_token", err
	}

	okcdnURL := s.okcdnBase(apiURL)
	sessionKey, okUID, err := s.okcdnAnonymLogin(ctx, okcdnURL, callToken)
	if err != nil {
		return accountMintResult{MaskedUID: acc.MaskedUID, Provider: accountKindOK}, "okcdn", err
	}
	maskedUID := maskAccountUID(okUID)
	if maskedUID == "" {
		maskedUID = acc.MaskedUID
	}

	joinToken := normalizeAccountOKJoinToken(acc.CallLink)
	var creds remoteCredsEntry
	if joinToken != "" {
		creds, err = s.okcdnJoinByLink(ctx, okcdnURL, sessionKey, joinToken)
		if err != nil && errors.Is(err, errLocalAccountCallUnavailable) {
			// Сохранённый ОК-звонок умер — создаём новый через startConversation.
			var freshJoin string
			creds, freshJoin, err = s.okcdnStartConversation(ctx, okcdnURL, sessionKey)
			if err == nil && freshJoin != "" {
				joinToken = normalizeAccountOKJoinToken(freshJoin)
			}
		}
	} else {
		var freshJoin string
		creds, freshJoin, err = s.okcdnStartConversation(ctx, okcdnURL, sessionKey)
		if err == nil && freshJoin != "" {
			joinToken = normalizeAccountOKJoinToken(freshJoin)
		}
	}
	if err != nil {
		return accountMintResult{MaskedUID: maskedUID, Provider: accountKindOK}, "okcdn", err
	}

	keySeed := joinToken
	if keySeed == "" {
		keySeed = acc.ID
	}
	synthKey := syntheticOKAccountHashKey(acc.ID, keySeed)
	return accountMintResult{
		Code:        synthKey,
		RawCallLink: joinToken,
		MaskedUID:   maskedUID,
		Provider:    accountKindOK,
		Creds:       creds,
	}, "", nil
}

func (s *okLocalAccountSource) resolveCallToken(ctx context.Context, acc localAccount) (string, string, error) {
	switch acc.AuthKind {
	case accountAuthCallToken:
		tok := strings.TrimSpace(acc.Secret)
		if tok == "" {
			return "", "", fmt.Errorf("%w: пустой OK call_token", errLocalAccountAuthExpired)
		}
		return tok, "", nil

	case accountAuthCookie:
		cookieHeader := normalizeAccountCookieHeader(acc.Secret)
		if cookieHeader == "" {
			return "", "", fmt.Errorf("%w: пустые cookies OK", errLocalAccountAuthExpired)
		}
		paths := []string{"/web-api/v2/videochat/getCallToken", "/videochat/getCallToken"}
		var lastErr error
		for i, p := range paths {
			status, loc, _, body, err := s.post(
				ctx,
				s.okBase()+p,
				"application/json",
				"{}",
				"https://ok.ru",
				"https://ok.ru/",
				map[string]string{"Cookie": cookieHeader},
			)
			if err != nil {
				return "", "", err
			}
			if status == http.StatusFound || status == http.StatusMovedPermanently ||
				status == http.StatusUnauthorized || status == http.StatusForbidden {
				if strings.Contains(strings.ToLower(loc), "anonym") ||
					status == http.StatusUnauthorized || status == http.StatusForbidden {
					return "", "", fmt.Errorf("%w: ok.ru отклонил cookies (HTTP %d)", errLocalAccountAuthExpired, status)
				}
				return "", "", fmt.Errorf("%w: ok.ru редирект (HTTP %d)", errLocalAccountAuthExpired, status)
			}
			if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) && i < len(paths)-1 {
				lastErr = fmt.Errorf("%w: ok.ru %s HTTP %d", errLocalAccountAPI, p, status)
				continue
			}
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				return "", "", fmt.Errorf("%w: ok.ru getCallToken невалидный JSON (HTTP %d)", errLocalAccountAPI, status)
			}
			if status != http.StatusOK {
				return "", "", fmt.Errorf("%w: ok.ru getCallToken HTTP %d", errLocalAccountAPI, status)
			}
			token, _ := vkTeamsDigString(decoded, "result", "token")
			apiURL, _ := vkTeamsDigString(decoded, "result", "apiUrl")
			if token == "" {
				token, _ = vkTeamsDigString(decoded, "token")
			}
			if apiURL == "" {
				apiURL, _ = vkTeamsDigString(decoded, "apiUrl")
			}
			if token == "" {
				return "", "", fmt.Errorf("%w: ok.ru getCallToken не вернул токен", errLocalAccountAuthExpired)
			}
			return token, apiURL, nil
		}
		if lastErr != nil {
			return "", "", lastErr
		}
		return "", "", fmt.Errorf("%w: ok.ru getCallToken не удался", errLocalAccountAPI)

	default:
		return "", "", fmt.Errorf("неподдерживаемый тип входа OK: %q", acc.AuthKind)
	}
}

func (s *okLocalAccountSource) okcdnAnonymLogin(ctx context.Context, okcdnBase, callToken string) (string, string, error) {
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
	form.Set("application_key", accountOKPortalKey)
	form.Set("format", "JSON")
	form.Set("session_data", string(sessionData))
	status, _, _, body, err := s.post(
		ctx,
		okcdnBase+"/fb.do",
		"application/x-www-form-urlencoded",
		form.Encode(),
		"https://ok.ru",
		"https://ok.ru/",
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
	uid, _ := vkTeamsDigString(resp, "uid")
	if uid == "" {
		uid, _ = vkTeamsDigString(resp, "external_user_id")
	}
	return sk, uid, nil
}

func (s *okLocalAccountSource) okcdnJoinByLink(ctx context.Context, okcdnBase, sessionKey, joinToken string) (remoteCredsEntry, error) {
	form := url.Values{}
	form.Set("method", "vchat.joinConversationByLink")
	form.Set("application_key", accountOKPortalKey)
	form.Set("format", "JSON")
	form.Set("session_key", sessionKey)
	form.Set("joinLink", joinToken)
	form.Set("isVideo", "true")
	form.Set("protocolVersion", "6")
	form.Set("capabilities", "253F")
	status, _, dateHdr, body, err := s.post(
		ctx,
		okcdnBase+"/fb.do",
		"application/x-www-form-urlencoded",
		form.Encode(),
		"https://ok.ru",
		"https://ok.ru/",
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

func (s *okLocalAccountSource) okcdnStartConversation(ctx context.Context, okcdnBase, sessionKey string) (remoteCredsEntry, string, error) {
	convID, err := vkTeamsRandomUUID()
	if err != nil {
		return remoteCredsEntry{}, "", err
	}
	form := url.Values{}
	form.Set("method", "vchat.startConversation")
	form.Set("application_key", accountOKPortalKey)
	form.Set("format", "JSON")
	form.Set("session_key", sessionKey)
	form.Set("conversationId", convID)
	form.Set("isVideo", "true")
	form.Set("protocolVersion", "6")
	form.Set("createJoinLink", "true")
	status, _, dateHdr, body, err := s.post(
		ctx,
		okcdnBase+"/fb.do",
		"application/x-www-form-urlencoded",
		form.Encode(),
		"https://ok.ru",
		"https://ok.ru/",
		nil,
	)
	if err != nil {
		return remoteCredsEntry{}, "", err
	}
	resp, err := decodeAccountAPIJSON(status, body)
	if err != nil {
		return remoteCredsEntry{}, "", err
	}
	if apiErr := classifyAccountOKCDNError(resp, true); apiErr != nil {
		return remoteCredsEntry{}, "", apiErr
	}
	now := s.now()
	skew := minterClockSkew(dateHdr, now)
	return parseAccountConversationTurn(resp, now, skew)
}

func normalizeAccountOKJoinToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if idx := strings.Index(low, "/joincall/"); idx >= 0 {
		s = s[idx+len("/joincall/"):]
	}
	if i := strings.IndexAny(s, "?#/"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
