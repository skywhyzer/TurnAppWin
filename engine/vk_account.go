package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const accountCredsLifetime = 9 * time.Minute

type injectedTurnCreds struct {
	Username  string
	Password  string
	URLs      []string
	ExpiresAt time.Time
}

type turnCredsPayload struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
	// Exp is the absolute Unix expiry of the credential set (username prefix
	// <expiry_unix>:<key_id>). Zero means "use the local fallback lifetime".
	Exp int64 `json:"exp,omitempty"`
}

type vkCredsFile struct {
	Hashes map[string]turnCredsPayload `json:"hashes"`
}

var (
	vkAuthModeValue     atomic.Value
	vkAnonPathValue     atomic.Value
	injectedCredsMu     sync.RWMutex
	injectedCredsByLink map[string]injectedTurnCreds
)

func init() {
	vkAuthModeValue.Store("anonymous")
	vkAnonPathValue.Store("vkcalls")
	injectedCredsByLink = make(map[string]injectedTurnCreds)
}

// TurnCredsResultChan receives TURN credentials from Android stdin handler.
var TurnCredsResultChan = make(chan turnCredsPayload, 1)

func setVkAuthMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "anonymous" {
		mode = "account"
	}
	vkAuthModeValue.Store(mode)
	return mode
}

func getVkAuthMode() string {
	mode, _ := vkAuthModeValue.Load().(string)
	if mode == "" {
		return "anonymous"
	}
	return mode
}

func setVkAnonPath(path string) string {
	path = strings.ToLower(strings.TrimSpace(path))
	if path == "legacy" {
		vkAnonPathValue.Store("legacy")
		return "legacy"
	}
	vkAnonPathValue.Store("vkcalls")
	return "vkcalls"
}

func getVkAnonPath() string {
	path, _ := vkAnonPathValue.Load().(string)
	if path == "" {
		return "vkcalls"
	}
	return path
}

func drainTurnCredsResult() {
	select {
	case <-TurnCredsResultChan:
	default:
	}
}

func injectTurnCreds(link, user, pass string, urls []string) {
	injectTurnCredsWithExpiry(link, user, pass, urls, time.Time{})
}

// injectTurnCredsWithExpiry stores one credential set. expiry is the absolute
// credential expiry when the source knows it (cred-minter payload "exp"); zero
// falls back to the conservative local lifetime. It reports whether the set
// was stored (already expired sets are ignored). Расхождение часов с сервером
// компенсируется ДО вызова — по HTTP Date ответа (см. minterClockSkew), поэтому
// здесь exp трактуется в локальном времени.
func injectTurnCredsWithExpiry(link, user, pass string, urls []string, expiry time.Time) bool {
	link = strings.TrimSpace(link)
	addresses := turnURLsToEntries(urls)
	if link == "" || user == "" || pass == "" || len(addresses) == 0 {
		return false
	}
	ttl := accountCredsLifetime
	if !expiry.IsZero() {
		ttl = time.Until(expiry)
		if ttl <= 0 {
			log.Printf("[VK Auth] Ignoring already expired creds for link %s...", shortLink(link))
			return false
		}
	}
	injectedCredsMu.Lock()
	defer injectedCredsMu.Unlock()
	injectedCredsByLink[link] = injectedTurnCreds{
		Username:  user,
		Password:  pass,
		URLs:      cloneStringSlice(addresses),
		ExpiresAt: time.Now().Add(ttl),
	}
	return true
}

// pruneExpiredInjectedLocked удаляет набор, только если под Lock он всё ещё
// истёк. Между RUnlock и Lock другая горутина могла записать свежие креды для
// того же звонка — тогда трогать запись нельзя (TOCTOU, P0-1).
// Вызывается с захваченным injectedCredsMu.Lock().
func pruneExpiredInjectedLocked(link string, now time.Time) {
	cur, ok := injectedCredsByLink[link]
	if !ok || now.Before(cur.ExpiresAt) {
		return
	}
	delete(injectedCredsByLink, link)
}

func getInjectedTurnCreds(link string) (user, pass string, urls []string, ok bool) {
	link = strings.TrimSpace(link)
	injectedCredsMu.RLock()
	creds, exists := injectedCredsByLink[link]
	injectedCredsMu.RUnlock()
	if !exists {
		return "", "", nil, false
	}
	if time.Now().After(creds.ExpiresAt) {
		injectedCredsMu.Lock()
		pruneExpiredInjectedLocked(link, time.Now())
		injectedCredsMu.Unlock()
		return "", "", nil, false
	}
	return creds.Username, creds.Password, cloneStringSlice(creds.URLs), true
}

func invalidateInjectedTurnCreds(link string) {
	link = strings.TrimSpace(link)
	injectedCredsMu.Lock()
	delete(injectedCredsByLink, link)
	injectedCredsMu.Unlock()
}

func payloadExpiry(p turnCredsPayload) time.Time {
	if p.Exp > 0 {
		return time.Unix(p.Exp, 0)
	}
	return time.Time{}
}

func loadVkCredsFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var file vkCredsFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return err
	}
	for link, payload := range file.Hashes {
		injectTurnCredsWithExpiry(link, payload.User, payload.Pass, payload.URLs, payloadExpiry(payload))
	}
	log.Printf("[VK Auth] Loaded %d account TURN credential set(s) from file", len(file.Hashes))
	return nil
}

func handleTurnCredsStdinLine(line string) {
	line = strings.TrimPrefix(line, "TURN_CREDS|")
	if strings.HasPrefix(line, "error:") {
		drainTurnCredsResult()
		TurnCredsResultChan <- turnCredsPayload{}
		return
	}

	parts := strings.SplitN(line, "|", 2)
	if len(parts) != 2 {
		return
	}
	link := strings.TrimSpace(parts[0])
	payloadRaw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		log.Printf("[VK Auth] TURN_CREDS decode error: %v", err)
		return
	}
	var payload turnCredsPayload
	if err := json.Unmarshal(payloadRaw, &payload); err != nil {
		log.Printf("[VK Auth] TURN_CREDS JSON error: %v", err)
		return
	}
	if payload.User == "" || payload.Pass == "" || len(payload.URLs) == 0 {
		log.Printf("[VK Auth] TURN_CREDS rejected: empty fields for link %s...", shortLink(link))
		return
	}
	injectTurnCredsWithExpiry(link, payload.User, payload.Pass, payload.URLs, payloadExpiry(payload))
	normalized := turnURLsToAddresses(payload.URLs)
	payload.URLs = cloneStringSlice(normalized)
	drainTurnCredsResult()
	TurnCredsResultChan <- payload
	log.Printf("[VK Auth] Account TURN creds received for link %s... (urls=%d)", shortLink(link), len(payload.URLs))
}

// shouldEmitVkAuthRequired решает, можно ли просить у Android интерактивную
// VK-авторизацию. Только когда креды не автоматические: в режиме минтера или
// локального автономного получения запрос VK_AUTH_REQUIRED бесполезен — на
// Android он с пустым credsUrl роняет туннель, а Go встаёт на 5 минут в
// ожидании TurnCredsResultChan (P0-2).
type bypassInjectedCredsCtxKey struct{}

// withBypassInjectedCreds помечает контекст для обхода shortcut-кэша
// injectedCredsByLink при явном перевыпуске/обновлении TURN-кредов.
func withBypassInjectedCreds(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, bypassInjectedCredsCtxKey{}, true)
}

// shouldBypassInjectedCreds возвращает true, если запрос кредов должен пропустить
// ранее инжектированные креды и сходить за свежими (в локальный автономный
// генератор, минтер или интерактивную авторизацию).
func shouldBypassInjectedCreds(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	bypass, _ := ctx.Value(bypassInjectedCredsCtxKey{}).(bool)
	return bypass
}

func shouldEmitVkAuthRequired(cfg remoteCredsConfig, localAutonomousActive bool) bool {
	return !cfg.enabled() && !localAutonomousActive
}

func requestAccountTurnCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	link = strings.TrimSpace(link)
	if !shouldBypassInjectedCreds(ctx) {
		if u, p, urls, ok := getInjectedTurnCreds(link); ok {
			return u, p, urls, nil
		}
	}

	// cred-minter subscription: ask the minter for this link before falling
	// back to the interactive VK account flow.
	if u, p, urls, ok := remoteCredsForLink(ctx, link); ok {
		log.Printf("[STREAM %d] [VK Auth] Креды из подписки для %s...", streamID, shortLink(link))
		return u, p, urls, nil
	}

	cfg := getRemoteCredsConfig()
	if !shouldEmitVkAuthRequired(cfg, localAutonomousCredsActive.Load()) {
		// Авто-режим: интерактивной авторизации нет, а ждать TurnCredsResultChan
		// 5 минут нельзя — поток обязан быстро вернуть ошибку и уйти в ретрай.
		log.Printf("[STREAM %d] [VK Auth] Нет кредов для %s... в авто-режиме — ждать ручную авторизацию бессмысленно", streamID, shortLink(link))
		return "", "", nil, fmt.Errorf("TURN creds unavailable for %s...: auto-creds mode, VK account auth is disabled", shortLink(link))
	}

	drainTurnCredsResult()
	fmt.Printf("VK_AUTH_REQUIRED|%s\n", link)
	log.Printf("[STREAM %d] [VK Auth] Waiting for account TURN creds (link=%s...)", streamID, shortLink(link))

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	select {
	case payload := <-TurnCredsResultChan:
		if payload.User == "" {
			return "", "", nil, fmt.Errorf("VK account auth cancelled")
		}
		injectTurnCreds(link, payload.User, payload.Pass, payload.URLs)
		if u, p, urls, ok := getInjectedTurnCreds(link); ok {
			return u, p, urls, nil
		}
		return payload.User, payload.Pass, turnURLsToAddresses(payload.URLs), nil
	case <-waitCtx.Done():
		return "", "", nil, fmt.Errorf("VK account auth timeout: %w", waitCtx.Err())
	}
}

func shortLink(link string) string {
	// ОК-ссылка-приглашение — это «хеш» нового формата: в логах показываем
	// узнаваемый ok.ru/joincall/<начало токена>, а не первые 8 символов URL.
	if _, token, ok := normalizeOKCallLink(link); ok {
		if len(token) > 8 {
			token = token[:8]
		}
		return "ok.ru/joincall/" + token + "..."
	}
	if len(link) <= 8 {
		return link
	}
	return link[:8]
}

func fetchAccountVkCreds(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	if !shouldBypassInjectedCreds(ctx) {
		if u, p, urls, ok := getInjectedTurnCreds(link); ok {
			log.Printf("[STREAM %d] [VK Auth] Using injected account creds (urls=%d)", streamID, len(urls))
			return u, p, urls, nil
		}
	}
	return requestAccountTurnCreds(ctx, link, streamID)
}
