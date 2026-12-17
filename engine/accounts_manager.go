package main

// Оркестратор локальных аккаунтов (VK / OK и будущие провайдеры) + одноразовый
// режим проверки -test-account.
//
// Поведение при нескольких аккаунтах:
//   - По умолчанию используется первый здоровый включённый аккаунт;
//   - При AUTH_EXPIRED или rate-limit/ошибке происходит автоматический failover
//     на следующий включённый аккаунт с публикацией ACCOUNT_STATUS|... в stdout;
//   - Успешно полученные 8-часовые TURN-креды инжектируются в движок, пишутся в
//     дисковый кэш и доставляются живым группам воркеров.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	accountMintTimeout     = 35 * time.Second
	accountTestStdinMaxLen = 256 << 10
)

type localAccountRuntime struct {
	expired       bool
	cooldownUntil time.Time
	lastCallLink  string
}

type localAccountsManager struct {
	sources map[string]LocalAccountSource
	now     func() time.Time

	mu       sync.Mutex
	runtimes map[string]*localAccountRuntime
}

func newLocalAccountsManager() *localAccountsManager {
	vk := newVKLocalAccountSource()
	ok := newOKLocalAccountSource()
	return &localAccountsManager{
		sources: map[string]LocalAccountSource{
			accountKindVK: vk,
			accountKindOK: ok,
		},
		now:      time.Now,
		runtimes: make(map[string]*localAccountRuntime),
	}
}

var defaultLocalAccountsManager = newLocalAccountsManager()

func (m *localAccountsManager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func (m *localAccountsManager) runtimeFor(id string) *localAccountRuntime {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runtimes == nil {
		m.runtimes = make(map[string]*localAccountRuntime)
	}
	rt, ok := m.runtimes[id]
	if !ok {
		rt = &localAccountRuntime{}
		m.runtimes[id] = rt
	}
	return rt
}

func (m *localAccountsManager) sourceFor(kind string) LocalAccountSource {
	return m.sources[strings.ToLower(strings.TrimSpace(kind))]
}

// mintFromAccounts загружает зашифрованный список аккаунтов и пытается получить
// TURN-креды с первого живого включённого аккаунта (с failover по списку).
func (m *localAccountsManager) mintFromAccounts(
	ctx context.Context,
	accounts []localAccount,
) (remoteCredsPayload, string, error) {
	if len(accounts) == 0 {
		return remoteCredsPayload{}, "", errNoEnabledLocalAccounts
	}
	now := m.nowTime()
	var lastErr error
	enabledCount := 0

	for _, acc := range accounts {
		if !acc.Enabled {
			continue
		}
		enabledCount++
		src := m.sourceFor(acc.Kind)
		if src == nil {
			continue
		}
		rt := m.runtimeFor(acc.ID)
		m.mu.Lock()
		isExpired := rt.expired
		inCooldown := !rt.cooldownUntil.IsZero() && now.Before(rt.cooldownUntil)
		if acc.CallLink == "" && rt.lastCallLink != "" {
			acc.CallLink = rt.lastCallLink
		}
		m.mu.Unlock()
		if isExpired || inCooldown {
			continue
		}

		res, stage, err := src.Mint(ctx, acc)
		if err != nil {
			lastErr = err
			detail := sanitizeAccountErrText(err.Error())
			if stage != "" {
				detail = stage + ": " + detail
			}
			m.mu.Lock()
			switch {
			case errors.Is(err, errLocalAccountAuthExpired):
				rt.expired = true
				m.mu.Unlock()
				emitAccountStatus(acc.ID, accountStatusExpired, res.MaskedUID, "", detail)
			case errors.Is(err, errLocalAccountRateLimited):
				rt.cooldownUntil = now.Add(accountCooldownDuration)
				m.mu.Unlock()
				emitAccountStatus(acc.ID, accountStatusCooldown, res.MaskedUID, "", detail)
			default:
				rt.cooldownUntil = now.Add(accountTransientCooldown)
				m.mu.Unlock()
				emitAccountStatus(acc.ID, accountStatusError, res.MaskedUID, "", detail)
			}
			log.Printf("[ACCOUNTS] аккаунт %s (%s) не выдал креды (%s): %s", acc.ID, acc.Kind, stage, sanitizeAccountErrText(err.Error()))
			continue
		}

		m.mu.Lock()
		rt.expired = false
		rt.cooldownUntil = time.Time{}
		if res.RawCallLink != "" {
			rt.lastCallLink = res.RawCallLink
		}
		m.mu.Unlock()

		emitAccountStatus(acc.ID, accountStatusActive, res.MaskedUID, res.RawCallLink, "ok")
		payload := remoteCredsPayload{
			Hashes: map[string]remoteCredsEntry{
				res.Code: res.Creds,
			},
		}
		return payload, res.Provider, nil
	}

	if enabledCount == 0 {
		return remoteCredsPayload{}, "", errNoEnabledLocalAccounts
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%w: все активные аккаунты истекли или на паузе", errNoEnabledLocalAccounts)
	}
	return remoteCredsPayload{}, "", lastErr
}

// refreshLocalAccountCreds добывает TURN-креды через локальные аккаунты,
// инжектирует их, сохраняет в CachePath, обновляет пул и живые группы.
func refreshLocalAccountCreds(
	ctx context.Context,
	remoteCfg remoteCredsConfig,
	accCfg localAccountsConfig,
) ([]string, int, int64, string, error) {
	return refreshLocalAccountCredsWithManager(ctx, remoteCfg, accCfg, defaultLocalAccountsManager)
}

func refreshLocalAccountCredsWithManager(
	ctx context.Context,
	remoteCfg remoteCredsConfig,
	accCfg localAccountsConfig,
	mgr *localAccountsManager,
) ([]string, int, int64, string, error) {
	if !accCfg.enabled() {
		return nil, 0, 0, "", errNoEnabledLocalAccounts
	}
	if mgr == nil {
		return nil, 0, 0, "", errors.New("accounts manager is nil")
	}
	key := getLocalAccountsKey()
	accounts, err := loadLocalAccounts(accCfg.FilePath, key)
	if err != nil {
		return nil, 0, 0, "", err
	}
	payload, provider, err := mgr.mintFromAccounts(ctx, accounts)
	if err != nil {
		return nil, 0, 0, "", err
	}
	codes, injected, minExp := applyRemoteCredsWithExpiry(payload)
	if injected == 0 {
		return nil, 0, 0, "", errors.New("local accounts: no usable credential sets")
	}
	now := mgr.nowTime()
	if strings.TrimSpace(remoteCfg.CachePath) != "" {
		if err := saveRemoteCredsCache(remoteCfg.CachePath, payload, now); err != nil {
			log.Printf("[ACCOUNTS] не удалось сохранить креды аккаунта в кэш: %v", err)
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
	emitCredsStateFromAccount(injected, minExp, now.Unix(), provider)
	return codes, injected, minExp, provider, nil
}

// refreshLocalAutonomousCreds — единая точка локальной добычи кредов (без минтера
// или при недоступности минтера): учитывает accountsMode (priority / fallback / off)
// и гостевой VK Teams.
func refreshLocalAutonomousCreds(ctx context.Context, remoteCfg remoteCredsConfig) ([]string, int, int64, error) {
	accCfg := getLocalAccountsConfig()

	if accCfg.isPriority() {
		accCtx, accCancel := context.WithTimeout(ctx, accountMintTimeout)
		codes, n, minExp, provider, err := refreshLocalAccountCreds(accCtx, remoteCfg, accCfg)
		accCancel()
		if err == nil && n > 0 {
			log.Printf("[ACCOUNTS] креды получены с личного аккаунта (%s): %d набор(ов)", provider, n)
			return codes, n, minExp, nil
		}
		if ctx.Err() != nil {
			return nil, 0, 0, ctx.Err()
		}
		if err != nil && !errors.Is(err, errNoEnabledLocalAccounts) {
			log.Printf("[ACCOUNTS] личные аккаунты не выдали креды (%s) — переходим на гостевой резерв", sanitizeAccountErrText(err.Error()))
		}
		if credsAutonomousFallbackEnabled {
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
			fbCodes, fbN, fbMinExp, fbErr := refreshAutonomousFallbackCreds(fbCtx, remoteCfg)
			fbCancel()
			if fbErr == nil && fbN > 0 {
				return fbCodes, fbN, fbMinExp, nil
			}
			if err != nil && !errors.Is(err, errNoEnabledLocalAccounts) {
				return nil, 0, 0, err
			}
			return nil, 0, 0, fbErr
		}
		return nil, 0, 0, err
	}

	// Режим fallback или off: сначала гостевой VK Teams, при сбое — личные аккаунты (если fallback).
	var guestErr error
	if credsAutonomousFallbackEnabled {
		fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
		fbCodes, fbN, fbMinExp, fbErr := refreshAutonomousFallbackCreds(fbCtx, remoteCfg)
		fbCancel()
		if fbErr == nil && fbN > 0 {
			return fbCodes, fbN, fbMinExp, nil
		}
		guestErr = fbErr
		if ctx.Err() != nil {
			return nil, 0, 0, ctx.Err()
		}
	}

	if accCfg.isFallback() {
		log.Printf("[ACCOUNTS] гостевой путь не сработал — пробуем личные аккаунты")
		accCtx, accCancel := context.WithTimeout(ctx, accountMintTimeout)
		codes, n, minExp, provider, accErr := refreshLocalAccountCreds(accCtx, remoteCfg, accCfg)
		accCancel()
		if accErr == nil && n > 0 {
			log.Printf("[ACCOUNTS] креды получены с резервного аккаунта (%s): %d набор(ов)", provider, n)
			return codes, n, minExp, nil
		}
		if accErr != nil && !errors.Is(accErr, errNoEnabledLocalAccounts) {
			return nil, 0, 0, accErr
		}
	}
	if guestErr != nil {
		return nil, 0, 0, guestErr
	}
	return nil, 0, 0, errors.New("нет доступных источников TURN-кредов")
}

// ─── Одноразовая проверка аккаунта (-test-account) ───

// formatAccountCheck собирает машинный маркер проверки одного аккаунта:
//
//	ACCOUNT_CHECK|<ok|expired|limited|error>|<stage>|<allocateMs>|<expUnix>|<relaysCount>|<maskedUid>|<callLink>|<detail>
func formatAccountCheck(
	status, stage string,
	allocateMs, expUnix int64,
	relaysCount int,
	maskedUID, callLink, detail string,
) string {
	s := strings.ToLower(strings.TrimSpace(status))
	switch s {
	case "ok", "expired", "limited":
	default:
		s = "error"
	}
	st := sanitizeHashCheckMessage(strings.TrimSpace(stage))
	uid := sanitizeHashCheckMessage(strings.TrimSpace(maskedUID))
	cl := sanitizeHashCheckMessage(strings.TrimSpace(callLink))
	det := sanitizeAccountErrText(detail)
	if det == "" {
		if s == "ok" {
			det = "OK"
		} else {
			det = "причина не указана"
		}
	}
	if relaysCount < 0 {
		relaysCount = 0
	}
	if expUnix < 0 {
		expUnix = 0
	}
	return fmt.Sprintf("%s%s|%s|%d|%d|%d|%s|%s|%s", accountCheckPrefix, s, st, allocateMs, expUnix, relaysCount, uid, cl, det)
}

func runTestAccountMode(ctx context.Context, cachePath string, tp *TurnParams) int {
	return runTestAccountWithReader(ctx, os.Stdin, cachePath, tp, defaultLocalAccountsManager)
}

func runTestAccountWithReader(
	ctx context.Context,
	r io.Reader,
	cachePath string,
	tp *TurnParams,
	mgr *localAccountsManager,
) int {
	raw, err := io.ReadAll(io.LimitReader(r, accountTestStdinMaxLen))
	if err != nil {
		fmt.Printf("%s\n", formatAccountCheck("error", "input", -1, 0, 0, "", "", "ошибка чтения входных данных"))
		return 1
	}
	var acc localAccount
	if err := json.Unmarshal(raw, &acc); err != nil {
		fmt.Printf("%s\n", formatAccountCheck("error", "input", -1, 0, 0, "", "", "некорректный формат данных аккаунта"))
		return 1
	}
	acc.Kind = strings.ToLower(strings.TrimSpace(acc.Kind))
	acc.AuthKind = strings.ToLower(strings.TrimSpace(acc.AuthKind))
	acc.Secret = strings.TrimSpace(acc.Secret)
	acc.CallLink = strings.TrimSpace(acc.CallLink)
	if acc.ID == "" {
		acc.ID = "test"
	}

	if mgr == nil {
		mgr = defaultLocalAccountsManager
	}
	src := mgr.sourceFor(acc.Kind)
	if src == nil {
		fmt.Printf("%s\n", formatAccountCheck("error", "input", -1, 0, 0, "", "", fmt.Sprintf("провайдер %q не поддерживается", acc.Kind)))
		return 1
	}

	mintCtx, mintCancel := context.WithTimeout(ctx, accountMintTimeout)
	res, stage, err := src.Mint(mintCtx, acc)
	mintCancel()
	if err != nil {
		status := "error"
		switch {
		case errors.Is(err, errLocalAccountAuthExpired):
			status = "expired"
		case errors.Is(err, errLocalAccountRateLimited):
			status = "limited"
		}
		fmt.Printf("%s\n", formatAccountCheck(status, stage, -1, 0, 0, res.MaskedUID, "", err.Error()))
		return 1
	}

	// Реальная проверка TURN Allocate по выданным кредам.
	probeStart := time.Now()
	probeCtx, probeCancel := context.WithTimeout(ctx, 12*time.Second)
	probeErr := probeTURNWithCredsFunc(probeCtx, tp, res.Creds.User, res.Creds.Pass, res.Creds.URLs, 0)
	probeCancel()
	allocateMs := time.Since(probeStart).Milliseconds()
	if probeErr != nil {
		fmt.Printf("%s\n", formatAccountCheck(
			"error",
			"allocate",
			allocateMs,
			res.Creds.Exp,
			len(res.Creds.URLs),
			res.MaskedUID,
			res.RawCallLink,
			probeErr.Error(),
		))
		return 1
	}

	// Прогрев дискового кэша, если передан cachePath и аккаунт включён.
	if strings.TrimSpace(cachePath) != "" && acc.Enabled {
		payload := remoteCredsPayload{
			Hashes: map[string]remoteCredsEntry{res.Code: res.Creds},
		}
		if err := saveRemoteCredsCache(cachePath, payload, mgr.nowTime()); err != nil {
			log.Printf("[ACCOUNTS] не удалось прогреть кэш после проверки: %v", err)
		}
	}

	fmt.Printf("%s\n", formatAccountCheck(
		"ok",
		"allocate",
		allocateMs,
		res.Creds.Exp,
		len(res.Creds.URLs),
		res.MaskedUID,
		res.RawCallLink,
		"TURN Allocate успешен",
	))
	return 0
}
