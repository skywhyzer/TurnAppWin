package main

// Одноразовые команды управления кредами из подписки:
//   -refresh-creds: обновить креды в дисковый кэш (минтер -> автономный резерв) и выйти;
//   -check-creds:   проверить сохранённые креды реальным TURN Allocate и выйти.

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

const credsCheckPrefix = "CREDS_CHECK|"

// formatCredsCheck собирает машинный маркер результата проверки кредов:
//
//	CREDS_CHECK|<ok|error|empty>|<sets>|<expUnix>|<turnMs>|<sanitized detail>
func formatCredsCheck(status string, sets int, expUnix, turnMs int64, detail string) string {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "ok" && status != "empty" {
		status = "error"
	}
	if sets < 0 {
		sets = 0
	}
	if expUnix < 0 {
		expUnix = 0
	}
	cleanDetail := sanitizeProbeErr(detail)
	if cleanDetail == "" {
		cleanDetail = "причина не указана"
	}
	return fmt.Sprintf("%s%s|%d|%d|%d|%s", credsCheckPrefix, status, sets, expUnix, turnMs, cleanDetail)
}

// runRefreshCredsMode выполняет одноразовое обновление кредов (минтер -> резерв
// или сразу локальный гостевой звонок при выключенном минтере), сохраняет
// результат в дисковый кэш и печатает CREDS_STATE / CREDS_PROBE в stdout.
func runRefreshCredsMode(ctx context.Context, cfg remoteCredsConfig) int {
	accCfg := getLocalAccountsConfig()
	if !cfg.enabled() {
		if credsAutonomousFallbackEnabled || accCfg.enabled() {
			fbCtx, cancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
			_, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg)
			cancel()
			if fbErr == nil && fbN > 0 {
				return 0
			}
			errToEmit := fbErr
			if errToEmit == nil {
				errToEmit = fmt.Errorf("локальное получение кредов не удалось")
			}
			log.Printf("[CREDS] локальное обновление кредов не удалось: %v", errToEmit)
			emitCredsStateError(errToEmit)
			return 1
		}
		emitCredsStateError(fmt.Errorf("сервис кредов не настроен"))
		return 1
	}
	if accCfg.isPriority() {
		accCtx, accCancel := context.WithTimeout(ctx, accountMintTimeout)
		_, accN, _, _, accErr := refreshLocalAccountCreds(accCtx, cfg, accCfg)
		accCancel()
		if accErr == nil && accN > 0 {
			return 0
		}
		if accErr != nil {
			log.Printf("[CREDS] личные аккаунты при обновлении не выдали креды (%v) — пробуем минтер", sanitizeAccountErrText(accErr.Error()))
		}
	}
	_, n, err := refreshRemoteCredsWithRetry(ctx, cfg, 1, 0)
	if err == nil && n > 0 {
		return 0
	}
	if err != nil && (credsAutonomousFallbackEnabled || accCfg.isFallback()) && isAutonomousFallbackAllowed(err) {
		fbCtx, cancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
		_, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg)
		cancel()
		if fbErr == nil && fbN > 0 {
			return 0
		}
		log.Printf("[CREDS] автономный резерв при ручном обновлении не удался: %v", fbErr)
	}
	return 1
}

// runCheckCredsMode загружает креды из дискового кэша и проверяет их реальным
// TURN Allocate (до 2 наборов). Печатает CREDS_CHECK|... и возвращает 0/1.
func runCheckCredsMode(ctx context.Context, cachePath string, tp *TurnParams) int {
	codes, n, minExp, _, err := loadRemoteCredsCache(cachePath, time.Now())
	if err != nil {
		fmt.Printf("%s\n", formatCredsCheck("error", 0, 0, -1, "ошибка чтения кэша: "+err.Error()))
		return 1
	}
	if n == 0 || len(codes) == 0 {
		fmt.Printf("%s\n", formatCredsCheck("empty", 0, 0, -1, "кэш кредов пуст или устарел"))
		return 1
	}

	limit := len(codes)
	if limit > 2 {
		limit = 2
	}
	var lastErr error
	var elapsedMs int64 = -1
	for i := 0; i < limit; i++ {
		code := codes[i]
		u, p, urls, ok := getInjectedTurnCreds(code)
		if !ok {
			continue
		}
		start := time.Now()
		err = probeTURNWithCredsFunc(ctx, tp, u, p, urls, i)
		elapsedMs = time.Since(start).Milliseconds()
		if err == nil {
			fmt.Printf("%s\n", formatCredsCheck("ok", n, minExp, elapsedMs, "TURN Allocate успешен"))
			return 0
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("нет пригодных наборов в кэше")
	}
	fmt.Printf("%s\n", formatCredsCheck("error", n, minExp, elapsedMs, lastErr.Error()))
	return 1
}
