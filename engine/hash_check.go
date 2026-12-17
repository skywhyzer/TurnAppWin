package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
)

const (
	hashCheckTimeout     = 90 * time.Second
	hashCheckTurnTimeout = 12 * time.Second
)

type hashCheckEvent struct {
	Index    int    `json:"index"`
	Input    string `json:"input"`
	Hash     string `json:"hash"`
	Status   string `json:"status"`
	Message  string `json:"message"`
	ApiMs    int64  `json:"api_ms"`
	TurnMs   int64  `json:"turn_ms"`
	TotalMs  int64  `json:"total_ms"`
	TurnURLs int    `json:"turn_urls"`
}

// splitRawVkInputs разбивает сырую строку ссылок/хешей с сохранением невалидных
// элементов (в отличие от ParseHashes), чтобы -check-hashes мог явно сообщить
// об ошибке формата приглашения.
func splitRawVkInputs(raw string) []string {
	var items []string
	seen := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		item := strings.Trim(strings.TrimSpace(part), "<>\"'")
		if item == "" {
			continue
		}
		dedupKey := normalizeVKJoinHash(item)
		if dedupKey == "" {
			dedupKey = item
		}
		if _, ok := seen[dedupKey]; ok {
			continue
		}
		seen[dedupKey] = struct{}{}
		items = append(items, item)
	}
	return items
}

func isValidNormalizedVKHash(hash string) bool {
	if len(hash) < 6 {
		return false
	}
	for _, r := range hash {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// isValidInvitationInput — валидный вход для -check-hashes: либо VK-хеш в
// нормализованном виде, либо полная ОК-ссылка (ok.ru/joincall/...), которая
// содержит : / . и не проходит VK-валидатор.
func isValidInvitationInput(normalized string) bool {
	return isOKCallLink(normalized) || isValidNormalizedVKHash(normalized)
}

// probeTURNWithCreds проверяет реальное установление TURN-соединения (Allocate)
// с полученными у VK учётными данными и сразу освобождает allocation.
func probeTURNWithCreds(ctx context.Context, tp *TurnParams, user, pass string, turnURLs []string, idx int) error {
	if len(turnURLs) == 0 {
		return fmt.Errorf("нет TURN URL для проверки")
	}
	if tp == nil {
		tp = &TurnParams{Transport: turnTransportUDP}
	}

	attempts := len(turnURLs)
	if attempts > 2 {
		attempts = 2
	}

	var lastErr error
	for a := 0; a < attempts; a++ {
		target, err := selectTurnTarget(tp, turnURLs, idx+a, 0, nil)
		if err != nil {
			lastErr = err
			continue
		}
		attemptCtx, cancel := context.WithTimeout(ctx, hashCheckTurnTimeout)
		err = allocateAndReleaseTURN(attemptCtx, target, user, pass)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("TURN Allocate не удался")
	}
	return lastErr
}

func allocateAndReleaseTURN(ctx context.Context, target turnTarget, user, pass string) error {
	turnConn, turnConnCloser, err := dialTURNConn(ctx, target)
	if err != nil {
		return err
	}
	defer turnConnCloser.Close()

	stopWatch := context.AfterFunc(ctx, func() {
		_ = turnConnCloser.Close()
	})
	defer stopWatch()

	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr:         target.Addr,
		TURNServerAddr:         target.Addr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               user,
		Password:               pass,
		RequestedAddressFamily: turn.RequestedAddressFamilyIPv4,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		return fmt.Errorf("TURN клиент: %w", err)
	}
	defer tc.Close()

	if err := tc.Listen(); err != nil {
		return fmt.Errorf("TURN Listen: %w", err)
	}

	relay, err := tc.Allocate()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("TURN таймаут: %w", ctx.Err())
		}
		return fmt.Errorf("TURN Allocate: %w", err)
	}
	_ = relay.Close()
	return nil
}

// probeTURNAllocate оставлена как обёртка без кредов для legacy-вызовов; основной путь — probeTURNWithCredsFunc.
var probeTURNWithCredsFunc = probeTURNWithCreds

func runHashChecksWithOptions(ctx context.Context, rawInputs []string, tp *TurnParams, checkTURN bool) {
	log.Printf("[CHECK] Проверка VK-ссылок: %d (checkTURN=%t)", len(rawInputs), checkTURN)
	for i, rawInput := range rawInputs {
		normalized := normalizeVKJoinHash(rawInput)
		displayKey := normalized
		if displayKey == "" {
			displayKey = rawInput
		}

		fmt.Printf("HASH_CHECK_START|%d|%s\n", i+1, sanitizeHashCheckMessage(displayKey))

		if !isValidInvitationInput(normalized) {
			ev := hashCheckEvent{
				Index:   i + 1,
				Input:   rawInput,
				Hash:    normalized,
				Status:  "invalid",
				Message: "Некорректная ссылка приглашения (нужна ОК-ссылка ok.ru/joincall/... или хеш)",
			}
			emitHashCheckResult(ev)
			continue
		}

		checkCtx, cancel := context.WithTimeout(ctx, hashCheckTimeout)
		apiStart := time.Now()
		user, pass, turnURLs, err := getCredsFunc(checkCtx, normalized, 9000+i)
		apiMs := time.Since(apiStart).Milliseconds()

		var turnMs int64
		if err == nil && checkTURN {
			turnStart := time.Now()
			err = probeTURNWithCredsFunc(checkCtx, tp, user, pass, turnURLs, i)
			turnMs = time.Since(turnStart).Milliseconds()
		}
		cancel()

		totalMs := apiMs + turnMs
		status, message := classifyHashCheckError(err)
		if err == nil {
			status = "ok"
			if checkTURN {
				message = fmt.Sprintf("Соединение установлено (%d мс, TURN urls=%d)", totalMs, len(turnURLs))
			} else {
				message = fmt.Sprintf("TURN urls=%d (%d мс)", len(turnURLs), totalMs)
			}
		}

		ev := hashCheckEvent{
			Index:    i + 1,
			Input:    rawInput,
			Hash:     normalized,
			Status:   status,
			Message:  sanitizeHashCheckMessage(message),
			ApiMs:    apiMs,
			TurnMs:   turnMs,
			TotalMs:  totalMs,
			TurnURLs: len(turnURLs),
		}
		emitHashCheckResult(ev)
	}
}

func emitHashCheckResult(ev hashCheckEvent) {
	key := ev.Hash
	if key == "" {
		key = sanitizeHashCheckMessage(ev.Input)
	}
	fmt.Printf("HASH_CHECK|%d|%s|%s|%s\n", ev.Index, key, ev.Status, sanitizeHashCheckMessage(ev.Message))
	if rawJSON, err := json.Marshal(ev); err == nil {
		fmt.Printf("HASH_CHECK_V2|%s\n", rawJSON)
	}
}
