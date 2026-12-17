package main

// Живучесть стартового fetch кредов из подписки (минтер) и одноразовый режим
// фазовой пробы минтера (T7).
//
// Зачем: временный сбой минтера (сеть оператора, HTTP 5xx, TLS-таймаут) раньше
// убивал Go-процесс сразу после первой неудачи — приложение показывало ошибку,
// хотя через несколько секунд минтер отвечал. Теперь при пустом -vk стартовый
// fetch повторяется по плану credsStartupRetryPlan (2/3/5/8/13/20/30 с, до
// 8 попыток, суммарно ≤ 5 минут), а перед каждой паузой печатается машинный
// маркер CREDS_RETRY, чтобы UI показал попытку и обратный отсчёт.
//
// Откат — одна правка: credsStartupRetryEnabled = false возвращает прежнее
// поведение (мгновенный CREDS_UNAVAILABLE + log.Fatalf, без автоповтора).

import (
	"context"
	"fmt"
	"time"
)

// credsStartupRetryEnabled включает живучесть стартового fetch кредов.
//
// ОТКАТ ОДНОЙ ПРАВКОЙ: выставить false → прежнее поведение: мгновенный
// CREDS_UNAVAILABLE + log.Fatalf, без автоповтора.
var credsStartupRetryEnabled = true

// credsStartupRetryMaxAttempts — общий лимит попыток стартового fetch:
// стартовый fetch — попытка 1, дальше до 7 пауз из credsStartupRetryPlan.
const credsStartupRetryMaxAttempts = 8

// runProbeCredsMode — одноразовый режим -probe-creds: полная фазовая проба
// пути до минтера (DNS -> TCP -> TLS -> HTTP), печать CREDS_PROBE и выход.
// Вызывается из main до любых слушателей/TUN: ничего не поднимает и не слушает.
// Возврат: 0 — путь до минтера в порядке, 1 — любая упавшая стадия.
func runProbeCredsMode(ctx context.Context, cfg remoteCredsConfig) int {
	probe, _ := probeMinterEndpoint(ctx, cfg)
	fmt.Printf("%s\n", formatCredsProbe(probe))
	if probe.OK {
		return 0
	}
	return 1
}

// retryStartupRemoteCreds — боевая обёртка retryStartupRemoteCredsPlan с
// расписанием пауз по умолчанию (credsStartupRetryPlan).
func retryStartupRemoteCreds(ctx context.Context, cfg remoteCredsConfig, firstErr error) ([]string, int, error) {
	return retryStartupRemoteCredsPlan(ctx, cfg, firstErr, credsStartupRetryPlan())
}

// retryStartupRemoteCredsPlan повторяет стартовый fetch кредов по заданному
// плану пауз. firstErr — ошибка уже выполненного стартового fetch (попытка 1).
// Перед каждой паузой печатает CREDS_RETRY с последней известной стадией пробы
// минтера и санитизированной причиной. Отмена контекста — тихий выход:
// (nil, 0, ctx.Err()) без маркеров недоступности.
// plan передаётся параметром, чтобы тесты не ждали реальные 2..30 секунд.
func retryStartupRemoteCredsPlan(
	ctx context.Context,
	cfg remoteCredsConfig,
	firstErr error,
	plan []time.Duration,
) ([]string, int, error) {
	// Прежнее поведение: ни одного лишнего маркера, ошибка сразу наружу.
	if !credsStartupRetryEnabled {
		return nil, 0, firstErr
	}

	err := firstErr
	for i, pause := range plan {
		// Стартовый fetch был попыткой 1, первая пауза ведёт к попытке 2.
		attempt := i + 2
		stage, _, ok := lastMinterProbeInfo()
		if !ok || stage == "" {
			// Пробы ещё не было — сетевой путь не измерен, считаем HTTP-стадию.
			stage = "http"
		}
		reason := credsProbeReasonMissing
		if err != nil {
			reason = sanitizeHashCheckMessage(sanitizeCredsErrText(err.Error()))
		}
		fmt.Printf(
			"CREDS_RETRY|%d|%d|%d|%s|%s\n",
			attempt,
			credsStartupRetryMaxAttempts,
			pause.Milliseconds(),
			stage,
			reason,
		)

		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-time.After(pause):
		}

		codes, n, fetchErr := refreshRemoteCredsWithRetry(ctx, cfg, 1, 0)
		if fetchErr == nil {
			return codes, n, nil
		}
		err = fetchErr
	}
	return nil, 0, err
}
