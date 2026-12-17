package main

// Гейт частоты обновления TURN-кредов группы (P1-4) и ожидание RESUME.
//
// При сбое сети/минтера девять воркеров одной группы одновременно вызывали
// refreshCreds и последовательно запускали девять полных refreshAutonomous-
// FallbackCreds (до 45 HTTP-запросов и до 360 с блокировки), потому что
// lastCredRefresh обновлялся только при успехе. Теперь неудача тоже закрывает
// окно, причём с экспоненциальным backoff и джиттером.

import (
	"context"
	"math/rand"
	"sync/atomic"
	"time"
)

const (
	// credsRefreshMinInterval — минимальный интервал между успешными
	// обновлениями кредов одной группы.
	credsRefreshMinInterval = 15 * time.Second
	// credsRefreshMaxBackoff — потолок backoff при серии неудач.
	credsRefreshMaxBackoff = 5 * time.Minute
)

// credsRefreshBackoff — пауза после неудачной попытки refreshCreds:
// 15 с → 30 с → 1 мин → 2 мин → 5 мин (дальше потолок).
func credsRefreshBackoff(failStreak int) time.Duration {
	if failStreak < 1 {
		failStreak = 1
	}
	d := credsRefreshMinInterval
	for i := 1; i < failStreak && d < credsRefreshMaxBackoff; i++ {
		d *= 2
	}
	if d > credsRefreshMaxBackoff {
		d = credsRefreshMaxBackoff
	}
	return d
}

// credsRefreshGate — состояние окна между реальными попытками обновления
// кредов. Доступ к структуре — под внешним мьютексом группы (refreshMu), сам
// гейт не синхронизируется. jitterFn подменяется в тестах, чтобы проверять
// окно детерминированно.
type credsRefreshGate struct {
	failStreak  int
	nextAllowed time.Time
	jitterFn    func() time.Duration
}

// blocked сообщает, нужно ли отложить обновление, и сколько осталось ждать.
func (g *credsRefreshGate) blocked(now time.Time) (time.Duration, bool) {
	if g.nextAllowed.IsZero() || !now.Before(g.nextAllowed) {
		return 0, false
	}
	return g.nextAllowed.Sub(now), true
}

// onSuccess открывает окно credsRefreshMinInterval и сбрасывает серию неудач.
func (g *credsRefreshGate) onSuccess(now time.Time) {
	g.failStreak = 0
	g.nextAllowed = now.Add(credsRefreshMinInterval)
}

// onFailure закрывает окно на экспоненциальный backoff с джиттером.
func (g *credsRefreshGate) onFailure(now time.Time) {
	g.failStreak++
	wait := credsRefreshBackoff(g.failStreak) + g.jitter()
	if wait > credsRefreshMaxBackoff+time.Second {
		wait = credsRefreshMaxBackoff + time.Second
	}
	g.nextAllowed = now.Add(wait)
}

func (g *credsRefreshGate) jitter() time.Duration {
	if g.jitterFn != nil {
		return g.jitterFn()
	}
	return time.Duration(rand.Intn(1000)) * time.Millisecond
}

// waitForResume ждёт снятия pauseFlag (Doze/PAUSE), проверяя его на каждой
// итерации воркера. false — ctx отменён (процесс останавливается).
func waitForResume(ctx context.Context, pauseFlag *int32) bool {
	for atomic.LoadInt32(pauseFlag) != 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return ctx.Err() == nil
}
