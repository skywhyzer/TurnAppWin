package main

import (
	"context"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const workersPerGroup = 9

// allocateGateInterval — минимальная пауза между двумя TURN Allocate в группе
// (250 мс вместо 100 мс: сглаживает всплеск аллокаций при массовом реконнекте
// после смены Wi-Fi ↔ LTE и снижает риск 486 / поведенческого детекта).
const allocateGateInterval = 250 * time.Millisecond

// workerStartDelay размазывает старт 9 воркеров на две волны:
//   - первые 3 воркера (индексы 0..2) поднимаются за <1 с, чтобы подключение,
//     мессенджеры и веб открывались мгновенно;
//   - остальные 6 воркеров (3..8) добираются плавно в течение ~1.5..14 с со
//     случайным разбросом, убирая «залповый» паттерн из 9 одновременных
//     TURN Allocate в первую секунду.
func workerStartDelay(index int) time.Duration {
	switch {
	case index <= 0:
		return 0
	case index == 1:
		return 200*time.Millisecond + time.Duration(rand.Intn(250))*time.Millisecond
	case index == 2:
		return 550*time.Millisecond + time.Duration(rand.Intn(350))*time.Millisecond
	default:
		base := 1500*time.Millisecond + time.Duration(index-3)*2200*time.Millisecond
		jitter := time.Duration(rand.Intn(1500)) * time.Millisecond
		return base + jitter
	}
}

// workerStartDelayFunc подменяется в тестах при необходимости мгновенного старта.
var workerStartDelayFunc = workerStartDelay

// getCredsFunc позволяет подменять получение TURN-кредов в юнит-тестах.
var getCredsFunc = GetCreds

// quotaRetryDelay — пауза после «Allocation Quota Reached» (486). Раньше
// было 30-60 с с первого же раза: при массовом переподключении (сервер
// вернулся, сменилась сеть) один поток, наткнувшийся на квоту, выпадал на
// полминуты, хотя слоты освобождаются за секунды. Теперь 2 → 4 → 8 → 16 →
// 30 с плюс разброс; со второго раза берутся свежие креды.
func quotaRetryDelay(streak int) time.Duration {
	if streak < 1 {
		streak = 1
	}
	d := 2 * time.Second
	for i := 1; i < streak && d < 30*time.Second; i++ {
		d *= 2
	}
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d + time.Duration(rand.Intn(1000))*time.Millisecond
}

// workerRetryDelay — пауза перед повтором упавшего потока: 0,5 с с
// удвоением до 8 с плюс разброс, чтобы потоки не ломились разом. Раньше
// было 5-15 с на любую ошибку, и поток, споткнувшийся на старте, выпадал
// из набора на десяток секунд.
func workerRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := 500 * time.Millisecond
	for i := 1; i < attempt && d < 8*time.Second; i++ {
		d *= 2
	}
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d + time.Duration(rand.Intn(500))*time.Millisecond
}

// WorkerGroup:
// Запускает 9 потоков с одними кредами. Совместимая обёртка без пула для тестов.
func WorkerGroup(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
) {
	workerGroupWithPool(
		ctx, groupID, hashIndex, tp, peer, d, localPort,
		getConfig, configCh, workerIDs, pauseFlag, deviceID, password, stats,
		waitReady, signalReady, nil, nil,
	)
}

func workerGroupWithPool(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
	pool *hashPool,
	health *turnHealth,
) {
	var signalOnce sync.Once
	closeSignalReady := func() {
		if signalReady != nil {
			signalOnce.Do(func() {
				close(signalReady)
			})
		}
	}
	// Гарантируем разблокировку следующей группы при любом раннем выходе
	// (ошибка GetCreds, отмена ctx, паника), чтобы не было каскадного дедлока.
	defer closeSignalReady()

	// Каскадный запуск: ждем свою очередь
	if waitReady != nil {
		log.Printf("[ГРУППА #%d] Ожидание сигнала от предыдущей группы...", groupID)
		select {
		case <-waitReady:
		case <-ctx.Done():
			return
		}
	}

	var configSent int32
	if !getConfig {
		configSent = 1
	}

	// Doze-mode пауза
	if !waitForResume(ctx, pauseFlag) {
		return
	}

	var hash string
	if pool != nil {
		var ok bool
		hash, ok = pool.pickForGroup(hashIndex)
		if !ok {
			markDiagCredsFailed()
			return
		}
	} else {
		hash = tp.Hashes[hashIndex%len(tp.Hashes)]
	}

	credStreamID := groupID * 100
	var creds *Credentials
	for {
		shortHash := shortLink(hash)
		log.Printf("[ГРУППА #%d] Запрос кредов (хеш: %s...)", groupID, shortHash)
		user, pass, turnURLs, err := getCredsFunc(ctx, hash, credStreamID)
		if err == nil {
			creds = &Credentials{User: user, Pass: pass, TurnURLs: turnURLs, CacheStreamID: credStreamID}
			break
		}
		log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
		if pool != nil && isFatalCallCredsError(err) {
			if nextHash, hasNext := pool.markFailedAndNext(hash, err.Error()); hasNext {
				getStreamCache(credStreamID).invalidate(credStreamID)
				hash = nextHash
				continue
			}
		}
		markDiagCredsFailed()
		return
	}

	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, creds.TurnURLs, len(workerIDs))
	markDiagCredsReady()

	var configRequestInFlight int32
	var getConfTimeoutStreak atomic.Int32
	var wg sync.WaitGroup
	var refreshMu sync.Mutex
	var credGate credsRefreshGate
	var softRotateMu sync.Mutex
	softRotatedAt := make(map[string]time.Time)

	// Группа регистрируется в общем реестре: пока она жива, пришедшие извне
	// креды (CREDS_RELOAD_CACHE / CREDS_REFRESH / проактивный refresh)
	// доставляются ей и подхватываются воркерами на следующей итерации.
	groupCreds := newActiveWorkerGroup(hash, creds, credStreamID)
	groupRegID := registerActiveWorkerGroup(groupCreds)
	defer unregisterActiveWorkerGroup(groupRegID)

	switchToNextHash := func(failedHash, reason string) bool {
		if pool == nil {
			return false
		}
		refreshMu.Lock()
		defer refreshMu.Unlock()

		if groupCreds.hash() != failedHash {
			return true
		}

		nextHash, hasNext := pool.markFailedAndNext(failedHash, reason)
		if !hasNext {
			return false
		}
		getStreamCache(credStreamID).invalidate(credStreamID)
		if getVkAuthMode() == "account" {
			invalidateInjectedTurnCreds(failedHash)
		}

		for nextHash != "" {
			u, p, urls, err := getCredsFunc(ctx, nextHash, credStreamID)
			if err == nil {
				groupCreds.replace(nextHash, &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID})
				credGate.onSuccess(time.Now())
				log.Printf("[VK Pool] Группа #%d переключена на звонок %s..., TURN urls=%d", groupID, shortLink(nextHash), len(urls))
				return true
			}
			if !isFatalCallCredsError(err) {
				groupCreds.setHash(nextHash)
				return true
			}
			var hasMore bool
			nextHash, hasMore = pool.markFailedAndNext(nextHash, err.Error())
			if !hasMore {
				return false
			}
		}
		return false
	}

	rotateToNextAliveHash := func(currentHash string) bool {
		if pool == nil {
			return false
		}
		refreshMu.Lock()
		defer refreshMu.Unlock()

		if groupCreds.hash() != currentHash {
			return true
		}

		now := time.Now()
		softRotateMu.Lock()
		for h, at := range softRotatedAt {
			if now.Sub(at) >= turnHealthCooldown {
				delete(softRotatedAt, h)
			}
		}
		softRotatedAt[currentHash] = now
		probeHash := currentHash
		var candidate string
		found := false
		for steps := 0; steps < len(tp.Hashes)+4; steps++ {
			nextHash, ok := pool.rotateToNextAlive(probeHash)
			if !ok {
				break
			}
			if _, seenInWindow := softRotatedAt[nextHash]; seenInWindow {
				probeHash = nextHash
				if probeHash == currentHash {
					break
				}
				continue
			}
			candidate = nextHash
			found = true
			break
		}
		softRotateMu.Unlock()
		if !found {
			return false
		}

		for steps := 0; steps < len(tp.Hashes)+4 && candidate != ""; steps++ {
			if u, p, urls, injOK := getInjectedTurnCreds(candidate); injOK && u != "" && p != "" && len(urls) > 0 {
				getStreamCache(credStreamID).invalidate(credStreamID)
				groupCreds.replace(candidate, &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID})
				log.Printf("[VK Pool] Группа #%d мягко переключена на %s... (все реле в data-cooldown), TURN urls=%d", groupID, shortLink(candidate), len(urls))
				return true
			}
			getStreamCache(credStreamID).invalidate(credStreamID)
			u, p, urls, err := getCredsFunc(ctx, candidate, credStreamID)
			if err == nil {
				groupCreds.replace(candidate, &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID})
				// Мягкая ротация переключает код на его текущие/кэшированные креды и не
				// должна закрывать окно credGate, иначе при том же мёртвом релее
				// последующий fallback в refreshCreds окажется заблокирован на 15s.
				log.Printf("[VK Pool] Группа #%d мягко переключена на %s... (все реле в data-cooldown), TURN urls=%d", groupID, shortLink(candidate), len(urls))
				return true
			}
			if isFatalCallCredsError(err) {
				pool.markFailedAndNext(candidate, err.Error())
				softRotateMu.Lock()
				softRotatedAt[candidate] = now
				nextHash, ok := pool.rotateToNextAlive(candidate)
				_, seen := softRotatedAt[nextHash]
				softRotateMu.Unlock()
				if !ok || seen {
					return false
				}
				candidate = nextHash
				continue
			}
			return false
		}
		return false
	}

	refreshCreds := func(reason string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		now := time.Now()
		if wait, blocked := credGate.blocked(now); blocked {
			// Предыдущая попытка (часто от соседнего воркера) только что
			// провалилась: не запускаем ещё один полный refresh, ждём окно.
			log.Printf("[TURN] Креды после %s не обновляем: недавняя попытка не удалась, следующая через %s", reason, wait.Truncate(time.Second))
			return false
		}

		cur := groupCreds.hash()

		getStreamCache(credStreamID).invalidate(credStreamID)
		u, p, urls, refreshErr := getCredsFunc(withBypassInjectedCreds(ctx), cur, credStreamID)
		if refreshErr != nil {
			// Неудача тоже закрывает окно (экспоненциальный backoff), иначе
			// остальные воркеры группы тут же повторяют тот же тяжёлый запрос.
			credGate.onFailure(now)
			if isAuthError(refreshErr) || isFatalCallCredsError(refreshErr) {
				invalidateInjectedTurnCreds(cur)
				log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, refreshErr)
				if pool != nil && isFatalCallCredsError(refreshErr) {
					nextHash, hasNext := pool.markFailedAndNext(cur, refreshErr.Error())
					for hasNext && nextHash != "" {
						u2, p2, urls2, err2 := getCredsFunc(ctx, nextHash, credStreamID)
						if err2 == nil {
							groupCreds.replace(nextHash, &Credentials{User: u2, Pass: p2, TurnURLs: urls2, CacheStreamID: credStreamID})
							credGate.onSuccess(time.Now())
							log.Printf("[TURN] Переключились на %s..., креды обновлены, TURN urls=%d", shortLink(nextHash), len(urls2))
							return true
						}
						if !isFatalCallCredsError(err2) {
							return false
						}
						nextHash, hasNext = pool.markFailedAndNext(nextHash, err2.Error())
					}
				}
			} else {
				log.Printf("[TURN] Не удалось обновить креды после %s: %v — сохраняем действующие креды", reason, refreshErr)
			}
			return false
		}

		// В локальном автономном режиме refreshLocalAutonomousCreds уже мог
		// переключить groupCreds на новый код гостевого звонка через
		// applyCredsToActiveGroups: не откатываем новый хэш обратно на cur.
		if updatedHash := groupCreds.hash(); updatedHash == cur {
			groupCreds.replace(cur, &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID})
		} else {
			_, existing := groupCreds.snapshot()
			if existing.User == "" || existing.Pass == "" || len(existing.TurnURLs) == 0 {
				groupCreds.replace(updatedHash, &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: credStreamID})
			}
		}
		credGate.onSuccess(time.Now())
		softRotateMu.Lock()
		clear(softRotatedAt)
		softRotateMu.Unlock()
		log.Printf("[TURN] Креды обновлены после %s, TURN urls=%d", reason, len(urls))
		return true
	}

	// Сигнализируем следующей группе, что мы успешно запустились (креды получены + фора)
	if signalReady != nil {
		go func() {
			delayMs := 500 + rand.Intn(250)
			select {
			case <-time.After(time.Duration(delayMs) * time.Millisecond):
			case <-ctx.Done():
			}
			closeSignalReady()
			log.Printf("[ГРУППА #%d] Успешный старт! Передача эстафеты следующей группе...", groupID)
		}()
	}

	// Общий rate-limit на TURN Allocate по всей группе: не более одной новой
	// аллокации за тик, независимо от того, сколько воркеров сейчас готовы
	// её выполнить (стартовый stagger — отдельная вещь, см. workerDelay ниже —
	// он размазывает старт горутин, но не сами ретраи Allocate внутри уже
	// запущенных). Без этого на нестабильной сети несколько воркеров всё
	// равно накладываются друг на друга и вместе выжигают VK-квоту (error
	// 486) быстрее, чем должны. См. RunSession(allocateGate) в session.go и
	// комментарий там про free-turn-proxy — тот же приём.
	allocateTicker := time.NewTicker(allocateGateInterval)
	defer allocateTicker.Stop()

	for i, wid := range workerIDs {
		wg.Add(1)

		workerDelay := workerStartDelayFunc(i)

		go func(wid int, delay time.Duration) {
			defer wg.Done()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0
			quotaStreak := 0 // сколько раз подряд VK ответил «квота исчерпана»

			for {
				if ctx.Err() != nil {
					return
				}
				// Пауза (Doze/PAUSE из Android) проверяется на каждой итерации:
				// без сети воркер не должен начинать новые RunSession-попытки,
				// иначе watchdog/переподключения жгут квоту и будят радио.
				if atomic.LoadInt32(pauseFlag) != 0 {
					if !waitForResume(ctx, pauseFlag) {
						return
					}
					continue
				}

				getConf := false
				if shouldGetConfig && atomic.LoadInt32(&configSent) == 0 {
					getConf = atomic.CompareAndSwapInt32(&configRequestInFlight, 0, 1)
				}
				var cc chan<- string
				if getConf {
					cc = configCh
				}

				activeHash, credsSnapshot := groupCreds.snapshot()

				sessStarted := time.Now()
				configDelivered, sessErr := RunSession(ctx, tp, peer, d, localPort,
					getConf, cc, wid, attempt, health, &credsSnapshot, deviceID, password, stats, allocateTicker.C)

				quotaRetry := false
				fastRetry := false
				if getConf {
					if configDelivered {
						atomic.StoreInt32(&configSent, 1)
						getConfTimeoutStreak.Store(0)
					} else {
						atomic.StoreInt32(&configRequestInFlight, 0)
					}
				}

				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					errStr := sessErr.Error()
					errStrLower := strings.ToLower(errStr)
					fastRetry = strings.Contains(errStrLower, "broken pipe") ||
						strings.Contains(errStrLower, "connection reset by peer") ||
						strings.Contains(errStrLower, "unexpected eof")

					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					isTurnQuota := strings.Contains(errStrLower, "quota") || strings.Contains(errStr, "486")
					quotaRetry = isTurnQuota
					turnCredRefreshNeeded := turnCredRefreshNeededByError(errStr, sessErr)
					isGetConfTimeout := getConf && !configDelivered && isGetConfTimeoutError(errStr)

					if hint := workerErrorHint(sessErr); hint != "" {
						errStr += " | " + hint
					} else if strings.Contains(errStrLower, "rate limit") ||
						strings.Contains(errStrLower, "flood control") ||
						strings.Contains(errStrLower, "ip mismatch") ||
						strings.Contains(errStrLower, "error 29") {
						errStr += " (ошибка со стороны ВК)"
					}

					if strings.Contains(errStr, "FATAL_AUTH") {
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка: %s", wid, errStr)
						return
					}
					if strings.Contains(errStr, "хеш мёртв") || isFatalCallCredsError(sessErr) {
						if switchToNextHash(activeHash, errStr) {
							attempt = 0
							quotaStreak = 0
							continue
						}
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка звонка (резерва нет): %s", wid, errStr)
						return
					}

					attempt++
					refreshedOnTimeout := false
					if isTurnQuota {
						quotaStreak++
						log.Printf("[ВОРКЕР #%d] [TURN] Квота relay исчерпана (%d-й раз подряд), повтор через %v: %s", wid, quotaStreak, quotaRetryDelay(quotaStreak).Truncate(time.Second), errStr)
						// Повторный отказ: на этих кредах слотов нет — берём
						// свежие (у них своя квота). В режиме аккаунта VK креды
						// выдаёт приложение через авторизацию — его не дёргаем,
						// но в локальном автономном режиме креды обновляем сами.
						if quotaStreak >= 2 && (getVkAuthMode() != "account" || localAutonomousCredsActive.Load()) {
							refreshCreds("TURN quota")
						}
					} else if turnAllocAttrMissing {
						log.Printf("[ВОРКЕР #%d] [TURN] Allocate вернул неполный ответ, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN Allocate attribute-not-found")
					} else if turnCredRefreshNeeded {
						getConfTimeoutStreak.Store(0)
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN allocation error")
					} else if isGetConfTimeout {
						streak := int(getConfTimeoutStreak.Add(1))
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
						// Кэшированные TURN-креды иногда «залипают» на стороне relay:
						// Allocate проходит, но данные к серверу не доходят (GETCONF timeout).
						// После 2 таймаутов подряд (по группе, не на одном воркере) тихо
						// обновляем креды (credGate не даст спамить).
						if shouldRefreshCredsOnGetConfTimeout(
							streak,
							atomic.LoadInt32(&configSent) == 0,
							getVkAuthMode() != "account" || localAutonomousCredsActive.Load() || getRemoteCredsConfig().enabled(),
						) {
							log.Printf("[ВОРКЕР #%d] [TURN] Повторный таймаут GETCONF (%d-й раз подряд) — обновляем TURN-креды", wid, streak)
							if refreshCreds("GETCONF timeout") {
								getConfTimeoutStreak.Store(0)
								refreshedOnTimeout = true
							}
						}
						fastRetry = true
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}

					// Если ошибка STUN (credentials invalid), воркер не сможет переподключиться. Завершаем.
					isStunDeath := strings.Contains(errStrLower, "error 29") ||
						strings.Contains(errStrLower, "cannot create socket")

					if isStunDeath {
						log.Printf("[ВОРКЕР #%d] Невосстановимая TURN/STUN ошибка, завершение: %s", wid, errStr)
						return
					}

					if !isTurnQuota && !turnAllocAttrMissing && !turnCredRefreshNeeded && !refreshedOnTimeout && health != nil {
						cands, _ := buildTurnCandidates(tp, credsSnapshot.TurnURLs, wid, attempt, health)
						if health.allDataCooling(cands) {
							rotated := false
							if pool != nil && rotateToNextAliveHash(activeHash) {
								attempt = 0
								fastRetry = true
								rotated = true
							}
							refreshed := false
							if !rotated && (localAutonomousCredsActive.Load() || getRemoteCredsConfig().enabled()) {
								if refreshCreds("all relays data-cooling") {
									attempt = 0
									fastRetry = true
									refreshed = true
								}
							}
							if !rotated && !refreshed {
								// Все реле и доступные коды уже в data-cooldown, а refresh не
								// дал новых кредов — снимаем fastRetry, чтобы не сжечь квоту 486.
								fastRetry = false
							}
						}
					}
				}

				if ctx.Err() != nil {
					return
				}

				// Поток поработал и упал — это новый сбой, а не серия неудач.
				if time.Since(sessStarted) > 60*time.Second {
					attempt = 1
				}
				if !quotaRetry {
					quotaStreak = 0
				}
				if sessErr == nil || configDelivered {
					getConfTimeoutStreak.Store(0)
					softRotateMu.Lock()
					clear(softRotatedAt)
					softRotateMu.Unlock()
				}
				retryDelay := workerRetryDelay(attempt)
				if quotaRetry {
					retryDelay = quotaRetryDelay(quotaStreak)
				} else if fastRetry {
					retryDelay = 300*time.Millisecond + time.Duration(rand.Intn(500))*time.Millisecond
				}
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(wid, workerDelay)
	}

	wg.Wait()
	log.Printf("[ГРУППА #%d] Все воркеры группы завершились.", groupID)
}

// ParseHashes — парсит строку хешей
func ParseHashes(raw string) []string {
	var result []string
	seen := make(map[string]struct{})
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		h = normalizeVKJoinHash(h)
		if h != "" {
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			result = append(result, h)
		}
	}
	return result
}

func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}

	// Приглашение может быть ПОЛНОЙ ОК-ссылкой (ok.ru/joincall/<token>) — это
	// «хеш» нового формата после закрытия VK анонимного входа. Такую ссылку
	// храним и передаём ЦЕЛИКОМ в каноническом виде, VK-валидаторы к ней не
	// применяем (она содержит : / . и не проходит isValidNormalizedVKHash).
	if canonical, _, ok := normalizeOKCallLink(s); ok {
		return canonical
	}

	lower := strings.ToLower(s)

	// Ссылки VK Teams (источник кред от cred-minter'а): канонический вид —
	// голый код звонка. Поддерживаем calls.myteam.mail.ru/join/<code> и
	// ссылку веб-клиента ...vkcalls.html?...&call_id=<code>.
	if strings.Contains(lower, "myteam.") {
		if idx := strings.Index(lower, "/join/"); idx >= 0 {
			code := s[idx+len("/join/"):]
			if i := strings.IndexAny(code, "?#/"); i >= 0 {
				code = code[:i]
			}
			if code = strings.TrimSpace(code); code != "" {
				return code
			}
		}
		if idx := strings.Index(lower, "call_id="); idx >= 0 {
			code := s[idx+len("call_id="):]
			if i := strings.IndexAny(code, "&#"); i >= 0 {
				code = code[:i]
			}
			if code = strings.TrimSpace(code); code != "" {
				return code
			}
		}
	}

	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}

	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	return strings.Trim(strings.TrimSpace(s), "/")
}

// isGetConfTimeoutError распознаёт таймаут стартового GETCONF / GETCONF_RAW
// (признак того, что текущий TURN relay принял Allocate, но не пропускает трафик).
func isGetConfTimeoutError(errStr string) bool {
	if !strings.Contains(errStr, "GETCONF") {
		return false
	}
	lower := strings.ToLower(errStr)
	return strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded")
}

// shouldRefreshCredsOnGetConfTimeout решает, пора ли перевыпустить TURN-креды
// после серии стартовых таймаутов GETCONF (минимум 2 подряд, конфиг ещё не получен).
func shouldRefreshCredsOnGetConfTimeout(streak int, configNotYetReceived, canAutoRefresh bool) bool {
	return streak >= 2 && configNotYetReceived && canAutoRefresh
}

// TurnParams — конфигурация TURN
type TurnParams struct {
	// Hosts: свои TURN-адреса (-turn), заменяют хост VK по кругу между
	// сессиями — см. selectTurnTarget.
	Hosts    []string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
	// NoDTLS: пропустить DTLS и идти RTP-obfs AEAD напрямую поверх TURN relay.
	// Требует сервер, который умеет принимать прямые (без DTLS) сессии на
	// отдельном порту/слушателе — см. server/main.go -listen-direct.
	NoDTLS bool
	// RawMode: raw-IP без WireGuard (см. server/main.go -listen-raw, handleConnRaw).
	// Подразумевает NoDTLS — сервер на -listen-raw DTLS не понимает.
	RawMode bool
	// Transport: как подключаться к TURN-relay VK — udp или tcp (см.
	// turn_endpoint.go). На некоторых сетях (замечено на Ростелекоме) UDP до
	// TURN душится провайдером агрессивнее, чем TCP на тот же relay.
	Transport string
}

// Credentials — учетные данные TURN
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}
