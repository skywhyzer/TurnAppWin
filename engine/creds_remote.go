package main

// Remote TURN credentials (cred-minter subscription).
//
// The client no longer has to mint TURN credentials itself: a cred-minter
// (turnplus-server/cmd/credminter) keeps a pool of VK Teams guest calls and
// serves ready-to-use TURN credentials per subscriber over HTTP. The payload
// keeps the shape of -vk-creds-file:
//
//	{"hashes": {"<invite code>": {"u": "...", "p": "...", "urls": [...], "exp": 1796340345}}}
//
// The client fetches it, injects the credentials for each code and refreshes
// before the expiry encoded in "exp". If -vk is empty, the invite codes from
// the payload become the pool, so the subscription carries only the minter URL.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	remoteCredsRequestTimeout      = 15 * time.Second
	remoteCredsTLSHandshakeTimeout = 15 * time.Second
	remoteCredsDialTimeout         = 10 * time.Second
	remoteCredsInitialTimeout      = 42 * time.Second
	remoteCredsInitialAttempts     = 3
	remoteCredsInitialRetryDelay   = 1500 * time.Millisecond
	remoteCredsDefaultInterval     = 5 * time.Minute
	// remoteCredsRetryInterval — пауза после неудачного фонового обновления.
	// Полный интервал (5 мин) на ошибках растянул бы восстановление: приложение
	// просит повторить креды, а минтера нет — ждать минуту, а не пять.
	remoteCredsRetryInterval = 60 * time.Second
	// credsStatePrefix — машинный маркер состояния кредов для приложения (stdout).
	credsStatePrefix = "CREDS_STATE|"
)

type remoteCredsConfig struct {
	URL       string
	Token     string
	Key       string
	CachePath string
}

func (c remoteCredsConfig) enabled() bool { return strings.TrimSpace(c.URL) != "" }

type remoteCredsEntry struct {
	User string   `json:"u"`
	Pass string   `json:"p"`
	URLs []string `json:"urls"`
	Exp  int64    `json:"exp"`
}

type remoteCredsPayload struct {
	Hashes map[string]remoteCredsEntry `json:"hashes"`
}

var (
	remoteCredsMu     sync.Mutex
	remoteCredsCfg    remoteCredsConfig
	remoteCredsLastOK time.Time
	remoteCredsErr    string
	// remoteCredsExp — минимальный exp (unix) среди применённых наборов; 0 — нет.
	remoteCredsExp        int64
	remoteCredsHTTPClient = newRemoteCredsHTTPClient()
)

// Снимок последней фазовой пробы минтера (creds_probe.go): стадия и тайминг
// упавшей фазы нужны main.go для расширенного маркера CREDS_UNAVAILABLE (T7).
var (
	lastMinterProbeMu  sync.Mutex
	lastMinterProbeVal minterProbe
	lastMinterProbeSet bool
)

// setLastMinterProbe запоминает результат последней фазовой пробы минтера.
func setLastMinterProbe(p minterProbe) {
	lastMinterProbeMu.Lock()
	defer lastMinterProbeMu.Unlock()
	lastMinterProbeVal = p
	lastMinterProbeSet = true
}

// lastMinterProbeInfo возвращает стадию и миллисекунды последней пробы минтера
// для расширенного маркера CREDS_UNAVAILABLE в main.go (слайс T7). Если проб ещё
// не было — ("", -1, false): маркер остаётся в старом формате.
func lastMinterProbeInfo() (stage string, ms int64, ok bool) {
	lastMinterProbeMu.Lock()
	defer lastMinterProbeMu.Unlock()
	if !lastMinterProbeSet {
		return "", -1, false
	}
	return lastMinterProbeVal.Stage, probeStageMs(lastMinterProbeVal), true
}

func newRemoteCredsHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   remoteCredsDialTimeout,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   remoteCredsTLSHandshakeTimeout,
		ResponseHeaderTimeout: remoteCredsRequestTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   remoteCredsRequestTimeout + remoteCredsTLSHandshakeTimeout,
	}
}

func setRemoteCredsConfig(cfg remoteCredsConfig) {
	remoteCredsMu.Lock()
	defer remoteCredsMu.Unlock()
	remoteCredsCfg = cfg
}

func getRemoteCredsConfig() remoteCredsConfig {
	remoteCredsMu.Lock()
	defer remoteCredsMu.Unlock()
	return remoteCredsCfg
}

// remoteCredsRemaining возвращает остаток срока годности применённых кредов.
func remoteCredsRemaining(now time.Time) (time.Duration, bool) {
	remoteCredsMu.Lock()
	exp := remoteCredsExp
	remoteCredsMu.Unlock()
	if exp <= 0 {
		return 0, false
	}
	return time.Unix(exp, 0).Sub(now), true
}

// refreshRemoteCreds fetches the credential payload and injects every set.
// It returns the invite codes (normalized) and how many sets were applied.
// Каждое обновление (в т.ч. неудачное) публикует машинный маркер CREDS_STATE
// в stdout — приложение строит по нему статус кредов в UI.
func refreshRemoteCreds(ctx context.Context, cfg remoteCredsConfig) ([]string, int, error) {
	return refreshRemoteCredsWithRetry(ctx, cfg, 1, 0)
}

// isRetryableRemoteCredsErr определяет, имеет ли смысл повторять запрос к минтеру
// (сетевые таймауты, TLS handshake timeout, обрыв чтения, HTTP 429/5xx).
func isRetryableRemoteCredsErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.HasPrefix(msg, "remote creds: fetch:") ||
		strings.HasPrefix(msg, "remote creds: read:") ||
		strings.HasPrefix(msg, "remote creds: HTTP 5") ||
		strings.HasPrefix(msg, "remote creds: HTTP 429")
}

// refreshRemoteCredsWithRetry выполняет до maxAttempts попыток получения кредов
// при транзиентных сбоях, публикуя CREDS_STATE только один раз по итогу.
func refreshRemoteCredsWithRetry(
	ctx context.Context,
	cfg remoteCredsConfig,
	maxAttempts int,
	retryDelay time.Duration,
) ([]string, int, error) {
	return refreshRemoteCredsWithOptions(ctx, cfg, maxAttempts, retryDelay, true)
}

func refreshRemoteCredsWithOptions(
	ctx context.Context,
	cfg remoteCredsConfig,
	maxAttempts int,
	retryDelay time.Duration,
	runProbe bool,
) ([]string, int, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	var codes []string
	var injected int
	var minExp int64
	var fetchErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		codes, injected, minExp, fetchErr = fetchRemoteCreds(ctx, cfg)
		if fetchErr == nil {
			remoteCredsMu.Lock()
			remoteCredsLastOK = time.Now()
			remoteCredsExp = minExp
			remoteCredsErr = ""
			refreshedAt := remoteCredsLastOK.Unix()
			remoteCredsMu.Unlock()
			// Доставить свежий пул живым группам: воркеры подхватят новые
			// creds/currentHash на следующей итерации (P0-1).
			applyCredsToActiveGroups(codes)
			emitCredsStateOK(injected, minExp, refreshedAt)
			return codes, injected, nil
		}
		if ctx.Err() != nil || !isRetryableRemoteCredsErr(fetchErr) || attempt == maxAttempts {
			break
		}
		if tr, ok := remoteCredsHTTPClient.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		log.Printf(
			"[CREDS] попытка %d/%d получения кредов не удалась: %s — повтор через %s",
			attempt,
			maxAttempts,
			sanitizeCredsErrText(fetchErr.Error()),
			retryDelay,
		)
		if retryDelay > 0 {
			timer := time.NewTimer(retryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				fetchErr = ctx.Err()
			case <-timer.C:
			}
			if ctx.Err() != nil {
				break
			}
		}
	}

	// Неудачный refresh (стартовый или фоновый): одна фазовая проба минтера —
	// публикует стадию и тайминги пути (DNS/TCP/TLS/HTTP) в stdout для UI.
	if runProbe && ctx.Err() == nil && cfg.enabled() {
		probeCtx, probeCancel := context.WithTimeout(ctx, remoteCredsRequestTimeout+remoteCredsTLSHandshakeTimeout)
		probe, _ := probeMinterEndpoint(probeCtx, cfg)
		probeCancel()
		setLastMinterProbe(probe)
		fmt.Printf("%s\n", formatCredsProbe(probe))
	}

	// Одна точка выхода ошибки: любой её текст (fetch, HTTP-тело, парсер)
	// уходит в маркеры/логи только после вычищения URL-секретов.
	err := errors.New(sanitizeCredsErrText(fetchErr.Error()))
	// Отмена контекста — штатный останов, а не сбой минтера: не шумим ни
	// в UI, ни в журнале ошибкой «context canceled».
	if ctx.Err() == nil {
		remoteCredsMu.Lock()
		remoteCredsErr = err.Error()
		remoteCredsMu.Unlock()
		emitCredsStateError(err)
	}
	return codes, injected, err
}

// fetchRemoteCreds запрашивает payload у минтера и применяет наборы.
// Только сеть и инъекция: состояние (LastOK/ошибка/маркеры) — в refreshRemoteCreds.
// Возвращает также минимальный exp (unix) среди применённых наборов.
func fetchRemoteCreds(ctx context.Context, cfg remoteCredsConfig) ([]string, int, int64, error) {
	if !cfg.enabled() {
		return nil, 0, 0, fmt.Errorf("remote creds: no URL configured")
	}
	reqCtx, cancel := context.WithTimeout(ctx, remoteCredsRequestTimeout)
	defer cancel()

	endpoint := strings.TrimSpace(cfg.URL)
	if cfg.Key != "" {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("remote creds: bad URL: %w", err)
		}
		q := u.Query()
		if q.Get("key") == "" {
			q.Set("key", cfg.Key)
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("remote creds: build request: %s", sanitizeCredsErrText(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, err := remoteCredsHTTPClient.Do(req)
	if err != nil {
		// *url.Error печатает полный URL вместе с query (там key подписчика):
		// оставляем только метод/хост/путь.
		return nil, 0, 0, fmt.Errorf("remote creds: fetch: %s", credsRequestError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("remote creds: read: %s", sanitizeCredsErrText(err.Error()))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, 0, fmt.Errorf(
			"remote creds: HTTP %d: %s",
			resp.StatusCode,
			truncateForLog(sanitizeCredsErrText(string(body)), 160),
		)
	}
	var payload remoteCredsPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, 0, 0, fmt.Errorf("remote creds: bad payload: %w", err)
	}
	// P2-3: часы устройства могут расходиться с серверными. exp в payload
	// выдан по часам сервера, поэтому перед инъекцией переводим его в локальное
	// время по HTTP Date, иначе свежий набор выглядел бы «уже истёкшим».
	payload = shiftRemoteCredsExpiryToLocal(payload, minterClockSkew(resp.Header.Get("Date"), time.Now()), time.Now())
	codes, injected, minExp := applyRemoteCredsWithExpiry(payload)
	if injected == 0 {
		return codes, 0, 0, fmt.Errorf("remote creds: payload has no usable credential sets")
	}
	if strings.TrimSpace(cfg.CachePath) != "" {
		if err := saveRemoteCredsCache(cfg.CachePath, payload, time.Now()); err != nil {
			log.Printf("[CREDS] не удалось сохранить кэш кредов: %v", err)
		}
	}
	// The minter may have rotated its call pool: hand the new invite codes to
	// the running session's pool so failover keeps working across rotations.
	if pool := currentGlobalHashPool(); pool != nil {
		pool.updateSlots(codes)
	}
	return codes, injected, minExp, nil
}

// credsClockSkewTolerance — предел коррекции часов по HTTP Date: большее
// расхождение считаем сломанными часами/заголовком и не корректируем.
const credsClockSkewTolerance = 8 * time.Hour

// minterClockSkew вычисляет расхождение локальных часов с серверными по
// заголовку Date: localNow - serverNow, ограниченное ±credsClockSkewTolerance.
// Пустой/битый заголовок — нулевая поправка (работаем как раньше).
func minterClockSkew(dateHeader string, now time.Time) time.Duration {
	dateHeader = strings.TrimSpace(dateHeader)
	if dateHeader == "" {
		return 0
	}
	serverTime, err := http.ParseTime(dateHeader)
	if err != nil {
		return 0
	}
	skew := now.Sub(serverTime)
	if skew > credsClockSkewTolerance {
		skew = credsClockSkewTolerance
	}
	if skew < -credsClockSkewTolerance {
		skew = -credsClockSkewTolerance
	}
	return skew
}

// adjustCredExpiryLocal корректирует exp набора на расхождение часов, но
// только если по локальным часам срок уже истёк, а сервер (по своему Date)
// считает его свежим. Так exp в норме остаётся ровно серверным, а
// перекошенные часы не «убивают» валидный набор.
func adjustCredExpiryLocal(exp int64, now time.Time, skew time.Duration) int64 {
	if exp <= 0 || skew == 0 {
		return exp
	}
	if !time.Unix(exp, 0).Before(now) {
		return exp
	}
	return exp + int64(skew/time.Second)
}

// shiftRemoteCredsExpiryToLocal переводит exp наборов из серверного времени в
// локальное (только для наборов, которые локальные часы уже считают
// истёкшими). Без этого телефон с часами, убежавшими вперёд, отвергал бы
// свежие серверные креды (P2-3).
func shiftRemoteCredsExpiryToLocal(payload remoteCredsPayload, skew time.Duration, now time.Time) remoteCredsPayload {
	if skew == 0 {
		return payload
	}
	shifted := remoteCredsPayload{Hashes: make(map[string]remoteCredsEntry, len(payload.Hashes))}
	changed := false
	for code, entry := range payload.Hashes {
		adjusted := adjustCredExpiryLocal(entry.Exp, now, skew)
		if adjusted != entry.Exp {
			entry.Exp = adjusted
			changed = true
		}
		shifted.Hashes[code] = entry
	}
	if !changed {
		return payload
	}
	return shifted
}

// applyRemoteCreds normalizes codes, injects credentials and returns the codes.
// Обёртка над applyRemoteCredsWithExpiry (минимальный exp не нужен вызывающим).
func applyRemoteCreds(payload remoteCredsPayload) ([]string, int) {
	codes, injected, _ := applyRemoteCredsWithExpiry(payload)
	return codes, injected
}

// applyRemoteCredsWithExpiry нормализует коды, инжектирует креды и возвращает
// коды, число применённых наборов и минимальный exp (unix) среди применённых.
func applyRemoteCredsWithExpiry(payload remoteCredsPayload) ([]string, int, int64) {
	codes := make([]string, 0, len(payload.Hashes))
	injected := 0
	appliedExps := make([]int64, 0, len(payload.Hashes))
	for rawCode, entry := range payload.Hashes {
		code := normalizeVKJoinHash(rawCode)
		if code == "" || entry.User == "" || entry.Pass == "" || len(entry.URLs) == 0 {
			continue
		}
		exp := time.Time{}
		if entry.Exp > 0 {
			exp = time.Unix(entry.Exp, 0)
		}
		if !injectTurnCredsWithExpiry(code, entry.User, entry.Pass, entry.URLs, exp) {
			continue
		}
		codes = append(codes, code)
		appliedExps = append(appliedExps, entry.Exp)
		injected++
	}
	sort.Strings(codes)
	return codes, injected, minExpiry(appliedExps)
}

// minExpiry возвращает минимальный положительный exp (unix): 0 — валидных нет.
// Чистый хелпер: TTL кредов в UI = min exp применённых наборов.
func minExpiry(expiries []int64) int64 {
	var min int64
	for _, exp := range expiries {
		if exp <= 0 {
			continue
		}
		if min == 0 || exp < min {
			min = exp
		}
	}
	return min
}

// formatCredsState собирает машинный маркер состояния кредов:
//
//	CREDS_STATE|ok|<sets>|<expUnix>|<refreshedAtUnix>
//	CREDS_STATE|error|<однострочный текст>
//
// Чистая функция (юнит-тесты): текст ошибки санитизируется — без переводов
// строк и символа «|», чтобы маркер оставался одной строкой для парсера.
func formatCredsState(ok bool, sets int, expUnix, refreshedAtUnix int64, errText string) string {
	if !ok {
		// Текст ошибки мог прийти из HTTP-тела минтера: маскируем секреты даже
		// после санитизации на источнике (defense in depth).
		body := sanitizeHashCheckMessage(sanitizeCredsErrText(errText))
		if strings.TrimSpace(body) == "" {
			body = "причина не указана"
		}
		return credsStatePrefix + "error|" + body
	}
	if sets < 0 {
		sets = 0
	}
	if expUnix < 0 {
		expUnix = 0
	}
	return fmt.Sprintf("%sok|%d|%d|%d", credsStatePrefix, sets, expUnix, refreshedAtUnix)
}

// emitCredsStateOK публикует успешное состояние кредов в stdout.
func emitCredsStateOK(sets int, expUnix, refreshedAtUnix int64) {
	fmt.Printf("%s\n", formatCredsState(true, sets, expUnix, refreshedAtUnix, ""))
}

// recordRemoteCredsCached фиксирует состояние после успешного чтения из дискового кэша.
func recordRemoteCredsCached(minExp, savedAtUnix int64) {
	lastOK := time.Now()
	if savedAtUnix > 0 {
		lastOK = time.Unix(savedAtUnix, 0)
	}
	remoteCredsMu.Lock()
	remoteCredsLastOK = lastOK
	remoteCredsExp = minExp
	remoteCredsErr = ""
	remoteCredsMu.Unlock()
}

// emitCredsStateError публикует ошибку обновления кредов в stdout.
func emitCredsStateError(err error) {
	text := "неизвестная ошибка"
	if err != nil && strings.TrimSpace(err.Error()) != "" {
		text = err.Error()
	}
	fmt.Printf("%s\n", formatCredsState(false, 0, 0, 0, text))
}

// nextBgRefreshRetryWait вычисляет паузу до следующей фоновой попытки
// обновления кредов после ошибки минтера. Когда текущие креды (из кэша или
// фолбэка) ещё свежие (до истечения ≥ 1 ч), используем экспоненциальный
// backoff 5m → 15m → 30m, чтобы не спамить в журнал и не тратить батарею на
// заведомо заблокированный ТСПУ хост минтера. Когда кредов нет или до
// истечения меньше часа — остаётся быстрый повтор раз в 60 с.
func nextBgRefreshRetryWait(failStreak int, rem time.Duration, hasExp bool) time.Duration {
	if !hasExp || rem < time.Hour {
		return remoteCredsRetryInterval
	}
	var wait time.Duration
	switch {
	case failStreak <= 1:
		wait = 5 * time.Minute
	case failStreak == 2:
		wait = 15 * time.Minute
	default:
		wait = 30 * time.Minute
	}
	if budget := rem - 30*time.Minute; budget < wait {
		wait = budget
	}
	if wait < remoteCredsRetryInterval {
		wait = remoteCredsRetryInterval
	}
	return wait
}

// startRemoteCredsRefresher keeps the injected credentials fresh until ctx is
// cancelled. При отсутствии свежих кредов ошибка повторяется через 60 с; при
// валидном кэше с большим запасом (≥ 1 ч) включается backoff, чтобы не шуметь
// в журнале, пока туннель работает.
//
// initialWait — пауза до первого планового обновления: если стартовый fetch уже
// упал (main), первый ретрай идёт через 60 с, а не через полный интервал.
// Credentials already injected stay usable until their own expiry.
func startRemoteCredsRefresher(ctx context.Context, cfg remoteCredsConfig, interval, initialWait time.Duration) {
	if !cfg.enabled() {
		return
	}
	if interval <= 0 {
		interval = remoteCredsDefaultInterval
	}
	if initialWait <= 0 {
		initialWait = interval
	}
	go func() {
		wait := initialWait
		failStreak := 0
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			remBefore, hasExpBefore := remoteCredsRemaining(time.Now())
			// Фазовую пробу делаем на первом фоновом сбое или когда креды на исходе;
			// при серии сбоев с живым кэшем не тратим лишние 15 с и не дублируем CREDS_PROBE.
			runProbe := failStreak == 0 || !hasExpBefore || remBefore < time.Hour
			if _, n, err := refreshRemoteCredsWithOptions(ctx, cfg, 1, 0, runProbe); err != nil {
				if ctx.Err() != nil {
					return
				}
				rem, hasExp := remoteCredsRemaining(time.Now())
				if credsAutonomousFallbackEnabled && isAutonomousFallbackAllowed(err) {
					if !hasExp || rem < vkTeamsBgFallbackThreshold {
						log.Printf("[CREDS] минтер недоступен и срок текущих кредов истекает — обновляем креды автономно")
						fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
						_, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg)
						fbCancel()
						if fbErr == nil {
							log.Printf("[CREDS] автономные креды обновлены: %d звонк(ов)", fbN)
							failStreak = 0
							wait = interval
							timer.Reset(wait)
							continue
						}
						log.Printf("[CREDS] автономное обновление кредов не удалось: %v", fbErr)
					}
				}
				failStreak++
				wait = nextBgRefreshRetryWait(failStreak, rem, hasExp)
				log.Printf("[CREDS] обновление кредов из подписки не удалось: %v (повтор через %s)", err, wait)
			} else {
				failStreak = 0
				log.Printf("[CREDS] креды из подписки обновлены: %d звонк(ов)", n)
				wait = interval
			}
			timer.Reset(wait)
		}
	}()
}

// ─── Проактивное обновление локальных (автономных) кредов ───

const (
	// localCredsRefreshMaxWait — верхняя граница, чтобы не проспать смену
	// настроек/сети и всё же периодически проверять состояние.
	localCredsRefreshMaxWait = 12 * time.Hour
)

// localCredsRefreshLead/localCredsRefreshMinWait — переменные (а не const),
// чтобы тесты могли детерминированно проверить срабатывание refresher.
var (
	// localCredsRefreshLead — за сколько до min exp обновлять креды:
	// целевое окно 30–60 минут до истечения.
	localCredsRefreshLead = 45 * time.Minute
	// localCredsRefreshMinWait — нижняя граница паузы (защита от цикла).
	localCredsRefreshMinWait = time.Minute
)

// nextLocalCredsRefreshWait — пауза до следующей проактивной добычи локальных
// кредов. При серии неудач — экспоненциальный backoff 30 с → 10 мин, при
// успехе — остаток срока минус localCredsRefreshLead.
func nextLocalCredsRefreshWait(rem time.Duration, hasExp bool, failStreak int) time.Duration {
	if failStreak > 0 {
		wait := 30 * time.Second
		for i := 1; i < failStreak && wait < 10*time.Minute; i++ {
			wait *= 2
		}
		if wait > 10*time.Minute {
			wait = 10 * time.Minute
		}
		return wait
	}
	if !hasExp {
		return 5 * time.Minute
	}
	wait := rem - localCredsRefreshLead
	if wait < localCredsRefreshMinWait {
		wait = localCredsRefreshMinWait
	}
	if wait > localCredsRefreshMaxWait {
		wait = localCredsRefreshMaxWait
	}
	return wait
}

// startLocalCredsRefresher держит локальные автономные TURN-креды свежими:
// без минтера их никто не обновит, и через ~7–8 ч туннель умирал на 401/441
// навсегда (P0-2). Обновляет за 30–60 мин до min exp, пишет в CachePath и
// доставляет набор живым группам. В one-shot режимах не запускается.
func startLocalCredsRefresher(ctx context.Context, cfg remoteCredsConfig, oneShot bool) {
	if oneShot {
		return
	}
	go func() {
		failStreak := 0
		for {
			rem, hasExp := remoteCredsRemaining(time.Now())
			wait := nextLocalCredsRefreshWait(rem, hasExp, failStreak)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
			codes, n, _, err := refreshLocalAutonomousCreds(fbCtx, cfg)
			fbCancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil || n == 0 {
				failStreak++
				nextWait := nextLocalCredsRefreshWait(0, false, failStreak)
				log.Printf("[CREDS] проактивное обновление локальных кредов не удалось: %v (повтор через %s)", err, nextWait)
				continue
			}
			failStreak = 0
			applyCredsToActiveGroups(codes)
			log.Printf("[CREDS] локальные креды обновлены проактивно: %d звонк(ов)", n)
		}
	}()
}

// remoteCredsForLink re-fetches the payload and returns the credentials for one
// invite code. Used when the engine is asked for credentials of a link it has
// no cached set for.
func remoteCredsForLink(ctx context.Context, link string) (string, string, []string, bool) {
	cfg := getRemoteCredsConfig()
	if !cfg.enabled() {
		if localAutonomousCredsActive.Load() {
			// Кэш локального режима живёт в том же CachePath: переполученные
			// креды должны переживать перезапуск процесса (P0-2).
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
			fbCodes, _, _, fbErr := refreshLocalAutonomousCreds(fbCtx, remoteCredsConfig{CachePath: cfg.CachePath})
			fbCancel()
			if fbErr == nil && len(fbCodes) > 0 {
				return firstInjectedTurnCreds(fbCodes)
			}
			if fbErr != nil && ctx.Err() == nil {
				log.Printf("[CREDS] локальное переполучение кредов не удалось: %v", fbErr)
			}
		}
		return "", "", nil, false
	}
	code := normalizeVKJoinHash(link)
	if code == "" {
		return "", "", nil, false
	}
	if !shouldBypassInjectedCreds(ctx) {
		if u, p, urls, ok := getInjectedTurnCreds(code); ok {
			return u, p, urls, true
		}
	}
	codes, _, err := refreshRemoteCreds(ctx, cfg)
	if err != nil {
		if credsAutonomousFallbackEnabled && isAutonomousFallbackAllowed(err) {
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
			fbCodes, _, _, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg)
			fbCancel()
			if fbErr == nil && len(fbCodes) > 0 {
				return firstInjectedTurnCreds(fbCodes)
			}
		}
		log.Printf("[CREDS] не удалось получить креды для %s...: %v", shortLink(code), err)
		return "", "", nil, false
	}
	// Минтер мог ротировать пул звонков: запрошенного кода в свежем наборе уже
	// нет, но креды для нового кода есть. Возвращать false по старому коду
	// нельзя — это гарантированный VK_AUTH_REQUIRED/дедлок (P0-2).
	if u, p, urls, ok := getInjectedTurnCreds(code); ok {
		return u, p, urls, true
	}
	return firstInjectedTurnCreds(codes)
}

// firstInjectedTurnCreds возвращает креды первого пригодного кода из свежего
// пула (fallback после ротации звонков у минтера).
func firstInjectedTurnCreds(codes []string) (string, string, []string, bool) {
	for _, raw := range codes {
		code := normalizeVKJoinHash(raw)
		if code == "" {
			continue
		}
		if u, p, urls, ok := getInjectedTurnCreds(code); ok {
			return u, p, urls, true
		}
	}
	return "", "", nil, false
}

// remoteCredsStatus is a short diagnostic line for logs.
func remoteCredsStatus() string {
	remoteCredsMu.Lock()
	defer remoteCredsMu.Unlock()
	if !remoteCredsCfg.enabled() {
		return ""
	}
	ok := "never"
	if !remoteCredsLastOK.IsZero() {
		ok = remoteCredsLastOK.Format("15:04:05")
	}
	status := fmt.Sprintf("url=%s last_ok=%s exp=%d", maskURL(remoteCredsCfg.URL), ok, remoteCredsExp)
	if remoteCredsErr != "" {
		status += " last_error=" + remoteCredsErr
	}
	return status
}

func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// credsRequestError — безопасный текст ошибки HTTP-запроса к минтеру:
// *url.Error печатает полный URL, а в query едет ключ подписчика (key=).
// Оставляем метод, хост и путь; query (и токены) не печатаем вовсе.
func credsRequestError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Sprintf("%s %s: %v", urlErr.Op, maskURL(urlErr.URL), urlErr.Err)
	}
	return sanitizeCredsErrText(err.Error())
}

var (
	// credsErrURLRe — любой URL в тексте ошибки: заменяем на схему+хост+путь.
	credsErrURLRe = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	// credsErrQueryRe — query-секреты, даже если URL остался куском текста.
	credsErrQueryRe = regexp.MustCompile(`(?i)([?&](?:key|token|auth|secret|pass|password)=)[^&\s"'<>]+`)
)

// sanitizeCredsErrText вычищает из текста ошибки секреты подписки: полные URL
// (вместе с query) заменяются на схему/хост/путь, параметры key/token — на ***.
// Текст должен оставаться пригодным для логов, CREDS_STATE|error и CREDS_UNAVAILABLE.
func sanitizeCredsErrText(text string) string {
	if text == "" {
		return text
	}
	text = credsErrURLRe.ReplaceAllStringFunc(text, maskURL)
	return credsErrQueryRe.ReplaceAllString(text, "${1}***")
}

func truncateForLog(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
