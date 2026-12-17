package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// CaptchaResultChan — канал для получения токена капчи из внешнего решателя (WebView)
var CaptchaResultChan = make(chan string, 1)

// activeTurnHealth хранит активную таблицу здоровья TURN текущего запуска
// для обработки stdin-команд RESUME и PIN_TURN.
var activeTurnHealth atomic.Pointer[turnHealth]

var captchaModeValue atomic.Value

func init() {
	captchaModeValue.Store("auto")
}

func normalizeCaptchaMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "rjs", "wv":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

func setCaptchaMode(mode string) string {
	normalized := normalizeCaptchaMode(mode)
	captchaModeValue.Store(normalized)
	return normalized
}

func getCaptchaMode() string {
	mode, _ := captchaModeValue.Load().(string)
	if mode == "" {
		return "auto"
	}
	return mode
}

// drainCaptchaResult удаляет устаревший результат капчи из канала
func drainCaptchaResult() {
	select {
	case <-CaptchaResultChan:
	default:
	}
}

func classifyHashCheckError(err error) (string, string) {
	if err == nil {
		return "ok", ""
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "captcha_required") || strings.Contains(text, "captcha_wait_required"):
		return "captcha", "Требуется капча"
	case strings.Contains(text, "анонимный вход") || strings.Contains(text, "anonymous calls are disabled"):
		return "dead", "Анонимный вход в звонки закрыт — нужна ОК-ссылка ok.ru/joincall/..."
	case strings.Contains(text, "call not found") ||
		strings.Contains(text, "invalid join link") ||
		strings.Contains(text, "joinconversationbylink") ||
		strings.Contains(text, "missing turn_server") ||
		strings.Contains(text, "9000") ||
		strings.Contains(text, "error_code=951") ||
		strings.Contains(text, "error_code=954") ||
		strings.Contains(text, "data-conversation-by-link") ||
		strings.Contains(text, "звонок заверш") ||
		strings.Contains(text, "недействительна") ||
		strings.Contains(text, "callunavailable"):
		return "dead", "Звонок не найден или закрыт"
	case strings.Contains(text, "flood") || strings.Contains(text, "rate limit") || strings.Contains(text, "error_code:29"):
		return "limited", "Сервис временно ограничил запросы"
	case strings.Contains(text, "turn клиент") ||
		strings.Contains(text, "turn listen") ||
		strings.Contains(text, "turn allocate") ||
		strings.Contains(text, "turn таймаут") ||
		strings.Contains(text, "подключение turn") ||
		strings.Contains(text, "резолв turn"):
		return "turn_error", "Конференция найдена, но TURN-соединение не установилось"
	case strings.Contains(text, "timeout") || strings.Contains(text, "deadline") || strings.Contains(text, "lookup") || strings.Contains(text, "network"):
		return "network", "Сетевая ошибка"
	default:
		return "error", err.Error()
	}
}

func sanitizeHashCheckMessage(message string) string {
	message = strings.ReplaceAll(message, "\n", " ")
	message = strings.ReplaceAll(message, "\r", " ")
	message = strings.ReplaceAll(message, "|", "/")
	if len(message) > 180 {
		return message[:180]
	}
	return message
}

// describeStdinLine возвращает безопасное описание stdin-команды для лога:
// payload секретных команд (TURN_CREDS| — user/pass, CAPTCHA_RESULT| — токен)
// в журнал не попадает, чтобы он не утёк в GitHub Issue (P1-8).
func describeStdinLine(line string) string {
	switch {
	case strings.HasPrefix(line, "TURN_CREDS|"):
		return "TURN_CREDS (payload скрыт)"
	case strings.HasPrefix(line, "CAPTCHA_RESULT|"):
		return "CAPTCHA_RESULT (payload скрыт)"
	default:
		return line
	}
}

// maskPeerAddr маскирует хост пира, оставляя только порт: реальный IP сервера
// не должен попадать в логи и публичные отчёты (P1-8).
func maskPeerAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if host, port, err := net.SplitHostPort(raw); err == nil {
		_ = host
		return "***:" + port
	}
	return "***"
}

// maskDeviceID оставляет короткий префикс ANDROID_ID для корреляции логов, но
// не сам идентификатор (P1-8).
func maskDeviceID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" || id == "unknown" {
		return id
	}
	if len(id) > 4 {
		return id[:4] + "***"
	}
	return "***"
}

// shouldPrintWireGuardFrame — печатать ли WG-конфиг в stdout. Только VPN-режим:
// там это транспорт для Kotlin. В SOCKS его никто не читает (WG живёт в
// памяти), в rawtun конфиг приходит отдельным RAWCONF-маркером.
func shouldPrintWireGuardFrame(connMode string) bool {
	return connMode == "vpn"
}

// handleCredsRefreshCommand обрабатывает CREDS_REFRESH: приложение просит
// перевыпустить креды. Работает и для минтера подписки, и для локального
// автономного режима (P0-2): свежий набор доставляется живым группам, чтобы
// воркеры переподключились с новыми кредами, а не ждали истечения.
func handleCredsRefreshCommand(ctx context.Context) {
	cfg := getRemoteCredsConfig()
	if cfg.enabled() {
		go func() {
			_, n, err := refreshRemoteCreds(ctx, cfg)
			if err == nil {
				// refreshRemoteCreds уже доставил креды группам.
				log.Printf("[CREDS] обновление по запросу: %d звонк(ов)", n)
				return
			}
			if credsAutonomousFallbackEnabled && isAutonomousFallbackAllowed(err) {
				fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
				_, fbN, fbMinExp, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg)
				fbCancel()
				if fbErr == nil && fbN > 0 {
					// refreshLocalAutonomousCreds уже доставил креды группам.
					emitCredsStateFromCache(fbN, fbMinExp, time.Now().Unix())
					log.Printf("[CREDS] автономное обновление по запросу: %d звонк(ов)", fbN)
					return
				}
				if fbErr != nil && ctx.Err() == nil {
					log.Printf("[CREDS] автономное обновление по запросу не удалось: %v", fbErr)
				}
			}
			log.Printf("[CREDS] обновление по запросу не удалось: %v", err)
		}()
		return
	}
	if !localAutonomousCredsActive.Load() {
		return
	}
	go func() {
		fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
		_, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, remoteCredsConfig{CachePath: cfg.CachePath})
		fbCancel()
		if ctx.Err() != nil {
			return
		}
		if fbErr != nil || fbN == 0 {
			log.Printf("[CREDS] локальное обновление по запросу не удалось: %v", fbErr)
			return
		}
		log.Printf("[CREDS] локальное обновление по запросу: %d звонк(ов)", fbN)
	}()
}

// handleCredsReloadCacheCommand обрабатывает CREDS_RELOAD_CACHE: одноразовый
// -refresh-creds уже обновил дисковый кэш, перечитываем его в RAM и доставляем
// новые креды/currentHash живым группам воркеров (P0-1).
func handleCredsReloadCacheCommand(ctx context.Context) {
	cfg := getRemoteCredsConfig()
	if strings.TrimSpace(cfg.CachePath) == "" {
		return
	}
	go func() {
		codes, n, minExp, savedAt, err := loadRemoteCredsCache(cfg.CachePath, time.Now())
		if err != nil {
			// Раньше ошибка чтения кэша молча проглатывалась: команда
			// «обновились креды» не делала ничего и это было не видно в логах.
			log.Printf("[CREDS] не удалось перечитать кэш кредов: %v", err)
			return
		}
		if n == 0 {
			log.Printf("[CREDS] кэш кредов пуст или истёк — перечитывать нечего")
			return
		}
		recordRemoteCredsCached(minExp, savedAt)
		emitCredsStateFromCache(n, minExp, savedAt)
		if pool := currentGlobalHashPool(); pool != nil {
			pool.updateSlots(codes)
		}
		updated := applyCredsToActiveGroups(codes)
		log.Printf("[CREDS] кэш кредов перечитан: %d звонк(ов), групп обновлено: %d", n, updated)
	}()
}

// handlePinTurnCommand разбирает stdin-команду вида "PIN_TURN <host>" или
// "PIN_TURN|<host>" и временно закрепляет приоритетный TURN-хост.
func handlePinTurnCommand(h *turnHealth, line string) {
	if h == nil {
		return
	}
	var host string
	switch {
	case strings.HasPrefix(line, "PIN_TURN|"):
		host = strings.TrimSpace(strings.TrimPrefix(line, "PIN_TURN|"))
	case strings.HasPrefix(line, "PIN_TURN "):
		host = strings.TrimSpace(strings.TrimPrefix(line, "PIN_TURN "))
	default:
		return
	}
	h.pinHost(host, 10*time.Minute)
	if pinned := h.pinned(); pinned != "" {
		log.Printf("[TURN Health] Закреплён приоритетный TURN-хост: %s", pinned)
	} else {
		log.Printf("[TURN Health] Снято закрепление TURN-хоста")
	}
}

// runPingAcrossHashesAndRelays проверяет задержку по всем доступным хешам и
// до 3 уникальных TURN-релеев на каждый хеш, возвращая первый успешный RTT.
func runPingAcrossHashesAndRelays(
	ctx context.Context,
	hashes []string,
	tp *TurnParams,
	peer *net.UDPAddr,
	credsFn func(ctx context.Context, hash string) (*Credentials, error),
	pingFn func(ctx context.Context, tp *TurnParams, peer *net.UDPAddr, creds *Credentials, opts pingOptions) (int64, error),
	health *turnHealth,
	deviceID, password string,
) (int64, error) {
	if len(hashes) == 0 {
		return 0, fmt.Errorf("нет хешей для проверки")
	}
	var lastErr error
	for i, hash := range hashes {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		creds, err := credsFn(ctx, hash)
		if err != nil {
			lastErr = fmt.Errorf("GetCreds hash %d: %w", i, err)
			continue
		}
		if creds == nil {
			lastErr = fmt.Errorf("GetCreds hash %d: пустые креды", i)
			continue
		}
		candidates, err := buildTurnCandidates(tp, creds.TurnURLs, 0, 0, health)
		if err != nil {
			lastErr = fmt.Errorf("buildTurnCandidates hash %d: %w", i, err)
			continue
		}
		maxRelays := len(candidates)
		if maxRelays > 3 {
			maxRelays = 3
		}
		for r := 0; r < maxRelays; r++ {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			rtt, err := pingFn(ctx, tp, peer, creds, pingOptions{
				Idx:      r,
				Attempt:  0,
				Health:   health,
				DeviceID: deviceID,
				Password: password,
			})
			if err == nil {
				return rtt, nil
			}
			lastErr = fmt.Errorf("RunPing hash %d relay %d: %w", i, r, err)
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("нет доступных TURN-релеев")
	}
	return 0, lastErr
}

func formatPingErrorLine(hashCount int, err error) string {
	if hashCount == 1 {
		return fmt.Sprintf("PING_ERROR|Last error: %v", err)
	}
	return fmt.Sprintf("PING_ERROR|All hashes failed. Last error: %v", err)
}

func runDirectPingProbe(ctx context.Context, peerAddr, password, obfsMode string, timeout time.Duration) directProbeResult {
	if strings.TrimSpace(peerAddr) == "" {
		return directProbeResult{Reason: "missing_peer"}
	}
	directPeer, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		return directProbeResult{Reason: sanitizeHashCheckMessage(err.Error())}
	}
	if strings.TrimSpace(password) == "" {
		return directProbeResult{Reason: "missing_password"}
	}
	wrapKey, err := deriveWrapKey(password)
	if err != nil {
		return directProbeResult{Reason: sanitizeHashCheckMessage(err.Error())}
	}
	probe := probeDirectPeer(ctx, directPeer, wrapKey, normalizeObfsMode(obfsMode), timeout)
	if !probe.OK && strings.TrimSpace(probe.Reason) == "" {
		probe.Reason = "probe_timeout"
	}
	return probe
}

func main() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Сигналы
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		defer signal.Stop(sig)
		select {
		case s := <-sig:
			log.Printf("[КЛИЕНТ] Сигнал %v, завершаю...", s)
			cancel()
		case <-ctx.Done():
			return
		}
		// Второй SIGTERM/SIGINT — немедленный выход: Android повторяет сигнал,
		// когда штатная остановка не уложилась в свой таймаут, и ждать
		// ctx.Done() (которое уже сработало) бессмысленно — процесс должен
		// умереть сразу, иначе его добивает SIGKILL.
		s := <-sig
		log.Printf("[КЛИЕНТ] Повторный %v, принудительный выход", s)
		os.Exit(1)
	}()

	var pauseFlag int32

	// STDIN для PAUSE/RESUME/STOP и CAPTCHA_RESULT
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !strings.Contains(line, "error:tunnel stopped") {
				// payload секретных команд (TURN_CREDS|... с user/pass и
				// CAPTCHA_RESULT|... с токеном) в лог не попадает — только факт.
				log.Printf("[STDIN] %s", describeStdinLine(line))
			}
			switch {
			case line == "PAUSE":
				atomic.StoreInt32(&pauseFlag, 1)
			case line == "RESUME":
				atomic.StoreInt32(&pauseFlag, 0)
				if h := activeTurnHealth.Load(); h != nil {
					h.reset()
					log.Printf("[TURN Health] Сброс таблицы здоровья при RESUME")
				}
			case strings.HasPrefix(line, "PIN_TURN ") || strings.HasPrefix(line, "PIN_TURN|"):
				handlePinTurnCommand(activeTurnHealth.Load(), line)
			case line == "SCREEN_OFF":
				// Экран выключен: реже keepalive, чтобы радио спало (liveness.go).
				lowPowerMode.Store(true)
			case line == "SCREEN_ON":
				lowPowerMode.Store(false)
			case line == "STOP":
				cancel()
				return
			case strings.HasPrefix(line, "CAPTCHA_RESULT|"):
				result := strings.TrimPrefix(line, "CAPTCHA_RESULT|")
				drainCaptchaResult()
				CaptchaResultChan <- result
				log.Printf("[КАПЧА] Результат от Kotlin записан в канал")
			case strings.HasPrefix(line, "TURN_CREDS|"):
				handleTurnCredsStdinLine(line)
			case line == "CREDS_REFRESH":
				handleCredsRefreshCommand(ctx)
			case line == "CREDS_RELOAD_CACHE":
				handleCredsReloadCacheCommand(ctx)
			}
		}
		// EOF на stdin = Android-приложение умерло (краш/LMK) или закрыло pipe.
		// Без cancel() процесс остаётся сиротой и продолжает жечь батарею/квоту.
		if err := scanner.Err(); err != nil {
			log.Printf("[STDIN] Ошибка чтения команд: %v", err)
		}
		log.Printf("[STDIN] Поток команд завершён — останавливаю движок")
		cancel()
	}()

	host := flag.String("turn", "", "свои TURN-адреса вместо выданных сервисом: IP или IP:порт через запятую")
	port := flag.String("port", "", "переопределить порт TURN")
	listen := flag.String("listen", "127.0.0.1:9000", "локальный адрес")
	vkHash := flag.String("vk", "", "приглашения на звонки: хеш или ОК-ссылка ok.ru/joincall/... (через запятую)")
	peerAddr := flag.String("peer", "", "адрес:порт VPS сервера")
	numW := flag.Int("n", 9, "количество воркеров")
	pingOnly := flag.Bool("ping-only", false, "запустить только замер задержки и выйти")

	deviceID := flag.String("device-id", "unknown", "уникальный ID устройства")
	connPassword := flag.String("password", "", "пароль подключения")
	captchaMode := flag.String("captcha-mode", "auto", "режим обхода капчи (auto/wv/rjs)")
	vkAuthMode := flag.String("vk-auth", "anonymous", "режим авторизации звонков (account/anonymous)")
	vkAnonPath := flag.String("vk-anon-path", "vkcalls", "путь анонимных TURN-кредов (vkcalls/legacy)")
	vkCredsFile := flag.String("vk-creds-file", "", "файл с TURN-кредами аккаунта")
	vkCredsURL := flag.String("vk-creds-url", "", "URL cred-minter'а с готовыми TURN-кредами (подписка)")
	vkCredsToken := flag.String("vk-creds-token", "", "bearer-токен для -vk-creds-url")
	vkCredsKey := flag.String("vk-creds-key", "", "ключ подписчика для -vk-creds-url (необязательно)")
	vkCredsCache := flag.String("vk-creds-cache", "", "файл дискового кэша TURN-кредов подписки (чтение на старте и сохранение)")
	vkCredsCacheKey := flag.String("vk-creds-cache-key", "", "hex AES-256-ключ шифрования дискового кэша (envelope v2, без ключа — plaintext v1)")
	vkCredsEvery := flag.Duration("vk-creds-interval", remoteCredsDefaultInterval, "интервал обновления кредов из подписки")
	goDNS := flag.String("go-dns", "yandex", "DNS движка (yandex/cloudflare/google, doh-yandex/doh-cloudflare/doh-google, custom:IP или doh:URL)")
	dnsFallback := flag.String("dns-fallback", "", "DNS текущей сети (оператора/роутера) через запятую — запасной для -go-dns, основной для -go-dns operator")
	obfsMode := flag.String("obfs", "video", "режим обфускации (video/audio)")
	checkHashes := flag.Bool("check-hashes", false, "проверить приглашения на звонки и выйти")
	checkTurn := flag.Bool("check-turn", true, "при -check-hashes также проверять установление TURN-соединения")
	connMode := flag.String("mode", "vpn", "режим клиента (vpn|socks|rawtun|wintun)")
	socksAddr := flag.String("socks", "127.0.0.1:1080", "локальный SOCKS5 (только -mode socks)")
	socksAuth := flag.Bool("socks-auth", false, "требовать логин и пароль SOCKS5")
	socksUser := flag.String("socks-user", "", "логин SOCKS5")
	socksPass := flag.String("socks-pass", "", "пароль SOCKS5")
	wintunName := flag.String("wintun-name", "Turnplus Tunnel", "имя WinTUN-адаптера (только -mode wintun)")
	wintunMTU := flag.Int("wintun-mtu", 0, "MTU WinTUN-адаптера (только -mode wintun), 0 — из WG-конфига")
	showVersion := flag.Bool("version", false, "напечатать версию движка (ENGINE_VERSION|...) и выйти")
	elevationCheck := flag.Bool("elevation-check", false, "проверить права администратора для -mode wintun и выйти")
	noDTLS := flag.Bool("notls", false, "прямой режим: RTP-obfs AEAD без DTLS поверх TURN (нужен сервер с -listen-direct)")
	turnTCP := flag.Bool("turn-tcp", false, "то же, что -turn-transport tcp (оставлено для совместимости)")
	turnTransport := flag.String("turn-transport", "", "транспорт до TURN-relay: udp или tcp (по умолчанию udp, или tcp при -turn-tcp)")
	pinTurn := flag.String("pin-turn", "", "временно закрепить приоритетный TURN-хост")
	tunFdSock := flag.String("tun-fd-sock", "", "unix-сокет для получения TUN fd от Android (только -mode rawtun)")
	diagOnly := flag.Bool("diag", false, "проверить соединение через звонки (TURN, сервер, пароль, порты, MTU) и выйти")
	diagKeyToken := flag.String("diag-key", "", "ключ диагностики сервера из ссылки (dk=)")
	diagPortsFlag := flag.String("diag-ports", "", "порты сервера для проверки: dtls=56000,direct=56002,raw=56003")
	diagAuto := flag.Bool("diag-auto", true, "проверять соединение автоматически, если туннель не поднимается")
	diagTrigger := flag.String("diag-trigger", "", "файл-триггер: появился — запустить проверку (для приложения)")
	probeCreds := flag.Bool("probe-creds", false, "проверить путь до минтера кредов (DNS/TCP/TLS/HTTP, печать CREDS_PROBE) и выйти")
	refreshCreds := flag.Bool("refresh-creds", false, "одноразово обновить TURN-креды в кэш (минтер + резерв) и выйти")
	checkCreds := flag.Bool("check-creds", false, "проверить сохранённые TURN-креды реальным TURN Allocate и выйти")
	autoTune := flag.Bool("auto-tune", false, "подобрать рабочий транспорт и режим соединения и выйти")
	accountsFile := flag.String("accounts-file", "", "зашифрованный файл локальных аккаунтов (ключ из env TURNPLUS_ACCOUNTS_KEY)")
	accountsMode := flag.String("accounts-mode", "off", "режим личных аккаунтов (off|priority|fallback)")
	testAccount := flag.Bool("test-account", false, "проверить один аккаунт из stdin (auth -> okcdn -> TURN Allocate) и выйти")
	bsAuto := flag.Bool("bs-auto", false, "автовыбор маршрута: сначала прямая проба к серверу, при БС — откат на TURN")
	directOnly := flag.Bool("direct-only", false, "принудительный прямой режим без звонков/TURN (БС: ВЫКЛ)")

	flag.Parse()
	if *showVersion {
		// Машинный маркер версии для desktop-оболочки: до любых проверок.
		fmt.Println(engineVersionLine())
		return
	}
	if *elevationCheck {
		elevated, err := wintunElevated()
		if err != nil {
			fmt.Printf("TUNNEL_SETUP_FAILED|%s\n", sanitizeEngineMessage(err.Error()))
			log.Printf("[WINTUN] Проверка прав администратора: %v", err)
			os.Exit(exitTunnelSetupFailed)
		}
		if elevated {
			fmt.Println("ELEVATION_OK")
			return
		}
		fmt.Println("ELEVATION_REQUIRED|wintun")
		os.Exit(exitElevationRequired)
	}
	fatalPingOrLog := func(logMsg, pingReason string) {
		if *pingOnly {
			log.Println(logMsg)
			fmt.Printf("PING_ERROR|%s\n", sanitizeHashCheckMessage(pingReason))
			os.Exit(1)
		}
		log.Fatal(logMsg)
	}
	// Data-ключ шифрования дискового кэша TURN-кредов (передаёт приложение;
	// сам ключ хранится на устройстве только в AndroidKeyStore-шифрованном виде).
	if rawKey := strings.TrimSpace(*vkCredsCacheKey); rawKey != "" {
		if err := setCredsCacheKey(rawKey); err != nil {
			fatalPingOrLog(
				fmt.Sprintf("[КЛИЕНТ] Некорректный -vk-creds-cache-key: %v", err),
				fmt.Sprintf("некорректный -vk-creds-cache-key: %v", err),
			)
		}
	}
	if rawAccKey := strings.TrimSpace(os.Getenv(accountsEnvKeyName)); rawAccKey != "" {
		if err := setLocalAccountsKeyHex(rawAccKey); err != nil {
			fatalPingOrLog(
				fmt.Sprintf("[КЛИЕНТ] Некорректный %s: %v", accountsEnvKeyName, err),
				fmt.Sprintf("некорректный %s: %v", accountsEnvKeyName, err),
			)
		}
	}
	accCfg := localAccountsConfig{
		FilePath: strings.TrimSpace(*accountsFile),
		Mode:     normalizeAccountsMode(*accountsMode),
	}
	setLocalAccountsConfig(accCfg)
	activeConnMode := strings.ToLower(strings.TrimSpace(*connMode))
	if activeConnMode != "socks" && activeConnMode != "rawtun" && activeConnMode != "wintun" {
		activeConnMode = "vpn"
	}
	if activeConnMode == "socks" && *socksAuth {
		if *socksUser == "" || *socksPass == "" {
			log.Fatal("[SOCKS] Для авторизации нужны логин и пароль")
		}
		if len([]byte(*socksUser)) > 255 || len([]byte(*socksPass)) > 255 {
			log.Fatal("[SOCKS] Логин и пароль должны быть не длиннее 255 байт")
		}
	}
	// Windows-режим: проверки окружения до любой сетевой работы и до запросов
	// кредов. Нет wintun.dll — код 6 (WINTUN_MISSING), нет прав — код 5
	// (ELEVATION_REQUIRED). Подробности — в wintunPreflightMessage.
	if activeConnMode == "wintun" {
		if code, message := wintunPreflightMessage(); message != "" {
			fmt.Println(message)
			log.Printf("[WINTUN] %s", message)
			os.Exit(code)
		}
	}
	setupGlobalResolver(*goDNS, parseDNSFallback(*dnsFallback))
	activeCaptchaMode := setCaptchaMode(*captchaMode)
	activeVkAuthMode := setVkAuthMode(*vkAuthMode)
	activeVkAnonPath := setVkAnonPath(*vkAnonPath)

	if err := loadVkCredsFile(*vkCredsFile); err != nil {
		fatalPingOrLog(
			fmt.Sprintf("[КЛИЕНТ] Ошибка чтения vk-creds-file: %v", err),
			fmt.Sprintf("ошибка чтения vk-creds-file: %v", err),
		)
	}

	// Креды из подписки (cred-minter): готовые TURN-креды по HTTP, без
	// собственного VK-аккаунта. Если -vk пуст, список звонков берётся из
	// ответа минтера, поэтому подписке достаточно передать URL и токен.
	remoteCfg := remoteCredsConfig{
		URL:       *vkCredsURL,
		Token:     *vkCredsToken,
		Key:       *vkCredsKey,
		CachePath: strings.TrimSpace(*vkCredsCache),
	}
	setRemoteCredsConfig(remoteCfg)
	if *testAccount {
		activeTurnTransport := normalizeTurnTransport(*turnTransport)
		if strings.TrimSpace(*turnTransport) == "" && *turnTCP {
			activeTurnTransport = turnTransportTCP
		}
		testTP := &TurnParams{
			Hosts:     parseTurnHosts(*host),
			Port:      *port,
			Transport: activeTurnTransport,
		}
		os.Exit(runTestAccountMode(ctx, remoteCfg.CachePath, testTP))
	}
	if *probeCreds {
		// Одноразовая фазовая проба пути до минтера: только маркер и выход.
		// TUN не поднимается, порты не слушаются.
		os.Exit(runProbeCredsMode(ctx, remoteCfg))
	}
	if *refreshCreds {
		os.Exit(runRefreshCredsMode(ctx, remoteCfg))
	}
	if *checkCreds {
		activeTurnTransport := normalizeTurnTransport(*turnTransport)
		if strings.TrimSpace(*turnTransport) == "" && *turnTCP {
			activeTurnTransport = turnTransportTCP
		}
		checkTP := &TurnParams{
			Hosts:     parseTurnHosts(*host),
			Port:      *port,
			Transport: activeTurnTransport,
		}
		os.Exit(runCheckCredsMode(ctx, remoteCfg.CachePath, checkTP))
	}
	if *autoTune {
		if remoteCfg.enabled() && activeVkAuthMode == "anonymous" {
			setVkAuthMode("account")
		}
		peerHost := strings.TrimSpace(*peerAddr)
		if h, _, splitErr := net.SplitHostPort(peerHost); splitErr == nil {
			peerHost = h
		} else {
			peerHost = strings.Trim(peerHost, "[]")
		}
		wrapKey, wrapErr := deriveWrapKey(*connPassword)
		if wrapErr != nil {
			fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, *goDNS, "неверный ключ профиля"))
			os.Exit(1)
		}
		var dKey []byte
		if secret, dkErr := parseDiagToken(*diagKeyToken); dkErr == nil && secret != nil {
			if dk, dkDeriveErr := deriveDiagKey(secret); dkDeriveErr == nil {
				dKey = dk
			}
		}
		ports := map[string]int{"dtls": 56000, "direct": 56002, "raw": 56003}
		for k, v := range parseDiagPorts(*diagPortsFlag) {
			ports[k] = v
		}
		tuneTP := &TurnParams{
			Hosts:    parseTurnHosts(*host),
			Port:     *port,
			WrapKey:  wrapKey,
			ObfsMode: normalizeObfsMode(*obfsMode),
		}
		os.Exit(runAutoTuneMode(ctx, autoTuneConfig{
			PeerHost: peerHost,
			Ports:    ports,
			TP:       tuneTP,
			DiagKey:  dKey,
			Password: *connPassword,
			DeviceID: *deviceID,
			DNS:      *goDNS,
			CredsCfg: remoteCfg,
			Hashes:   ParseHashes(*vkHash),
		}))
	}
	if *pingOnly && *directOnly {
		probe := runDirectPingProbe(ctx, *peerAddr, *connPassword, *obfsMode, 2*time.Second)
		if probe.OK {
			fmt.Printf("PING_RESULT|%d\n", probe.RTTMs)
			os.Exit(0)
		}
		fmt.Printf("PING_ERROR|%s\n", sanitizeHashCheckMessage(probe.Reason))
		os.Exit(1)
	}

	if *pingOnly && *bsAuto {
		probe := runDirectPingProbe(ctx, *peerAddr, *connPassword, *obfsMode, 1200*time.Millisecond)
		if probe.OK {
			fmt.Printf("PING_RESULT|%d\n", probe.RTTMs)
			os.Exit(0)
		}
		log.Printf("[БС-АВТО] Быстрый прямой пинг не ответил (%s) — переходим на TURN-пинг", probe.Reason)
	}

	if *directOnly && !*checkHashes && !*diagOnly && !*pingOnly &&
		strings.TrimSpace(*peerAddr) != "" && strings.TrimSpace(*connPassword) != "" {
		directPeer, directPeerErr := net.ResolveUDPAddr("udp", *peerAddr)
		directWrapKey, directKeyErr := deriveWrapKey(*connPassword)
		if directPeerErr != nil {
			log.Fatalf("[КЛИЕНТ] Ошибка разбора пира: %v", directPeerErr)
		}
		if directKeyErr != nil {
			log.Fatalf("[КЛИЕНТ] WRAP key derive: %v", directKeyErr)
		}
		log.Printf("[ПРЯМОЙ-UDP] БС: ВЫКЛ — принудительное прямое подключение к %s (без звонков)", maskPeerAddr(*peerAddr))
		scanDirectTransports(ctx, directPeer, directWrapKey, normalizeObfsMode(*obfsMode))
		probe := probeDirectPeer(ctx, directPeer, directWrapKey, normalizeObfsMode(*obfsMode), 700*time.Millisecond)
		if ctx.Err() != nil {
			return
		}
		if probe.OK {
			fmt.Printf("ROUTE_MODE|direct|%d\n", probe.RTTMs)
			log.Printf("[ПРЯМОЙ-UDP] Сервер ответил на пробу (%d мс, ext=%v, randPort=%v)", probe.RTTMs, probe.UseExt, probe.UseRandomPort)
		} else {
			fmt.Printf("ROUTE_MODE|direct|0\n")
			log.Printf("[ПРЯМОЙ-UDP] Проба не ответила (%s) — всё равно пробуем подключиться напрямую", probe.Reason)
		}
		directWintunOpts := wintunOptions{
			Name:     *wintunName,
			MTU:      *wintunMTU,
			PeerAddr: net.JoinHostPort(directPeer.IP.String(), fmt.Sprint(directPeer.Port)),
			DNS:      engineDNSBypassTargets(*goDNS, *dnsFallback),
		}
		outcome := runDirectModeMain(
			ctx, directPeer, *peerAddr, directWrapKey, *obfsMode,
			*noDTLS, activeConnMode, *listen,
			*socksAddr, *socksAuth, *socksUser, *socksPass,
			*tunFdSock, *deviceID, *connPassword, *numW, &pauseFlag, probe, false,
			directWintunOpts,
		)
		if outcome.WintunSetupFailed {
			os.Exit(exitTunnelSetupFailed)
		}
		log.Println("[КЛИЕНТ] Прямые воркеры завершены")
		return
	}

	if *bsAuto && !*checkHashes && !*diagOnly && !*pingOnly &&
		strings.TrimSpace(*peerAddr) != "" && strings.TrimSpace(*connPassword) != "" {
		directPeer, directPeerErr := net.ResolveUDPAddr("udp", *peerAddr)
		directWrapKey, directKeyErr := deriveWrapKey(*connPassword)
		if directPeerErr == nil && directKeyErr == nil {
			log.Printf("[БС-АВТО] Проверка прямого пути до %s...", maskPeerAddr(*peerAddr))
			probe := probeDirectPeer(ctx, directPeer, directWrapKey, normalizeObfsMode(*obfsMode), directProbeTimeout)
			if ctx.Err() != nil {
				return
			}
			if probe.OK {
				fmt.Printf("ROUTE_MODE|direct|%d\n", probe.RTTMs)
				log.Printf("[БС-АВТО] Сервер доступен напрямую (%d мс) — подключаемся без звонков", probe.RTTMs)
				directWintunOpts := wintunOptions{
					Name:     *wintunName,
					MTU:      *wintunMTU,
					PeerAddr: net.JoinHostPort(directPeer.IP.String(), fmt.Sprint(directPeer.Port)),
					DNS:      engineDNSBypassTargets(*goDNS, *dnsFallback),
				}
				outcome := runDirectModeMain(
					ctx, directPeer, *peerAddr, directWrapKey, *obfsMode,
					*noDTLS, activeConnMode, *listen,
					*socksAddr, *socksAuth, *socksUser, *socksPass,
					*tunFdSock, *deviceID, *connPassword, *numW, &pauseFlag, probe, true,
					directWintunOpts,
				)
				if outcome.WintunSetupFailed {
					os.Exit(exitTunnelSetupFailed)
				}
				if outcome.FallbackBeforeConfig && ctx.Err() == nil {
					reason := outcome.Reason
					if reason == "" {
						reason = "direct_failed"
					}
					fmt.Printf("ROUTE_MODE|turn|%s\n", reason)
					log.Printf("[БС-АВТО] Откат на TURN: %s", reason)
				} else if outcome.FallbackAfterConfig && ctx.Err() == nil {
					reason := outcome.Reason
					if reason == "" {
						reason = "stalled"
					}
					fmt.Printf("ROUTE_FALLBACK|turn|%s\n", reason)
					log.Printf("[БС-АВТО] Прямой путь потерян (%s) — запрос переподключения через TURN", reason)
					return
				} else {
					log.Println("[КЛИЕНТ] Прямые воркеры завершены")
					return
				}
			} else {
				reason := probe.Reason
				if reason == "" {
					reason = "probe_timeout"
				}
				fmt.Printf("ROUTE_MODE|turn|%s\n", sanitizeHashCheckMessage(reason))
				log.Printf("[БС-АВТО] Прямой путь недоступен (%s) — подключаемся через TURN", reason)
			}
		}
	}
	if remoteCfg.enabled() {
		if activeVkAuthMode == "anonymous" {
			activeVkAuthMode = setVkAuthMode("account")
			log.Printf("[КЛИЕНТ] Креды из подписки: включён account-режим")
		}
		usedCache := false
		if remoteCfg.CachePath != "" && strings.TrimSpace(*vkHash) == "" {
			cacheCodes, cacheN, cacheMinExp, cacheSavedAt, cacheErr := loadRemoteCredsCache(remoteCfg.CachePath, time.Now())
			if cacheErr != nil {
				log.Printf("[КЛИЕНТ] Не удалось прочитать кэш кредов: %v — запрос к минтеру", cacheErr)
			} else if cacheN > 0 {
				recordRemoteCredsCached(cacheMinExp, cacheSavedAt)
				emitCredsStateFromCache(cacheN, cacheMinExp, cacheSavedAt)
				*vkHash = strings.Join(cacheCodes, ",")
				usedCache = true
				log.Printf(
					"[КЛИЕНТ] Креды загружены из кэша: %d звонк(ов), exp=%d (фоновое обновление через %s)",
					cacheN,
					cacheMinExp,
					credsCacheBgRefreshDelay,
				)
				startRemoteCredsRefresher(ctx, remoteCfg, *vkCredsEvery, credsCacheBgRefreshDelay)
			}
		}
		if !usedCache {
			var codes []string
			var n int
			var fetchErr error
			usedPriorityAcc := false
			if accCfg.isPriority() && strings.TrimSpace(*vkHash) == "" {
				accCtx, accCancel := context.WithTimeout(ctx, accountMintTimeout)
				accCodes, accN, _, accProvider, accErr := refreshLocalAccountCreds(accCtx, remoteCfg, accCfg)
				accCancel()
				if accErr == nil && accN > 0 {
					codes, n, fetchErr = accCodes, accN, nil
					usedPriorityAcc = true
					log.Printf("[КЛИЕНТ] Креды получены с личного аккаунта (%s): %d набор(ов)", accProvider, accN)
				} else if accErr != nil && !errors.Is(accErr, errNoEnabledLocalAccounts) && ctx.Err() == nil {
					log.Printf("[КЛИЕНТ] Личный аккаунт не выдал креды (%s) — переходим к минтеру", sanitizeAccountErrText(accErr.Error()))
				}
			}
			if !usedPriorityAcc {
				initialAttempts := remoteCredsInitialAttempts
				if (*pingOnly || credsAutonomousFallbackEnabled) && strings.TrimSpace(*vkHash) == "" {
					// При -ping-only или включённом автономном резерве не ждём 42 с,
					// если минтер сразу таймаутит по ТСПУ/БС — одна попытка.
					initialAttempts = 1
				}
				initialCtx, initialCancel := context.WithTimeout(ctx, remoteCredsInitialTimeout)
				codes, n, fetchErr = refreshRemoteCredsWithRetry(
					initialCtx,
					remoteCfg,
					initialAttempts,
					remoteCredsInitialRetryDelay,
				)
				initialCancel()
			}
			if fetchErr != nil && strings.TrimSpace(*vkHash) == "" && credsAutonomousFallbackEnabled && isAutonomousFallbackAllowed(fetchErr) {
				log.Printf("[КЛИЕНТ] Минтер недоступен (%v) — пробуем автономное получение кредов", sanitizeCredsErrText(fetchErr.Error()))
				fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
				fbCodes, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, remoteCfg)
				fbCancel()
				if fbErr == nil && fbN > 0 {
					codes, n, fetchErr = fbCodes, fbN, nil
					log.Printf("[КЛИЕНТ] Автономные креды получены: %d звонк(ов), статус: %s", n, remoteCredsStatus())
				} else if ctx.Err() == nil {
					log.Printf("[КЛИЕНТ] Автономное получение кредов не удалось: %v", fbErr)
				}
			}
			if fetchErr != nil && strings.TrimSpace(*vkHash) == "" && credsStartupRetryEnabled && !*pingOnly {
				// Живучесть: временный сбой минтера не убивает движок сразу —
				// повторяем по плану (маркеры CREDS_RETRY), общий лимит ≤ 5 мин.
				codes2, n2, retryErr := retryStartupRemoteCreds(ctx, remoteCfg, fetchErr)
				if retryErr == nil {
					codes, n, fetchErr = codes2, n2, nil
				} else if ctx.Err() != nil {
					return // тихий выход: пользователь отменил подключение
				} else {
					fetchErr = retryErr
				}
			}
			if fetchErr != nil {
				if strings.TrimSpace(*vkHash) == "" {
					// Машинный маркер: приложение превращает его в человекочитаемую
					// ошибку вместо «Go-процесс завершился». Секреты подписки (key в
					// query) вычищены ещё в refreshRemoteCreds — страхуемся повторно.
					reason := sanitizeHashCheckMessage(sanitizeCredsErrText(fetchErr.Error()))
					if stage, ms, ok := lastMinterProbeInfo(); ok {
						fmt.Printf("CREDS_UNAVAILABLE|%s|%d|%s\n", stage, ms, reason)
					} else {
						fmt.Printf("CREDS_UNAVAILABLE|%s\n", reason)
					}
					if *pingOnly {
						log.Printf("[КЛИЕНТ] Не удалось получить креды из подписки: %v", fetchErr)
						fmt.Printf("PING_ERROR|%s\n", reason)
						os.Exit(1)
					}
					log.Fatalf("[КЛИЕНТ] Не удалось получить креды из подписки: %v", fetchErr)
				}
				log.Printf("[КЛИЕНТ] Креды из подписки пока недоступны: %v", fetchErr)
			} else {
				log.Printf("[КЛИЕНТ] Креды из подписки: %d звонк(ов), статус: %s", n, remoteCredsStatus())
				if strings.TrimSpace(*vkHash) == "" {
					*vkHash = strings.Join(codes, ",")
				}
			}
			// Первичный fetch упал — первый ретрай через 60 с, а не через полный
			// интервал (иначе временный сбой минтера = минуты ожидания в UI).
			initialWait := *vkCredsEvery
			if initialWait <= 0 {
				initialWait = remoteCredsDefaultInterval
			}
			if fetchErr != nil {
				initialWait = remoteCredsRetryInterval
			}
			startRemoteCredsRefresher(ctx, remoteCfg, *vkCredsEvery, initialWait)
		}
	}

	activeTurnTransport := normalizeTurnTransport(*turnTransport)
	if strings.TrimSpace(*turnTransport) == "" && *turnTCP {
		activeTurnTransport = turnTransportTCP
	}

	hashes := ParseHashes(*vkHash)
	if *checkHashes {
		rawInputs := splitRawVkInputs(*vkHash)
		if len(rawInputs) == 0 {
			log.Fatal("[CHECK] Нужен -vk со списком ссылок/хешей")
		}
		log.Printf("[КЛИЕНТ] VK auth mode: %s (hash-check)", activeVkAuthMode)
		if activeVkAuthMode == "anonymous" {
			log.Printf("[КЛИЕНТ] VK anon path: %s", activeVkAnonPath)
		}
		log.Printf("[КЛИЕНТ] Captcha mode: %s", activeCaptchaMode)
		checkTP := &TurnParams{
			Hosts:     parseTurnHosts(*host),
			Port:      *port,
			Transport: activeTurnTransport,
		}
		runHashChecksWithOptions(ctx, rawInputs, checkTP, *checkTurn)
		return
	}

	// Локальная добыча кредов (минтер выключен): если удалённые креды не заданы
	// и хешей/пула нет — сначала пробуем прогретый дисковый кэш (офлайн-старт на
	// белых списках/ТСПУ), и только при промахе/протухании создаём гостевой
	// звонок (VK Teams → OK Calls startConversation) и получаем TURN-креды.
	if !remoteCfg.enabled() && strings.TrimSpace(*vkHash) == "" {
		localCredsCfg := remoteCredsConfig{CachePath: remoteCfg.CachePath}
		usedLocalCache := false
		if strings.TrimSpace(remoteCfg.CachePath) != "" {
			cacheCodes, cacheN, cacheMinExp, cacheSavedAt, cacheErr := loadRemoteCredsCache(remoteCfg.CachePath, time.Now())
			if cacheErr != nil {
				log.Printf("[КЛИЕНТ] Не удалось прочитать локальный кэш кредов: %v — получаем заново", cacheErr)
			} else if cacheN > 0 {
				recordRemoteCredsCached(cacheMinExp, cacheSavedAt)
				emitCredsStateFromCache(cacheN, cacheMinExp, cacheSavedAt)
				*vkHash = strings.Join(cacheCodes, ",")
				hashes = ParseHashes(*vkHash)
				localAutonomousCredsActive.Store(true)
				usedLocalCache = true
				log.Printf("[КЛИЕНТ] Локальные креды: старт из дискового кэша (%d звонк(ов), exp=%d)", cacheN, cacheMinExp)
			}
		}
		if !usedLocalCache && (credsAutonomousFallbackEnabled || accCfg.enabled()) {
			if accCfg.isPriority() {
				log.Printf("[КЛИЕНТ] Локальные креды: приоритет личных аккаунтов")
			} else {
				log.Printf("[КЛИЕНТ] Минтер выключен — получаем креды локально (гостевой звонок)")
			}
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
			fbCodes, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, localCredsCfg)
			fbCancel()
			if ctx.Err() != nil {
				return // тихий выход: пользователь отменил подключение
			}
			if fbErr != nil || fbN == 0 {
				reason := "локальное получение кредов не удалось"
				if fbErr != nil {
					if clean := sanitizeAccountErrText(fbErr.Error()); clean != "" {
						reason = clean
					}
				}
				fmt.Printf("CREDS_UNAVAILABLE|%s\n", reason)
				if *pingOnly {
					log.Printf("[КЛИЕНТ] %s: %v", reason, fbErr)
					fmt.Printf("PING_ERROR|%s\n", sanitizeHashCheckMessage(reason))
					os.Exit(1)
				}
				log.Fatalf("[КЛИЕНТ] %s: %v", reason, fbErr)
			}
			localAutonomousCredsActive.Store(true)
			*vkHash = strings.Join(fbCodes, ",")
			hashes = ParseHashes(*vkHash)
			log.Printf("[КЛИЕНТ] Локальные креды получены: %d звонк(ов)", fbN)
		}
		if localAutonomousCredsActive.Load() {
			if activeVkAuthMode == "anonymous" {
				activeVkAuthMode = setVkAuthMode("account")
				log.Printf("[КЛИЕНТ] Локальные креды: включён account-режим")
			}
			// Без минтера креды обновляет только сам движок: проактивный
			// refresher спасает туннель от вечного 401/441 через ~7-8 ч.
			startLocalCredsRefresher(ctx, localCredsCfg, *pingOnly || *diagOnly || *checkHashes)
		}
	}

	log.Printf("[КЛИЕНТ] VK auth mode: %s", activeVkAuthMode)
	if activeVkAuthMode == "anonymous" {
		log.Printf("[КЛИЕНТ] VK anon path: %s", activeVkAnonPath)
	}

	if *peerAddr == "" || *vkHash == "" {
		fatalPingOrLog("[КЛИЕНТ] Нужны -peer и -vk", "не заданы -peer или -vk (нет кредов)")
	}

	peer, err := net.ResolveUDPAddr("udp", *peerAddr)
	if err != nil {
		fatalPingOrLog(
			fmt.Sprintf("[КЛИЕНТ] Ошибка разбора пира: %v", err),
			fmt.Sprintf("ошибка разбора пира: %v", err),
		)
	}

	if len(hashes) == 0 {
		fatalPingOrLog("[КЛИЕНТ] Нет хешей VK", "нет хешей VK")
	}

	if *connPassword == "" {
		fatalPingOrLog(
			"[КЛИЕНТ] Нужен -password: WRAP ключ теперь выводится из пароля подключения",
			"нужен пароль подключения",
		)
	}

	// WRAP key
	wrapKey, err := deriveWrapKey(*connPassword)
	if err != nil {
		fatalPingOrLog(
			fmt.Sprintf("[КЛИЕНТ] WRAP key derive: %v", err),
			fmt.Sprintf("ошибка ключа: %v", err),
		)
	}

	// Лимит воркеров: 27 на хеш × 6 хешей (SettingsStore.MAX_TOTAL_WORKERS).
	maxWorkers := 162
	if *numW > maxWorkers {
		*numW = maxWorkers
	}
	if getVkAuthMode() == "account" {
		// Креды выдаёт cred-minter: каждый подписчик — отдельный гостевой
		// участник VK Teams (своя квота ~10 аллокаций на пару userid+relay),
		// поэтому 9 воркеров на 2 relay укладываются в квоту.
		const accountMaxWorkers = 9
		if *numW > accountMaxWorkers {
			log.Printf("[КЛИЕНТ] Аккаунт VK: TURN-квота ~%d relay на сессию, потоков %d -> %d", accountMaxWorkers, *numW, accountMaxWorkers)
			*numW = accountMaxWorkers
		}
		if *numW < 1 {
			*numW = 1
		}
	} else {
		if *numW < workersPerGroup {
			*numW = workersPerGroup
		}
		*numW = (*numW / workersPerGroup) * workersPerGroup
	}

	tp := &TurnParams{
		Hosts:     parseTurnHosts(*host),
		Port:      *port,
		Hashes:    hashes,
		WrapKey:   wrapKey,
		ObfsMode:  normalizeObfsMode(*obfsMode),
		NoDTLS:    *noDTLS,
		RawMode:   activeConnMode == "rawtun",
		Transport: activeTurnTransport,
	}

	// health — TURN-адресный cooldown (host:port+transport). Создаём до
	// запуска диагностики и воркеров, чтобы -diag и stdin-команды видели
	// одно и то же состояние (включая -pin-turn).
	health := newTurnHealth()
	if pt := strings.TrimSpace(*pinTurn); pt != "" {
		health.pinHost(pt, 10*time.Minute)
		log.Printf("[TURN Health] Временно закреплён приоритетный TURN-хост: %s", health.pinned())
	}
	activeTurnHealth.Store(health)
	defer activeTurnHealth.Store(nil)

	diagCfg := &diagConfig{
		TP:       tp,
		Peer:     peer,
		Listener: diagTargetListener(tp),
		Ports:    parseDiagPorts(*diagPortsFlag),
		Password: *connPassword,
		DeviceID: *deviceID,
		Health:   health,
	}
	if secret, err := parseDiagToken(*diagKeyToken); err != nil {
		log.Printf("[ДИАГ] %v — проверка будет без ключа сервера", err)
	} else if secret != nil {
		if key, err := deriveDiagKey(secret); err == nil {
			diagCfg.DiagKey = key
		}
	}
	diagHash := hashes[0]
	diagCfg.Creds = func(ctx context.Context, fresh bool) (*Credentials, error) {
		// Обычно — креды первой группы из кэша (без лишнего запроса к VK);
		// fresh — отдельный поток, если квоту на них уже выбрали воркеры.
		stream := 100
		if fresh {
			stream = 990
			getStreamCache(stream).invalidate(stream)
			// Локальный авто-режим: «свежие» креды берутся из исчерпанного
			// diagHash, поэтому диагностика повторно получала 486/квоту и
			// ложно выносила вердикт turn_quota (P1-4). Добываем отдельный
			// свежий набор и диагностируем именно его.
			cfg := getRemoteCredsConfig()
			if !cfg.enabled() && localAutonomousCredsActive.Load() {
				fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
				fbCodes, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, remoteCredsConfig{CachePath: cfg.CachePath})
				fbCancel()
				if fbErr == nil && fbN > 0 && len(fbCodes) > 0 {
					applyCredsToActiveGroups(fbCodes)
					if u, p, urls, ok := getInjectedTurnCreds(fbCodes[0]); ok {
						return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: stream}, nil
					}
				}
				if fbErr != nil && ctx.Err() == nil {
					log.Printf("[ДИАГ] свежие локальные креды получить не удалось: %v", fbErr)
				}
			}
		}
		u, p, urls, err := GetCreds(ctx, diagHash, stream)
		if err != nil {
			return nil, err
		}
		return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: stream}, nil
	}

	if *diagOnly {
		v := runDiagnostics(ctx, diagCfg, "manual")
		if v.Sev == "error" {
			os.Exit(2)
		}
		return
	}

	if *pingOnly {
		pingHealth := newTurnHealth()
		if pt := strings.TrimSpace(*pinTurn); pt != "" {
			pingHealth.pinHost(pt, 10*time.Minute)
		}
		rtt, err := runPingAcrossHashesAndRelays(
			ctx,
			hashes,
			tp,
			peer,
			func(ctx context.Context, hash string) (*Credentials, error) {
				user, pass, turnURLs, err := GetCreds(ctx, hash, 999)
				if err != nil {
					return nil, err
				}
				return &Credentials{User: user, Pass: pass, TurnURLs: turnURLs, CacheStreamID: 999}, nil
			},
			RunPingWithOptions,
			pingHealth,
			*deviceID,
			*connPassword,
		)
		if err == nil {
			fmt.Printf("PING_RESULT|%d\n", rtt)
			os.Exit(0)
		}
		// Если все хеши/релеи провалились
		fmt.Println(formatPingErrorLine(len(hashes), err))
		os.Exit(1)
	}

	// Слушаем локально (SO_REUSEADDR — быстрый перезапуск без «address already in use»)
	localConn, err := listenUDP(*listen)
	if err != nil {
		log.Fatalf("[КЛИЕНТ] Ошибка слушателя %s: %v", *listen, err)
	}
	if uc, ok := localConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(socketBufSize)
		_ = uc.SetWriteBuffer(socketBufSize)
	}
	stopLocalConn := context.AfterFunc(ctx, func() { _ = localConn.Close() })
	defer stopLocalConn()

	_, localPort, _ := net.SplitHostPort(*listen)
	if localPort == "" {
		localPort = "9000"
	}

	numGroups := (*numW + workersPerGroup - 1) / workersPerGroup

	wrapStatus := "OFF"
	if len(wrapKey) == wrapKeyLen {
		wrapStatus = "ON (password HKDF + RTP AEAD)"
	}

	captchaStatus := "AUTO: Go v2 x2 -> WBV Auto x2 -> Go v2 x1 -> Manual WBV"
	switch activeCaptchaMode {
	case "wv":
		captchaStatus = "WBV selected in Android"
	case "rjs":
		captchaStatus = "RJS Go v2 with WBV Auto fallback"
	}

	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
	log.Printf("[КЛИЕНТ] VK Creds: 2 stable app_id с циклическим fallback")
	log.Printf("[КЛИЕНТ] TLS: Chrome 146 fingerprint")
	log.Printf("[КЛИЕНТ] Воркеров: %d (групп: %d, по %d)", *numW, numGroups, workersPerGroup)
	log.Printf("[КЛИЕНТ] Хешей: %d", len(hashes))
	log.Printf("[КЛИЕНТ] Слушаю: %s | Пир: %s", *listen, maskPeerAddr(*peerAddr))
	log.Printf("[КЛИЕНТ] TURN-транспорт: %s", strings.ToUpper(tp.Transport))
	if len(tp.Hosts) > 0 {
		log.Printf("[КЛИЕНТ] Свои TURN-адреса: %s", strings.Join(tp.Hosts, ", "))
	}
	log.Printf("[КЛИЕНТ] Режим: %s", activeConnMode)
	if activeConnMode == "socks" {
		log.Printf("[КЛИЕНТ] SOCKS5: %s", *socksAddr)
		if *socksAuth {
			log.Printf("[КЛИЕНТ] SOCKS5: авторизация по логину и паролю включена")
		}
	}
	log.Printf("[КЛИЕНТ] WRAP: %s", wrapStatus)
	log.Printf("[WRAP] Ключ выведен из пароля, режим RTP AEAD активен")
	log.Printf("[КЛИЕНТ] Device ID: %s", maskDeviceID(*deviceID))
	log.Printf("[КЛИЕНТ] Captcha: %s", captchaStatus)
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")

	stats := NewStats()
	shutdownCh := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(shutdownCh)
	}()
	go stats.RunLoop(shutdownCh)
	diagCfg.TunnelReceiving = tunnelReceivingRecently
	go diagWatchdog(ctx, diagCfg, stats, &pauseFlag, *diagAuto, *diagTrigger)

	var disp *Dispatcher
	if activeConnMode == "rawtun" {
		disp = NewDispatcherPendingTUN(ctx, stats)
	} else {
		disp = NewDispatcher(ctx, localConn, stats)
	}
	defer disp.Shutdown()

	configCh := make(chan string, 1)
	configDone := make(chan struct{})
	var wintunSetupErr atomic.Bool
	go func() {
		defer close(configDone)
		select {
		case rawConf, ok := <-configCh:
			if !ok || rawConf == "" {
				return
			}

			if strings.HasPrefix(rawConf, "RAWCONF:") {
				parts := strings.Split(strings.TrimPrefix(rawConf, "RAWCONF:"), "|")
				if len(parts) != 3 {
					log.Printf("[RAW] Некорректный RAWCONF: %q", rawConf)
					return
				}
				ip, dnsCSV, mtuStr := parts[0], parts[1], parts[2]
				fmt.Println()
				fmt.Println("╔══════════════ RAW Конфиг ══════════════╗")
				fmt.Printf("║ %-40s ║\n", fmt.Sprintf("IP = %s", ip))
				fmt.Printf("║ %-40s ║\n", fmt.Sprintf("DNS = %s", dnsCSV))
				fmt.Printf("║ %-40s ║\n", fmt.Sprintf("MTU = %s", mtuStr))
				fmt.Println("╚══════════════════════════════════════╝")

				if *tunFdSock == "" {
					log.Println("[RAW] Ошибка: -tun-fd-sock не указан")
					return
				}

				log.Println("[RAW] Ожидание TUN fd от Android...")
				var tunFile *os.File
				var fdErr error
				attempt := 0
				for {
					attempt++
					tunFile, fdErr = recvTunFD(ctx, *tunFdSock)
					if fdErr == nil {
						break
					}
					if ctx.Err() != nil {
						rawDiagf("recvTunFD: ctx отменён, прекращаю попытки")
						return
					}
					rawDiagf("recvTunFD попытка #%d неудачна: %v (повтор через 200мс)", attempt, fdErr)
					select {
					case <-ctx.Done():
						rawDiagf("recvTunFD: ctx отменён, прекращаю попытки")
						return
					case <-time.After(200 * time.Millisecond):
					}
				}
				// Fd() не вызываем: он переводит дескриптор в blocking mode вне
				// netpoller, из-за чего readLoop не реагирует на ctx. Номер fd
				// уже залогирован в recvTunFD до os.NewFile.
				rawDiagf("recvTunFD успешен на попытке #%d", attempt)
				disp.AttachTUN(tunFile)
				log.Println("[RAW] TUN подключён, трафик пошёл")
				return
			}

			finalConf := rawConf
			if !strings.Contains(finalConf, "MTU =") {
				lines := strings.Split(finalConf, "\n")
				var newLines []string
				for _, line := range lines {
					newLines = append(newLines, line)
					if strings.TrimSpace(line) == "[Interface]" {
						newLines = append(newLines, "MTU = 1280")
					}
				}
				finalConf = strings.Join(newLines, "\n")
			}

			if activeConnMode == "socks" {
				// SOCKS: Kotlin WG-конфиг отсюда не читает, а на диск файл с
				// PrivateKey не пишем вовсе. WG живёт только в памяти процесса.
				dev, tnet, err := startUserspaceWireGuard(finalConf)
				if err != nil {
					log.Printf("[SOCKS] Ошибка userspace WG: %v", err)
					return
				}
				defer dev.Close()
				if err := runSocks5Server(ctx, *socksAddr, tnet, *socksAuth, *socksUser, *socksPass); err != nil {
					log.Printf("[SOCKS] Сервер остановлен: %v", err)
				}
				return
			}

			if activeConnMode == "wintun" {
				// Системный туннель: тот же userspace WG, но поверх реального
				// WinTUN-адаптера, плюс маршруты/DNS/teardown. peer уже
				// разрешён выше, поэтому bypass считается по IP.
				opts := wintunOptions{
					Name:      *wintunName,
					MTU:       *wintunMTU,
					PeerAddr:  net.JoinHostPort(peer.IP.String(), fmt.Sprint(peer.Port)),
					TurnHosts: tp.Hosts,
					DNS:       engineDNSBypassTargets(*goDNS, *dnsFallback),
				}
				if err := runWintunTunnel(ctx, finalConf, opts); err != nil {
					log.Printf("[WINTUN] Настройка системного туннеля не удалась: %v", err)
					fmt.Printf("TUNNEL_SETUP_FAILED|%s\n", sanitizeEngineMessage(err.Error()))
					wintunSetupErr.Store(true)
					cancel()
				}
				return
			}

			if shouldPrintWireGuardFrame(activeConnMode) {
				// VPN: конфиг — это транспорт, Kotlin забирает его из stdout.
				fmt.Println()
				fmt.Println("╔══════════════ WireGuard Конфиг ══════════════╗")
				for _, line := range strings.Split(finalConf, "\n") {
					fmt.Printf("║ %-44s ║\n", line)
				}
				fmt.Println("╚══════════════════════════════════════════════╝")
			}
		case <-ctx.Done():
		}
	}()

	pool := newHashPool(hashes)
	setGlobalHashPool(pool)

	var wg sync.WaitGroup
	workerIDCounter := 1

	var prevWaitReady <-chan struct{}

	for g := 0; g < numGroups; g++ {
		isFirst := (g == 0)

		var myWaitReady <-chan struct{}
		var mySignalReady chan<- struct{}

		if g > 0 {
			myWaitReady = prevWaitReady
		}
		if g < numGroups-1 {
			ch := make(chan struct{})
			mySignalReady = ch
			prevWaitReady = ch
		}

		startIdx := g * workersPerGroup
		endIdx := startIdx + workersPerGroup
		if endIdx > *numW {
			endIdx = *numW
		}
		groupSize := endIdx - startIdx
		if groupSize <= 0 {
			continue
		}

		ids := make([]int, groupSize)
		for i := range ids {
			ids[i] = workerIDCounter
			workerIDCounter++
		}

		gID := g + 1
		var cc chan<- string
		if isFirst {
			cc = configCh
		}

		wg.Add(1)
		go func(groupID int, isFirstGroup bool, configChan chan<- string, workerIds []int, startHashIndex int, waitR <-chan struct{}, sigR chan<- struct{}) {
			defer wg.Done()
			workerGroupWithPool(ctx, groupID, startHashIndex, tp, peer, disp, localPort,
				isFirstGroup, configChan, workerIds, &pauseFlag, *deviceID, *connPassword, stats, waitR, sigR, pool, health)
		}(gID, isFirst, cc, ids, g, myWaitReady, mySignalReady)
	}

	wg.Wait()
	close(configCh)
	<-configDone
	// Ошибка настройки системного туннеля в wintun-режиме: teardown уже выполнен
	// в runWintunTunnel, осталось вернуть машинный код 7.
	if wintunSetupErr.Load() {
		os.Exit(exitTunnelSetupFailed)
	}
	log.Println("[КЛИЕНТ] Все воркеры завершены")
}
