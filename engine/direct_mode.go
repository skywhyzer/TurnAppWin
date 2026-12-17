package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	directProbeTimeout   = 1100 * time.Millisecond
	directReprobeTimeout = 900 * time.Millisecond
	directConfigTimeout  = 6 * time.Second
	directDefaultWorkers = 2
)

type directProbeResult struct {
	OK            bool
	RTTMs         int64
	UseExt        bool
	UseRandomPort bool
	Reason        string
}

func udpNetworkForPeer(peer *net.UDPAddr) string {
	if peer != nil && peer.IP != nil && peer.IP.To4() != nil {
		return "udp4"
	}
	return "udp"
}

// scanDirectTransports параллельно проверяет, какие прямые порты/транспорты
// сервера отвечают через текущую сеть (ТСПУ): UDP 56003/56002/56000,
// UDP с junk-префиксом (как AmneziaWG), TCP 443/56000/56002.
// Печатает строку DIRECT_SCAN|... без раскрытия IP.
func scanDirectTransports(ctx context.Context, peer *net.UDPAddr, wrapKey []byte, obfsMode string) {
	if peer == nil || peer.IP == nil {
		return
	}
	scanCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	type item struct {
		name string
		res  string
	}
	results := make([]item, 7)
	var wg sync.WaitGroup

	checkUDP := func(idx int, name string, port int, withJunk bool) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := &net.UDPAddr{IP: peer.IP, Port: port, Zone: peer.Zone}
			if withJunk {
				// Отправляем 3 коротких случайных UDP-пакета на тот же сокет перед пробой
				// не делаем отдельно — проверяем через probeDirectPeerWithJunk.
				r := probeDirectPeerWithJunk(scanCtx, target, wrapKey, obfsMode, 1100*time.Millisecond)
				if r.OK {
					results[idx] = item{name, fmt.Sprintf("ok(%dms)", r.RTTMs)}
				} else {
					results[idx] = item{name, r.Reason}
				}
				return
			}
			r := probeDirectPeer(scanCtx, target, wrapKey, obfsMode, 1100*time.Millisecond)
			if r.OK {
				results[idx] = item{name, fmt.Sprintf("ok(%dms,ext=%v,rnd=%v)", r.RTTMs, r.UseExt, r.UseRandomPort)}
			} else {
				results[idx] = item{name, r.Reason}
			}
		}()
	}

	checkTCP := func(idx int, name string, port int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			d := net.Dialer{Timeout: 1100 * time.Millisecond}
			addr := net.JoinHostPort(peer.IP.String(), fmt.Sprintf("%d", port))
			c, err := d.DialContext(scanCtx, "tcp", addr)
			if err != nil {
				msg := strings.ToLower(err.Error())
				switch {
				case strings.Contains(msg, "refused"):
					results[idx] = item{name, "refused"}
				case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
					results[idx] = item{name, "timeout"}
				default:
					results[idx] = item{name, "err"}
				}
				return
			}
			_ = c.Close()
			ms := time.Since(t0).Milliseconds()
			if ms < 1 {
				ms = 1
			}
			results[idx] = item{name, fmt.Sprintf("ok(%dms)", ms)}
		}()
	}

	checkUDP(0, "udp56003", 56003, false)
	checkUDP(1, "udp56002", 56002, false)
	checkUDP(2, "udp56000", 56000, false)
	checkUDP(3, "udp56003_junk", 56003, true)
	checkTCP(4, "tcp443", 443)
	checkTCP(5, "tcp56000", 56000)
	checkTCP(6, "tcp56002", 56002)

	wg.Wait()
	parts := make([]string, 0, len(results))
	for _, it := range results {
		parts = append(parts, fmt.Sprintf("%s=%s", it.name, it.res))
	}
	line := strings.Join(parts, " ")
	fmt.Printf("DIRECT_SCAN|%s\n", line)
	log.Printf("[DIRECT-SCAN] %s", line)
}

func probeDirectPeerWithJunk(
	ctx context.Context,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsMode string,
	timeout time.Duration,
) directProbeResult {
	conn, err := net.ListenUDP(udpNetworkForPeer(peer), nil)
	if err != nil {
		return directProbeResult{Reason: "listen_err"}
	}
	defer conn.Close()
	// 3 мусорных пакета разной длины (как AmneziaWG Jc=3), чтобы сбить stateless DPI.
	for _, sz := range []int{43, 87, 131} {
		junk := make([]byte, sz)
		_, _ = rand.Read(junk)
		_, _ = conn.WriteTo(junk, peer)
	}
	cfg, err := NewObfsConfig(obfsMode)
	if err != nil {
		return directProbeResult{Reason: "cfg_err"}
	}
	cfg.UseExt = true
	state, err := NewObfsState(wrapKey)
	if err != nil {
		return directProbeResult{Reason: "state_err"}
	}
	var nb [16]byte
	_, _ = rand.Read(nb[:])
	nonceHex := hex.EncodeToString(nb[:])
	body, _ := json.Marshal(struct {
		N string `json:"n"`
		T int64  `json:"t"`
	}{N: nonceHex, T: time.Now().Unix()})
	reqPlain := append(append([]byte{}, diagReqMagicPrefix...), body...)
	wire, err := obfsWrapPacket(nil, reqPlain, cfg, state)
	if err != nil {
		return directProbeResult{Reason: "wrap_err"}
	}
	started := time.Now()
	if _, err := conn.WriteTo(wire, peer); err != nil {
		return directProbeResult{Reason: "write_err"}
	}
	_ = conn.SetReadDeadline(started.Add(timeout))
	buf := make([]byte, 1700)
	plain := make([]byte, 1700)
	var unwrapNonce [12]byte
	for ctx.Err() == nil {
		n, _, rErr := conn.ReadFrom(buf)
		if rErr != nil {
			return directProbeResult{Reason: "timeout"}
		}
		raw := buf[:n]
		if !obfsIsRTPPacket(raw) {
			continue
		}
		m, uErr := obfsUnwrapPacket(wrapKey, raw, plain, &unwrapNonce)
		if uErr != nil || !isDiagReplyPayload(plain[:m]) {
			continue
		}
		var reply struct {
			N string `json:"n"`
		}
		if json.Unmarshal(plain[len(diagReplyMagicPrefix):m], &reply) == nil && reply.N == nonceHex {
			return directProbeResult{OK: true, RTTMs: time.Since(started).Milliseconds()}
		}
	}
	return directProbeResult{Reason: "timeout"}
}

// probeDirectPeer проверяет прямую UDP-доступность сервера без TURN и звонков:
// шлёт QWDTT-DIAG/1, зашифрованный wrapKey (из пароля профиля), и ждёт
// QWDTT-DIAG-OK/1 с совпадающим nonce.
func probeDirectPeer(
	ctx context.Context,
	peer *net.UDPAddr,
	wrapKey []byte,
	obfsMode string,
	timeout time.Duration,
) directProbeResult {
	if peer == nil || len(wrapKey) != wrapKeyLen {
		return directProbeResult{}
	}
	if timeout <= 0 {
		timeout = directProbeTimeout
	}

	conn, err := net.ListenUDP(udpNetworkForPeer(peer), nil)
	if err != nil {
		return directProbeResult{Reason: fmt.Sprintf("listen_err:%v", err)}
	}
	defer conn.Close()

	stopConn := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stopConn()

	cfgExt, err := NewObfsConfig(obfsMode)
	if err != nil {
		return directProbeResult{}
	}
	cfgExt.UseExt = true

	cfgLegacy, err := NewObfsConfig(obfsMode)
	if err != nil {
		return directProbeResult{}
	}
	cfgLegacy.UseExt = false

	state, err := NewObfsState(wrapKey)
	if err != nil {
		return directProbeResult{}
	}

	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return directProbeResult{}
	}
	nonceHex := hex.EncodeToString(nb[:])
	body, err := json.Marshal(struct {
		N string `json:"n"`
		T int64  `json:"t"`
	}{
		N: nonceHex,
		T: time.Now().Unix(),
	})
	if err != nil {
		return directProbeResult{}
	}
	reqPlain := make([]byte, 0, len(diagReqMagicPrefix)+len(body))
	reqPlain = append(reqPlain, diagReqMagicPrefix...)
	reqPlain = append(reqPlain, body...)

	var lastWriteErr error
	sendProbeTo := func(cfg *ObfsConfig, target *net.UDPAddr) bool {
		wire, wErr := obfsWrapPacket(nil, reqPlain, cfg, state)
		if wErr != nil {
			lastWriteErr = wErr
			return false
		}
		_, wErr = conn.WriteTo(wire, target)
		if wErr != nil {
			lastWriteErr = wErr
			return false
		}
		return true
	}

	started := time.Now()
	if !sendProbeTo(cfgExt, peer) {
		return directProbeResult{Reason: fmt.Sprintf("write_err:%v", lastWriteErr)}
	}

	// Дополнительно шлём пробу на случайный порт диапазона сервера (iptables REDIRECT),
	// если ТСПУ фильтрует фиксированный порт 56000/56002/56003.
	var randPeer *net.UDPAddr
	if minP, maxP, ok := randomPortRangeForPeer(peer.Port); ok {
		randPeer = &net.UDPAddr{IP: peer.IP, Port: randomPortInRange(minP, maxP, 0), Zone: peer.Zone}
	}

	deadline := started.Add(timeout)
	type probeRetry struct {
		at     time.Time
		cfg    *ObfsConfig
		target *net.UDPAddr
	}
	retransmits := []probeRetry{
		{at: started.Add(200 * time.Millisecond), cfg: cfgExt, target: randPeer},
		{at: started.Add(400 * time.Millisecond), cfg: cfgLegacy, target: peer},
		{at: started.Add(650 * time.Millisecond), cfg: cfgExt, target: peer},
	}
	nextRetransmit := 0

	buf := make([]byte, 1700)
	plain := make([]byte, 1700)
	var unwrapNonce [12]byte

	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(deadline) {
			return directProbeResult{Reason: "probe_timeout"}
		}
		stepDeadline := deadline
		if nextRetransmit < len(retransmits) && retransmits[nextRetransmit].at.Before(stepDeadline) {
			stepDeadline = retransmits[nextRetransmit].at
		}
		if err := conn.SetReadDeadline(stepDeadline); err != nil {
			return directProbeResult{Reason: fmt.Sprintf("deadline_err:%v", err)}
		}
		n, fromAddr, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				now = time.Now()
				for nextRetransmit < len(retransmits) && !now.Before(retransmits[nextRetransmit].at) && now.Before(deadline) {
					r := retransmits[nextRetransmit]
					if r.target != nil {
						_ = sendProbeTo(r.cfg, r.target)
					}
					nextRetransmit++
				}
				continue
			}
			return directProbeResult{Reason: fmt.Sprintf("read_err:%v", err)}
		}
		raw := buf[:n]
		if !obfsIsRTPPacket(raw) {
			continue
		}
		m, uErr := obfsUnwrapPacket(wrapKey, raw, plain, &unwrapNonce)
		if uErr != nil || !isDiagReplyPayload(plain[:m]) {
			continue
		}
		var reply struct {
			N string `json:"n"`
		}
		if err := json.Unmarshal(plain[len(diagReplyMagicPrefix):m], &reply); err != nil {
			continue
		}
		if reply.N != nonceHex {
			continue
		}
		rtt := time.Since(started).Milliseconds()
		if rtt < 1 {
			rtt = 1
		}
		fromRandom := false
		if ua, ok := fromAddr.(*net.UDPAddr); ok && randPeer != nil && ua.Port == randPeer.Port {
			fromRandom = true
		}
		return directProbeResult{
			OK:            true,
			RTTMs:         rtt,
			UseExt:        obfsHasExtHeader(raw),
			UseRandomPort: fromRandom,
		}
	}
	return directProbeResult{}
}

func openDirectSessionAttempt(
	parentCtx context.Context,
	setupCtx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	sessionID int,
) (*sessionAttempt, func() bool, error) {
	conn, err := net.ListenUDP(udpNetworkForPeer(peer), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("прямой UDP-сокет: %w", err)
	}
	_ = conn.SetReadBuffer(socketBufSize)
	_ = conn.SetWriteBuffer(socketBufSize)

	sessCtx, sessCancel := context.WithCancel(parentCtx)
	att := &sessionAttempt{
		directConn: conn,
		sessCtx:    sessCtx,
		sessCancel: sessCancel,
	}
	stopSetup := context.AfterFunc(setupCtx, func() {
		sessCancel()
	})
	log.Printf("[СЕССИЯ #%d] [ПРЯМОЙ-UDP] Локальный сокет %s → пир %s", sessionID, conn.LocalAddr(), maskPeerAddr(peer.String()))
	return attachPacketConnToAttempt(att, stopSetup, conn, tp, peer, sessionID)
}

// RunDirectSession поднимает одну прямую UDP-сессию на сервер без TURN relay.
func RunDirectSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	sessionID int,
	deviceID, password string,
	stats *Stats,
) (bool, error) {
	if tp == nil {
		tp = &TurnParams{}
	}
	setupCtx := ctx
	setupCancel := func() {}
	if getConfig {
		setupCtx, setupCancel = context.WithTimeout(ctx, directConfigTimeout)
	}
	att, stopSetup, err := openDirectSessionAttempt(ctx, setupCtx, tp, peer, sessionID)
	if err != nil {
		setupCancel()
		return false, err
	}
	defer func() {
		if att != nil {
			att.close()
		}
	}()

	configDelivered := false
	if getConfig && configCh != nil {
		conf, hasValue, confErr := requestSessionConfig(setupCtx, att.activeConn, tp.RawMode, localPort, deviceID, password)
		if stopSetup != nil {
			stopSetup()
		}
		setupCancel()
		if confErr != nil {
			if tp.RawMode {
				return false, fmt.Errorf("RAW-конфиг (прямой): %w", confErr)
			}
			return false, fmt.Errorf("конфиг (прямой): %w", confErr)
		}
		if !hasValue {
			return false, fmt.Errorf("сервер не выдал конфиг (прямой)")
		}
		select {
		case configCh <- conf:
			configDelivered = true
		default:
			configDelivered = true
		}
		if tp.RawMode {
			log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] RAW-конфиг получен", sessionID)
		} else {
			log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] Конфиг получен", sessionID)
		}
	} else {
		if stopSetup != nil {
			stopSetup()
		}
		setupCancel()
	}

	return runActiveSession(ctx, att, tp, d, getConfig && configCh != nil, configDelivered, sessionID, nil, deviceID, password, stats)
}

type directRunOutcome struct {
	FallbackBeforeConfig bool
	FallbackAfterConfig  bool
	WintunSetupFailed    bool
	Reason               string
}

// runDirectWorkers запускает прямые UDP-воркеры и следит за живостью прямого пути.
// Если конфиг не получен — возвращает FallbackBeforeConfig=true (main.go сразу
// переходит в TURN без перезапуска). Если прямой путь умер уже после старта —
// возвращает FallbackAfterConfig=true (Android автоматически переподключится через TURN).
func runDirectWorkers(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	disp *Dispatcher,
	localPort string,
	configCh chan<- string,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	maxWorkers int,
	allowFallback bool,
) directRunOutcome {
	workerCount := directDefaultWorkers
	if maxWorkers > 0 && maxWorkers < workerCount {
		workerCount = maxWorkers
	}

	directCtx, directCancel := context.WithCancel(ctx)
	defer directCancel()

	var configDelivered atomic.Bool
	configReadyCh := make(chan struct{})
	var configReadyOnce sync.Once
	markConfigReady := func() {
		configDelivered.Store(true)
		configReadyOnce.Do(func() { close(configReadyCh) })
	}

	innerConfigCh := make(chan string, 1)
	go func() {
		select {
		case conf := <-innerConfigCh:
			markConfigReady()
			select {
			case configCh <- conf:
			case <-directCtx.Done():
			}
		case <-directCtx.Done():
		}
	}()

	var outcomeMu sync.Mutex
	var outcome directRunOutcome
	triggerFallback := func(beforeConfig bool, reason string) {
		outcomeMu.Lock()
		if !outcome.FallbackBeforeConfig && !outcome.FallbackAfterConfig {
			if beforeConfig {
				outcome.FallbackBeforeConfig = true
			} else {
				outcome.FallbackAfterConfig = true
			}
			outcome.Reason = reason
		}
		outcomeMu.Unlock()
		directCancel()
	}

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		workerID := i + 1
		isPrimary := (i == 0)
		wg.Add(1)
		go func(id int, primary bool) {
			defer wg.Done()
			if !primary {
				// Дополнительные прямые воркеры стартуют только после успешного GETCONF.
				select {
				case <-configReadyCh:
				case <-directCtx.Done():
					return
				}
			}

			for directCtx.Err() == nil {
				if !waitForResume(directCtx, pauseFlag) {
					return
				}
				needCfg := primary && !configDelivered.Load()
				var cfgOut chan<- string
				if needCfg {
					cfgOut = innerConfigCh
				}
				delivered, err := RunDirectSession(
					directCtx, tp, peer, disp, localPort,
					needCfg, cfgOut, id, deviceID, password, stats,
				)
				if delivered {
					markConfigReady()
				}
				if directCtx.Err() != nil {
					return
				}
				if err != nil && strings.Contains(err.Error(), "FATAL_AUTH") {
					log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] %v", id, err)
					directCancel()
					return
				}
				if !configDelivered.Load() {
					if !allowFallback {
						log.Printf("[ПРЯМОЙ-UDP] Конфиг не получен (%v) — повторяю напрямую...", err)
						select {
						case <-time.After(1 * time.Second):
						case <-directCtx.Done():
							return
						}
						continue
					}
					log.Printf("[БС-АВТО] Прямой путь не получил конфиг (%v) — откат на TURN", err)
					triggerFallback(true, "config_timeout")
					return
				}

				if !allowFallback {
					log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] Обрыв (%v) — переподключаю напрямую...", id, err)
					select {
					case <-time.After(500 * time.Millisecond):
					case <-directCtx.Done():
						return
					}
					continue
				}

				// Прямой воркер упал во время работы: делаем быструю пробу.
				// Если сервер всё ещё отвечает напрямую (мигнул NAT) — переподключаемся напрямую;
				// если не отвечает (включили БС / DPI) — откатываемся на TURN.
				log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] Обрыв (%v) — проверяю прямой путь...", id, err)
				reprobe := probeDirectPeer(directCtx, peer, tp.WrapKey, tp.ObfsMode, directReprobeTimeout)
				if directCtx.Err() != nil {
					return
				}
				if !reprobe.OK {
					log.Printf("[БС-АВТО] Прямой путь больше не отвечает — переключаемся на TURN")
					triggerFallback(false, "stalled")
					return
				}
				log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ-UDP] Сервер отвечает напрямую (%d мс) — переподключаю поток", id, reprobe.RTTMs)
				select {
				case <-time.After(300 * time.Millisecond):
				case <-directCtx.Done():
					return
				}
			}
		}(workerID, isPrimary)
	}

	wg.Wait()
	return outcome
}

// runDirectModeMain поднимает локальный слушатель, диспетчер, обработку конфига
// (VPN / RAW / SOCKS5) и прямые UDP-воркеры. Возвращает outcome:
//   - FallbackBeforeConfig=true: конфиг не получен, main() продолжает в TURN;
//   - FallbackAfterConfig=true: прямой канал умер во время работы (печатаем ROUTE_FALLBACK);
//   - оба false: штатное завершение по ctx.Done().
func runDirectModeMain(
	ctx context.Context,
	peer *net.UDPAddr,
	peerAddrRaw string,
	wrapKey []byte,
	obfsMode string,
	noDTLS bool,
	activeConnMode string,
	listenAddr string,
	socksAddr string,
	socksAuth bool,
	socksUser string,
	socksPass string,
	tunFdSock string,
	deviceID string,
	connPassword string,
	numWorkers int,
	pauseFlag *int32,
	probe directProbeResult,
	allowFallback bool,
	wintunOpts wintunOptions,
) directRunOutcome {
	localConn, err := listenUDP(listenAddr)
	if err != nil {
		log.Printf("[БС-АВТО] Ошибка слушателя %s: %v — откат на TURN", listenAddr, err)
		return directRunOutcome{FallbackBeforeConfig: true, Reason: "listen_error"}
	}
	if uc, ok := localConn.(*net.UDPConn); ok {
		_ = uc.SetReadBuffer(socketBufSize)
		_ = uc.SetWriteBuffer(socketBufSize)
	}
	defer localConn.Close()

	_, localPort, _ := net.SplitHostPort(listenAddr)
	if localPort == "" {
		localPort = "9000"
	}

	tp := &TurnParams{
		WrapKey:  wrapKey,
		ObfsMode: normalizeObfsMode(obfsMode),
		NoDTLS:   noDTLS,
		RawMode:  activeConnMode == "rawtun",
	}

	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")
	log.Printf("[КЛИЕНТ] Режим БС Авто: НАПРЯМУЮ (без звонков/TURN, проба %d мс)", probe.RTTMs)
	log.Printf("[КЛИЕНТ] Слушаю: %s | Пир: %s", listenAddr, maskPeerAddr(peerAddrRaw))
	log.Printf("[КЛИЕНТ] Режим: %s | WRAP: ON (RTP AEAD)", activeConnMode)
	log.Printf("[КЛИЕНТ] Device ID: %s", maskDeviceID(deviceID))
	log.Println("[КЛИЕНТ] ═══════════════════════════════════════")

	directRunCtx, directRunCancel := context.WithCancel(ctx)
	defer directRunCancel()

	stats := NewStats()
	shutdownCh := make(chan struct{})
	go func() {
		<-directRunCtx.Done()
		close(shutdownCh)
	}()
	go stats.RunLoop(shutdownCh)

	var disp *Dispatcher
	if activeConnMode == "rawtun" {
		disp = NewDispatcherPendingTUN(directRunCtx, stats)
	} else {
		disp = NewDispatcher(directRunCtx, localConn, stats)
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
				fmt.Println("╚════════════════════════════════════════╝")

				if tunFdSock == "" {
					log.Println("[RAW] Ошибка: -tun-fd-sock не указан")
					return
				}
				log.Println("[RAW] Ожидание TUN fd от Android...")
				var tunFile *os.File
				var fdErr error
				attempt := 0
				for {
					attempt++
					tunFile, fdErr = recvTunFD(directRunCtx, tunFdSock)
					if fdErr == nil {
						break
					}
					if directRunCtx.Err() != nil {
						return
					}
					select {
					case <-directRunCtx.Done():
						return
					case <-time.After(200 * time.Millisecond):
					}
				}
				disp.AttachTUN(tunFile)
				log.Println("[RAW] TUN подключён, трафик пошёл напрямую")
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
				dev, tnet, err := startUserspaceWireGuard(finalConf)
				if err != nil {
					log.Printf("[SOCKS] Ошибка userspace WG: %v", err)
					return
				}
				defer dev.Close()
				if err := runSocks5Server(directRunCtx, socksAddr, tnet, socksAuth, socksUser, socksPass); err != nil {
					log.Printf("[SOCKS] Сервер остановлен: %v", err)
				}
				return
			}

			if activeConnMode == "wintun" {
				if err := runWintunTunnel(directRunCtx, finalConf, wintunOpts); err != nil {
					log.Printf("[WINTUN] Настройка системного туннеля не удалась: %v", err)
					fmt.Printf("TUNNEL_SETUP_FAILED|%s\n", sanitizeEngineMessage(err.Error()))
					wintunSetupErr.Store(true)
					directRunCancel()
				}
				return
			}

			if shouldPrintWireGuardFrame(activeConnMode) {
				fmt.Println()
				fmt.Println("╔══════════════ WireGuard Конфиг ══════════════╗")
				for _, line := range strings.Split(finalConf, "\n") {
					fmt.Printf("║ %-44s ║\n", line)
				}
				fmt.Println("╚══════════════════════════════════════════════╝")
			}
		case <-directRunCtx.Done():
		}
	}()

	outcome := runDirectWorkers(
		directRunCtx, tp, peer, disp, localPort,
		configCh, pauseFlag, deviceID, connPassword, stats, numWorkers, allowFallback,
	)

	directRunCancel()
	close(configCh)
	<-configDone
	if wintunSetupErr.Load() {
		outcome.WintunSetupFailed = true
	}
	return outcome
}
