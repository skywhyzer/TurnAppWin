package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cbeuw/connutil"
	"github.com/pion/dtls/v3"
	"github.com/pion/dtls/v3/pkg/crypto/selfsign"
	"github.com/pion/logging"
)

const (
	workerSendBuf      = 128
	sessionReadTimeout = 30 * time.Minute // Increased from 60s to 30min
	readBufSize        = 1600
	socketBufSize      = 625 * 1024
	keepaliveByte      = 0xFF // keepalive marker (DTLS-level или прямой obfs-кадр)
	// keepaliveInterval и режим экрана — в liveness.go.
	// keepaliveMinSize/keepaliveMaxSize: keepalive-пакет теперь не
	// фиксированного размера (было 1 байт постоянно) — случайная длина
	// 25-44 байта имитирует "тишину" OPUS в реальном звонке; постоянный
	// размер через равные интервалы — легко узнаваемый паттерн для DPI.
	keepaliveMinSize = 25
	keepaliveMaxSize = 20 // диапазон добавки к keepaliveMinSize (rand.Intn(20))
)

// obfsDirectConn — net.Conn поверх TURN relay БЕЗ DTLS.
//
// RTP-obfs (ChaCha20-Poly1305/AES-GCM AEAD, obfs.go) уже даёт полноценное
// шифрование+аутентификацию каждого пакета. DTLS поверх него был чистым
// оверхедом: self-signed сертификат с InsecureSkipVerify не добавлял
// реальной защиты, зато удваивал AEAD-обработку на пакет и требовал
// отдельного хендшейка (см. handshakeSem) на каждую из 9 воркер-сессий.
// Используется только когда tp.NoDTLS=true И useWrap=true (иначе тут вообще
// нет шифрования — тогда обязателен DTLS, см. ветку ниже).
type obfsDirectConn struct {
	relay      net.PacketConn
	peer       net.Addr
	wrapKey    []byte
	cfg        *ObfsConfig
	writeState *ObfsState
	replay     replayWindow
	// readBuf/writeBuf/nonce — переиспользуемые буферы: Read/Write вызываются
	// по одной горутине на соединение, поэтому hot path не аллоцирует.
	readBuf  []byte
	writeBuf []byte
	nonce    [12]byte
}

func (c *obfsDirectConn) Read(b []byte) (int, error) {
	wireLen := len(b) + 80 // RTP-заголовок(12) + AEAD tag + padding
	if cap(c.readBuf) < wireLen {
		c.readBuf = make([]byte, wireLen)
	}
	wire := c.readBuf[:wireLen]
	for {
		n, _, err := c.relay.ReadFrom(wire)
		if err != nil {
			return 0, err
		}
		if !obfsIsRTPPacket(wire[:n]) {
			continue
		}
		m, unwrapErr := obfsUnwrapPacket(c.wrapKey, wire[:n], b, &c.nonce)
		if unwrapErr != nil {
			continue
		}
		if !c.replay.accept(wire[:n]) {
			continue
		}
		if isDiagReplyPayload(b[:m]) {
			continue
		}
		return m, nil
	}
}

func (c *obfsDirectConn) Write(b []byte) (int, error) {
	wrapped, err := obfsWrapPacket(c.writeBuf[:0], b, c.cfg, c.writeState)
	if err != nil {
		return 0, err
	}
	c.writeBuf = wrapped[:0]
	if _, err := c.relay.WriteTo(wrapped, c.peer); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *obfsDirectConn) Close() error                       { return nil }
func (c *obfsDirectConn) LocalAddr() net.Addr                { return c.relay.LocalAddr() }
func (c *obfsDirectConn) RemoteAddr() net.Addr               { return c.peer }
func (c *obfsDirectConn) SetDeadline(t time.Time) error      { return c.relay.SetDeadline(t) }
func (c *obfsDirectConn) SetReadDeadline(t time.Time) error  { return c.relay.SetReadDeadline(t) }
func (c *obfsDirectConn) SetWriteDeadline(t time.Time) error { return c.relay.SetWriteDeadline(t) }

// handshakeSem ограничивает одновременные DTLS-рукопожатия. Было 3: на
// 18+ потоках рукопожатия шли тройками, а одно зависшее держало слот до
// таймаута. Рукопожатие — несколько пакетов через VK и одна ECDSA-подпись,
// так что 16 параллельно не нагружают даже слабый телефон.
var handshakeSem = make(chan struct{}, 16)

// dtlsHandshakeTimeout — сколько ждать рукопожатие. Через VK оно занимает
// доли секунды; если за 8 с (с повтором полётов каждые 0,5 с — 16 повторов)
// не прошло — релей/поток потерян, лучше быстро переподключиться. Было 20 с.
const dtlsHandshakeTimeout = 8 * time.Second

// dtlsFlightInterval — как часто DTLS повторяет потерянный полёт
// (по умолчанию в pion 1 с).
const dtlsFlightInterval = 500 * time.Millisecond

// nextBindingInterval возвращает случайную паузу 8..14 с для STUN Binding
// keepalive к TURN-серверу вместо строгого тикера 10.0 с, чтобы 9 воркеров
// не посылали STUN-запросы синхронным метрономом.
func nextBindingInterval() time.Duration {
	return 8*time.Second + time.Duration(rand.Intn(6000))*time.Millisecond
}

// NullLoggerFactory подавляет логи pion
type NullLoggerFactory struct{}

func (n *NullLoggerFactory) NewLogger(_ string) logging.LeveledLogger { return &NullLogger{} }

type NullLogger struct{}

func (n *NullLogger) Trace(_ string)                    {}
func (n *NullLogger) Tracef(_ string, _ ...interface{}) {}
func (n *NullLogger) Debug(_ string)                    {}
func (n *NullLogger) Debugf(_ string, _ ...interface{}) {}
func (n *NullLogger) Info(_ string)                     {}
func (n *NullLogger) Infof(_ string, _ ...interface{})  {}
func (n *NullLogger) Warn(_ string)                     {}
func (n *NullLogger) Warnf(_ string, _ ...interface{})  {}
func (n *NullLogger) Error(_ string)                    {}
func (n *NullLogger) Errorf(_ string, _ ...interface{}) {}

type sessionAttempt struct {
	target     turnTarget
	alloc      *turnAllocation
	directConn net.PacketConn
	activeConn net.Conn
	pipeA      io.Closer
	pipeB      io.Closer
	sessCtx    context.Context
	sessCancel context.CancelFunc
	stopRelay  func() bool
	relayWg    sync.WaitGroup
	sessionWg  sync.WaitGroup
	closeOnce  sync.Once
}

func (a *sessionAttempt) close() {
	if a == nil {
		return
	}
	a.closeOnce.Do(func() {
		if a.sessCancel != nil {
			a.sessCancel()
		}
		if a.stopRelay != nil {
			a.stopRelay()
		}
		if a.activeConn != nil {
			_ = a.activeConn.Close()
		}
		if a.pipeA != nil {
			_ = a.pipeA.Close()
		}
		if a.pipeB != nil {
			_ = a.pipeB.Close()
		}
		if a.alloc != nil {
			a.alloc.close()
		}
		if a.directConn != nil {
			_ = a.directConn.Close()
		}
		a.relayWg.Wait()
		a.sessionWg.Wait()
	})
}

func openSessionAttempt(
	parentCtx context.Context,
	setupCtx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	target turnTarget,
	creds *Credentials,
	sessionID int,
	allocateGate <-chan time.Time,
	health *turnHealth,
) (*sessionAttempt, func() bool, error) {
	alloc, usedTarget, err := openTURNWithFallback(setupCtx, target, creds, peer, allocateGate, health)
	if err != nil {
		if isAuthError(err) {
			handleAuthError(creds.CacheStreamID)
		}
		if isQuotaError(err) {
			return nil, nil, fmt.Errorf("TURN квота: %w", err)
		}
		return nil, nil, err
	}

	sessCtx, sessCancel := context.WithCancel(parentCtx)
	att := &sessionAttempt{
		target:     usedTarget,
		alloc:      alloc,
		sessCtx:    sessCtx,
		sessCancel: sessCancel,
	}
	stopSetup := context.AfterFunc(setupCtx, func() {
		sessCancel()
	})

	relay := alloc.relay
	tc := alloc.client
	log.Printf("[СЕССИЯ #%d] TURN %s (%s)", sessionID, strings.ToUpper(usedTarget.Transport), usedTarget.Addr)

	// Reset error count on successful allocation
	getStreamCache(creds.CacheStreamID).errorCount.Store(0)

	log.Printf("[СЕССИЯ #%d] Relay: %s", sessionID, relay.LocalAddr())

	// Keepalive goroutine (TURN binding request with jitter 8..14s)
	if tc != nil {
		att.sessionWg.Add(1)
		go func() {
			defer att.sessionWg.Done()
			t := time.NewTicker(nextBindingInterval())
			defer t.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-t.C:
					tc.SendBindingRequest()
					t.Reset(nextBindingInterval())
				}
			}
		}()
	}

	return attachPacketConnToAttempt(att, stopSetup, relay, tp, peer, sessionID)
}

func attachPacketConnToAttempt(
	att *sessionAttempt,
	stopSetup func() bool,
	relay net.PacketConn,
	tp *TurnParams,
	peer *net.UDPAddr,
	sessionID int,
) (*sessionAttempt, func() bool, error) {
	sessCtx := att.sessCtx
	sessCancel := att.sessCancel

	useWrap := len(tp.WrapKey) == wrapKeyLen
	sessionPeer := peer
	var stealthCap peerStealthCap
	if useWrap {
		var probePort int
		stealthCap, probePort = detectPeerStealthCap(sessCtx, relay, peer, tp.WrapKey, tp.ObfsMode)
		sessionPeer = pickStealthPeer(peer, stealthCap, probePort)
	}

	if useWrap && (tp.NoDTLS || tp.RawMode) {
		// ─── Прямой режим: RTP-obfs AEAD прямо поверх TURN relay, без DTLS ───
		obfsCfg, obfsErr := NewObfsConfig(tp.ObfsMode)
		if obfsErr != nil {
			stopSetup()
			att.close()
			return nil, nil, fmt.Errorf("RTP-obfs config: %w", obfsErr)
		}
		obfsCfg.UseExt = stealthCap.useExt
		obfsWriteState, obfsErr := NewObfsState(tp.WrapKey)
		if obfsErr != nil {
			stopSetup()
			att.close()
			return nil, nil, fmt.Errorf("RTP-obfs state: %w", obfsErr)
		}
		att.activeConn = &obfsDirectConn{
			relay:      relay,
			peer:       sessionPeer,
			wrapKey:    tp.WrapKey,
			cfg:        obfsCfg,
			writeState: obfsWriteState,
		}
		log.Printf("[ВОРКЕР #%d] [ПРЯМОЙ] Без DTLS, RTP-obfs AEAD ✓ (ext=%v, port=%d)", sessionID, obfsCfg.UseExt, sessionPeer.Port)
		return att, stopSetup, nil
	}

	// ─── Классический режим: DTLS поверх RTP-obfs (обратная совместимость) ───
	pipeA, pipeB := connutil.AsyncPacketPipe()
	att.pipeA = pipeA
	att.pipeB = pipeB

	var dtlsObfsCfg *ObfsConfig
	var obfsWriteState *ObfsState
	var err error
	if useWrap {
		dtlsObfsCfg, err = NewObfsConfig(tp.ObfsMode)
		if err != nil {
			stopSetup()
			att.close()
			return nil, nil, fmt.Errorf("RTP-obfs config: %w", err)
		}
		dtlsObfsCfg.UseExt = stealthCap.useExt
		obfsWriteState, err = NewObfsState(tp.WrapKey)
		if err != nil {
			stopSetup()
			att.close()
			return nil, nil, fmt.Errorf("RTP-obfs state: %w", err)
		}
	}

	var firstWrapUp uint32
	var firstWrapDown uint32
	att.relayWg.Add(2)
	att.stopRelay = context.AfterFunc(sessCtx, func() {
		_ = relay.SetDeadline(time.Now())
		_ = pipeA.SetDeadline(time.Now())
	})

	// relay → pipeA (UNWRAP: strip RTP header + decrypt)
	go func() {
		defer att.relayWg.Done()
		defer sessCancel()
		// Max incoming: RTP header (12/24) + AEAD tag (16) + padding.
		readBufLen := readBufSize + 80
		buf := make([]byte, readBufLen)
		plain := make([]byte, readBufSize)
		var replay replayWindow
		var unwrapNonce [12]byte
		for {
			n, _, readErr := relay.ReadFrom(buf)
			if readErr != nil {
				return
			}
			payload := buf[:n]
			if useWrap {
				if !obfsIsRTPPacket(payload) {
					log.Printf("[СЕССИЯ #%d] OBFS unwrap: unexpected packet (n=%d)", sessionID, n)
					continue
				}
				m, wrapErr := obfsUnwrapPacket(tp.WrapKey, payload, plain, &unwrapNonce)
				if wrapErr != nil {
					log.Printf("[СЕССИЯ #%d] OBFS unwrap: %v (n=%d)", sessionID, wrapErr, n)
					continue
				}
				if !replay.accept(payload) {
					continue
				}
				if isDiagReplyPayload(plain[:m]) {
					continue
				}
				payload = plain[:m]
			}
			if atomic.CompareAndSwapUint32(&firstWrapUp, 0, 1) {
				log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно расшифрован/получен ПЕРВЫЙ пакет от TURN Relay (%d байт)", sessionID, len(payload))
			}
			if _, writeErr := pipeA.WriteTo(payload, sessionPeer); writeErr != nil {
				return
			}
		}
	}()

	// pipeA → relay (WRAP: add RTP header + encrypt)
	go func() {
		defer att.relayWg.Done()
		defer sessCancel()
		b := make([]byte, readBufSize)
		wrapBuf := make([]byte, readBufSize+160)
		for {
			n, _, readErr := pipeA.ReadFrom(b)
			if readErr != nil {
				return
			}
			out := b[:n]
			if useWrap {
				if dtlsObfsCfg != nil && obfsWriteState != nil {
					wrapped, wrapErr := obfsWrapPacket(wrapBuf[:0], out, dtlsObfsCfg, obfsWriteState)
					if wrapErr != nil {
						log.Printf("[СЕССИЯ #%d] OBFS wrap: %v", sessionID, wrapErr)
						return
					}
					wrapBuf = wrapped[:0]
					out = wrapped
				}
			}
			if atomic.CompareAndSwapUint32(&firstWrapDown, 0, 1) {
				log.Printf("[СЕССИЯ #%d] [ДЕБАГ] Успешно зашифрован/отправлен ПЕРВЫЙ пакет на TURN Relay (%d байт)", sessionID, len(out))
			}
			if _, writeErr := relay.WriteTo(out, sessionPeer); writeErr != nil {
				return
			}
		}
	}()

	// DTLS с поддержкой Connection ID (без SNI)
	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		stopSetup()
		att.close()
		return nil, nil, fmt.Errorf("генерация сертификата: %w", err)
	}

	// Acquire handshake semaphore
	select {
	case handshakeSem <- struct{}{}:
	case <-sessCtx.Done():
		stopSetup()
		att.close()
		return nil, nil, sessCtx.Err()
	}

	dtlsCfg := &dtls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true,
		ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
		CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		MTU:                   1100,
		FlightInterval:        dtlsFlightInterval,
		// No ServerName (SNI) — less detectable by DPI
	}

	dtlsConn, err := dtls.Client(pipeB, sessionPeer, dtlsCfg)
	if err != nil {
		<-handshakeSem
		stopSetup()
		att.close()
		return nil, nil, fmt.Errorf("DTLS клиент: %w", err)
	}

	hctx, hcancel := context.WithTimeout(sessCtx, dtlsHandshakeTimeout)
	log.Printf("[ВОРКЕР #%d] [DTLS] Рукопожатие (Handshake)...", sessionID)
	err = dtlsConn.HandshakeContext(hctx)
	hcancel()
	<-handshakeSem // RELEASE SEMAPHORE IMMEDIATELY AFTER HANDSHAKE

	if err != nil {
		_ = dtlsConn.Close()
		stopSetup()
		att.close()
		if useWrap {
			errStr := strings.ToLower(err.Error())
			if strings.Contains(errStr, "deadline") || strings.Contains(errStr, "timeout") {
				return nil, nil, fmt.Errorf("WRAP_AUTH_TIMEOUT: DTLS timeout, пароль/WRAP не подтверждён")
			}
		}
		return nil, nil, fmt.Errorf("DTLS хендшейк: %w", err)
	}
	log.Printf("[ВОРКЕР #%d] [DTLS] Соединение установлено ✓", sessionID)
	att.activeConn = dtlsConn
	return att, stopSetup, nil
}

func requestSessionConfig(
	setupCtx context.Context,
	conn net.Conn,
	rawMode bool,
	localPort, deviceID, password string,
) (conf string, deliveredVal bool, err error) {
	stopRead := context.AfterFunc(setupCtx, func() {
		_ = conn.SetReadDeadline(time.Now())
	})
	defer stopRead()

	if rawMode {
		ip, dnsCSV, mtu, confErr := RequestRawConfig(conn, deviceID, password)
		if confErr != nil {
			return "", false, confErr
		}
		if ip == "" {
			return "", false, nil
		}
		return fmt.Sprintf("RAWCONF:%s|%s|%d", ip, dnsCSV, mtu), true, nil
	}
	c, confErr := RequestConfig(conn, localPort, deviceID, password)
	if confErr != nil {
		return "", false, confErr
	}
	if c == "" {
		return "", false, nil
	}
	return c, true, nil
}

// configClaimGate координирует запрос GETCONF между воркерами группы.
// Воркер захватывает право запросить конфиг только ПОСЛЕ успешного
// TURN Allocate + DTLS Handshake, чтобы один зависший на мёртвом релее
// воркер не блокировал старт туннеля для остальных уже готовых воркеров.
type configClaimGate struct {
	sent     atomic.Int32
	inFlight atomic.Int32
}

func (g *configClaimGate) tryClaim() bool {
	if g == nil || g.sent.Load() != 0 {
		return false
	}
	return g.inFlight.CompareAndSwap(0, 1)
}

func (g *configClaimGate) finish(delivered bool) {
	if g == nil {
		return
	}
	if delivered {
		g.sent.Store(1)
	} else {
		g.inFlight.Store(0)
	}
}

func (g *configClaimGate) isSent() bool {
	return g != nil && g.sent.Load() != 0
}

func RunSession(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	sessionID, attempt int,
	health *turnHealth,
	creds *Credentials,
	deviceID, password string,
	stats *Stats,
	allocateGate <-chan time.Time,
) (bool, error) {
	return runSessionWithClaim(
		ctx, tp, peer, d, localPort,
		getConfig, nil, configCh,
		sessionID, attempt, health, creds,
		deviceID, password, stats, allocateGate,
	)
}

func runSessionWithClaim(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configGate *configClaimGate,
	configCh chan<- string,
	sessionID, attempt int,
	health *turnHealth,
	creds *Credentials,
	deviceID, password string,
	stats *Stats,
	allocateGate <-chan time.Time,
) (bool, error) {
	if tp == nil {
		tp = &TurnParams{}
	}
	sessionAttemptStart := time.Now()
	configDelivered := false

	target, err := selectTurnTarget(tp, creds.TurnURLs, sessionID, attempt, health)
	if err != nil {
		return false, err
	}

	att, stopSetup, err := openSessionAttempt(ctx, ctx, tp, peer, target, creds, sessionID, allocateGate, health)
	if err != nil {
		return false, err
	}
	defer func() {
		if att != nil {
			att.close()
		}
	}()

	// Захватываем право на GETCONF только после того, как TURN + DTLS реально
	// поднялись — первый готовый воркер сразу получает конфиг без ожидания
	// таймаута у других воркеров.
	doGetConfig := false
	if configCh != nil {
		if configGate != nil {
			if getConfig {
				doGetConfig = configGate.tryClaim()
			}
		} else {
			doGetConfig = getConfig
		}
	}

	claimReleased := false
	releaseClaim := func(delivered bool) {
		if claimReleased {
			return
		}
		claimReleased = true
		if doGetConfig && configGate != nil {
			configGate.finish(delivered)
		}
	}
	if doGetConfig && configGate != nil {
		defer releaseClaim(false)
	}

	// Запрос конфига (с максимумом 1 локальным переходом на следующий data-alive relay при сбое GETCONF).
	localFailoverDone := false

	if doGetConfig && configCh != nil {
		setupCancel := func() {}
		setupCtx := ctx
		for {
			conf, hasValue, confErr := requestSessionConfig(setupCtx, att.activeConn, tp.RawMode, localPort, deviceID, password)
			if stopSetup != nil {
				stopSetup()
			}
			setupCancel()

			if confErr == nil {
				if hasValue {
					select {
					case configCh <- conf:
						configDelivered = true
						if tp.RawMode {
							log.Printf("[ВОРКЕР #%d] RAW-конфиг получен", sessionID)
						} else {
							log.Printf("[ВОРКЕР #%d] Конфиг получен", sessionID)
						}
					default:
						configDelivered = true
						if tp.RawMode {
							log.Printf("[ВОРКЕР #%d] RAW-конфиг уже был доставлен другим воркером", sessionID)
						} else {
							log.Printf("[ВОРКЕР #%d] Конфиг уже был доставлен другим воркером", sessionID)
						}
					}
				} else if tp.RawMode {
					log.Printf("[ВОРКЕР #%d] Сервер ещё не назначил raw IP, повторим позже", sessionID)
				} else {
					log.Printf("[ВОРКЕР #%d] Сервер ещё не выдал WireGuard-конфиг, повторим позже", sessionID)
				}
				break
			}

			errStr := confErr.Error()
			if strings.Contains(errStr, "FATAL_AUTH") {
				return false, confErr
			}
			if ctx.Err() == nil && !isAuthError(confErr) && !isQuotaError(confErr) {
				health.markDataFailed(att.target, confErr)
			}

			canFailover := !localFailoverDone &&
				ctx.Err() == nil &&
				!isAuthError(confErr) &&
				!isQuotaError(confErr) &&
				time.Since(sessionAttemptStart) < 18*time.Second

			formatConfErr := func(e error) error {
				if tp.RawMode {
					return fmt.Errorf("RAW-конфиг: %w", e)
				}
				return fmt.Errorf("конфиг: %w", e)
			}

			if !canFailover {
				return false, formatConfErr(confErr)
			}

			localFailoverDone = true
			failedTarget := att.target
			att.close()
			att = nil

			cands, candErr := buildTurnCandidates(tp, creds.TurnURLs, sessionID, attempt, health)
			var nextTarget turnTarget
			foundNext := false
			if candErr == nil {
				for _, c := range cands {
					if c != failedTarget && (health == nil || !health.isDataCooling(c)) {
						nextTarget = c
						foundNext = true
						break
					}
				}
			}
			if !foundNext {
				alt := failedTarget
				alt.Transport = otherTransport(failedTarget.Transport)
				if health == nil || !health.isDataCooling(alt) {
					nextTarget = alt
					foundNext = true
				}
			}
			if !foundNext {
				return false, formatConfErr(confErr)
			}

			remaining := 28*time.Second - time.Since(sessionAttemptStart)
			if remaining <= 0 {
				return false, formatConfErr(confErr)
			}

			log.Printf("[СЕССИЯ #%d] Локальный переход после сбоя %s (%s): %v → %s (%s)",
				sessionID, failedTarget.Addr, strings.ToUpper(failedTarget.Transport), confErr,
				nextTarget.Addr, strings.ToUpper(nextTarget.Transport))

			setupCtx, setupCancel = context.WithTimeout(ctx, remaining)
			var nextErr error
			att, stopSetup, nextErr = openSessionAttempt(ctx, setupCtx, tp, peer, nextTarget, creds, sessionID, allocateGate, health)
			if nextErr != nil {
				setupCancel()
				return false, nextErr
			}
		}
		releaseClaim(configDelivered)
	} else if stopSetup != nil {
		stopSetup()
	}

	return runActiveSession(ctx, att, tp, d, doGetConfig && configCh != nil, configDelivered, sessionID, health, deviceID, password, stats)
}

func runActiveSession(
	ctx context.Context,
	att *sessionAttempt,
	tp *TurnParams,
	d *Dispatcher,
	configRequested bool,
	configDelivered bool,
	sessionID int,
	health *turnHealth,
	deviceID, password string,
	stats *Stats,
) (bool, error) {
	var firstWireWrite uint32
	var firstWireRead uint32
	var authPayload []byte
	var authRxBaseline int64

	finalTarget := att.target
	activeConn := att.activeConn
	sessCtx := att.sessCtx
	sessCancel := att.sessCancel

	var markDataOKOnce sync.Once
	confirmDataOK := func() {
		markDataOKOnce.Do(func() {
			if health != nil {
				health.markDataOK(finalTarget)
			}
		})
	}
	if configDelivered {
		confirmDataOK()
	}

	stats.ActiveConnections.Add(1)
	defer stats.ActiveConnections.Add(-1)

	// Liveness создаётся ДО AUTH-ретрансмита: auth-ретрансмит должен
	// видеть любой входящий байт (READY, данные, 0xFF-понг) с самого начала.
	liveness := newSessionLiveness(time.Now())

	if !configRequested {
		authPayload = BuildAuth(deviceID, password)
		if _, authErr := activeConn.Write(authPayload); authErr != nil {
			log.Printf("[ВОРКЕР #%d] Ошибка авторизации: %v", sessionID, authErr)
		}
		authRxBaseline = liveness.lastRx.Load()
	}

	log.Printf("[ВОРКЕР #%d] [READY] Туннель готов к работе ✓", sessionID)

	// Регистрация в диспетчере
	slot := &WorkerSlot{
		ID:     sessionID,
		SendCh: make(chan pktBuf, workerSendBuf),
		PrioCh: make(chan pktBuf, prioBuf),
	}
	d.Register(slot)
	defer d.Unregister(slot)

	// Proxy activeConn ↔ Dispatcher
	var proxyWg sync.WaitGroup
	proxyWg.Add(3) // keepalive + writer + reader
	if authPayload != nil {
		proxyWg.Add(1) // AUTH-ретрансмит при тишине
	}
	sessionErrCh := make(chan error, 1)

	stopConn := context.AfterFunc(sessCtx, func() {
		if tp.RawMode {
			// В RawMode не сбрасываем write-дедлайн: единственная writer-горутина
			// сама отправит DISCONNECT_RAW: перед выходом.
			_ = activeConn.SetReadDeadline(time.Now())
		} else {
			_ = activeConn.SetDeadline(time.Now())
		}
	})
	defer stopConn()

	// Keepalive: prevents TURN allocation timeout and idle disconnect.
	// Пакет не пишется напрямую в activeConn (это была бы вторая горутина,
	// конкурирующая за conn с основным Writer'ом ниже) — кладётся в
	// slot.PrioCh неблокирующе, тем же путём, что и мелкие ACK-пакеты, и
	// уходит через единственную writer-горутину.
	go func() {
		defer proxyWg.Done()
		t := time.NewTicker(livenessTick)
		defer t.Stop()

		didBytes := make([]byte, 16)
		copy(didBytes, deviceID)
		planner := newLivenessPlannerWithJitter(liveness, time.Now(), keepaliveIntervalWithJitter)

		for {
			select {
			case <-sessCtx.Done():
				return
			case now := <-t.C:
				st := planner.step(now, lowPowerMode.Load())
				if st.dead {
					deadErr := fmt.Errorf("поток не отвечает %d с", int(st.silent.Seconds()))
					log.Printf("[ВОРКЕР #%d] Сервер не отвечает %d с — поток мёртв, переподключаем", sessionID, int(st.silent.Seconds()))
					if health != nil {
						health.markDataFailed(finalTarget, deadErr)
					}
					select {
					case sessionErrCh <- deadErr:
					default:
					}
					sessCancel()
					return
				}
				if !st.sendKeepalive {
					continue
				}
				size := keepaliveMinSize + rand.Intn(keepaliveMaxSize)
				pkt := getPktBuf(size)
				pkt.buf[0] = keepaliveByte
				copy(pkt.buf[1:17], didBytes)
				for i := 17; i < size; i++ {
					pkt.buf[i] = keepaliveByte
				}
				select {
				case slot.PrioCh <- pkt:
				default:
					putPktBuf(pkt)
				}
			}
		}
	}()

	// Writer: dispatcher → activeConn. PrioCh (мелкие пакеты/ACK) всегда
	// проверяется первым, минуя SendCh с обычными данными — иначе ACK может
	// простоять в очереди за большим chunk'ом данных.
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		defer func() {
			if tp.RawMode && ctx.Err() != nil {
				// Единая точка записи в activeConn гарантирует отправку DISCONNECT_RAW:
				// без гонки с обычным Writer и до закрытия соединения.
				_ = activeConn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
				_, _ = activeConn.Write([]byte("DISCONNECT_RAW:" + deviceID))
			}
			for {
				select {
				case p := <-slot.PrioCh:
					putPktBuf(p)
				default:
					goto drainSend
				}
			}
		drainSend:
			for {
				select {
				case p := <-slot.SendCh:
					putPktBuf(p)
				default:
					return
				}
			}
		}()
		for {
			var pkt pktBuf
			var ok bool
			select {
			case pkt, ok = <-slot.PrioCh:
			default:
				select {
				case <-sessCtx.Done():
					return
				case pkt, ok = <-slot.PrioCh:
				case pkt, ok = <-slot.SendCh:
				}
			}
			if !ok {
				return
			}
			// 3с, не sessionReadTimeout (30 мин). Запись пишет в
			// UDP-сокет к TURN relay, а не читает долгоживущее соединение;
			// 30-минутный дедлайн означал, что зависшая запись (переполненный
			// сокет-буфер ОС, плохая сеть) держала бы Writer колом полчаса,
			// пока очередь SendCh/PrioCh этого воркера копится и/или дропается
			// диспетчером выше (см. readLoop в dispatcher.go).
			_ = activeConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if atomic.CompareAndSwapUint32(&firstWireWrite, 0, 1) {
				log.Printf("[ВОРКЕР #%d] [ДЕБАГ] Отправлен ПЕРВЫЙ пакет в соединение (%d байт)", sessionID, len(pkt.buf))
			}
			_, writeErr := activeConn.Write(pkt.buf)
			putPktBuf(pkt)
			if writeErr != nil {
				log.Printf("[ВОРКЕР #%d] Ошибка Writer: %v", sessionID, writeErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport writer: %w", writeErr):
				default:
				}
				return
			}
		}
	}()

	// Reader: activeConn → dispatcher
	go func() {
		defer proxyWg.Done()
		defer sessCancel()
		b := make([]byte, 2000)
		for {
			_ = activeConn.SetReadDeadline(time.Now().Add(sessionReadTimeout))
			n, readErr := activeConn.Read(b)
			if readErr != nil {
				if sessCtx.Err() != nil {
					return
				}
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				log.Printf("[ВОРКЕР #%d] Ошибка Reader: %v", sessionID, readErr)
				select {
				case sessionErrCh <- fmt.Errorf("transport reader: %w", readErr):
				default:
				}
				return
			}

			// Ответ сервера на keepalive — пульс для проверки живости.
			if n == 1 && b[0] == keepaliveByte {
				liveness.notePong(time.Now())
				confirmDataOK()
				continue
			}
			liveness.noteRx(time.Now())
			confirmDataOK()

			if atomic.CompareAndSwapUint32(&firstWireRead, 0, 1) {
				log.Printf("[ВОРКЕР #%d] [ДЕБАГ] Получен ПЕРВЫЙ пакет из соединения (%d байт)", sessionID, n)
			}

			pkt := getPktBuf(n)
			copy(pkt.buf, b[:n])
			select {
			case d.ReturnCh <- pkt:
			case <-sessCtx.Done():
				putPktBuf(pkt)
				return
			default:
				// ReturnCh полон — пакет дропается, но эта горутина не
				// блокируется. Раньше здесь не было default: если writeLoop
				// не успевал разгружать ReturnCh (например TUN.Write тормозит
				// на конкретном устройстве), Reader вставал колом на этом
				// select и переставал читать activeConn.Read() вообще — то
				// есть новые пакеты от сервера (включая реальные ответы на
				// пользовательский трафик) переставали вычитываться из
				// UDP-сокета ОС и терялись там, а не здесь. Один раз
				// заполнившийся канал убивал весь дальнейший приём для этого
				// воркера — select должен быть неблокирующим.
				putPktBuf(pkt)
			}
		}
	}()

	// AUTH-ретрансмит: только при ПОЛНОЙ тишине RX (ни данных, ни 0xFF-понга,
	// ни READY). Первый же входящий байт немедленно прекращает повторы —
	// последовательность AUTH: → READY на сервере не смещается. Отправка
	// идёт через единый Writer (PrioCh), отдельный ack не читается.
	if authPayload != nil {
		go func() {
			defer proxyWg.Done()
			plan := newAuthRetransmitPlan(time.Now())
			t := time.NewTicker(authRetransmitPoll)
			defer t.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case now := <-t.C:
					send, done := plan.step(now, liveness.lastRx.Load() > authRxBaseline)
					if done {
						return
					}
					if send {
						select {
						case slot.PrioCh <- pktBuf{buf: authPayload}:
						default:
						}
					}
				}
			}
		}()
	}

	proxyWg.Wait()
	sessCancel()
	// Закрываем TURN allocation ДО ожидания keepalive-горутины: её
	// SendBindingRequest на полумёртвом relay/conn блокируется до ~9.5 с и
	// затягивал STOP. sync.Once — в close() повторного закрытия нет.
	att.close()
	log.Printf("[СЕССИЯ #%d] Завершена", sessionID)
	select {
	case sessionErr := <-sessionErrCh:
		return configDelivered, sessionErr
	default:
	}
	return configDelivered, nil
}

type pingOptions struct {
	Idx              int
	Attempt          int
	Health           *turnHealth
	HandshakeTimeout time.Duration
	DeviceID         string
	Password         string
}

func RunPing(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
) (int64, error) {
	return RunPingWithOptions(ctx, tp, peer, creds, pingOptions{})
}

func RunPingWithOptions(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	creds *Credentials,
	opts pingOptions,
) (int64, error) {
	if tp == nil {
		tp = &TurnParams{}
	}
	startPing := time.Now()

	target, err := selectTurnTarget(tp, creds.TurnURLs, opts.Idx, opts.Attempt, opts.Health)
	if err != nil {
		return 0, err
	}

	alloc, usedTarget, err := openTURNWithFallback(ctx, target, creds, peer, nil, opts.Health)
	if err != nil {
		return 0, err
	}
	var allocCloseOnce sync.Once
	closeAlloc := func() { allocCloseOnce.Do(func() { alloc.close() }) }
	defer closeAlloc()
	relay := alloc.relay

	useWrap := len(tp.WrapKey) == wrapKeyLen
	if useWrap && (tp.RawMode || tp.NoDTLS) {
		obfsCfg, obfsErr := NewObfsConfig(tp.ObfsMode)
		if obfsErr != nil {
			return 0, fmt.Errorf("RTP-obfs config: %w", obfsErr)
		}
		obfsWriteState, obfsErr := NewObfsState(tp.WrapKey)
		if obfsErr != nil {
			return 0, fmt.Errorf("RTP-obfs state: %w", obfsErr)
		}

		probeWindow := 6 * time.Second
		if opts.HandshakeTimeout > 0 {
			probeWindow = opts.HandshakeTimeout
			if probeWindow > 8*time.Second {
				probeWindow = 8 * time.Second
			}
		}
		probeCtx, probeCancel := context.WithTimeout(ctx, probeWindow)
		defer probeCancel()

		nonce := newDiagNonce()
		passID := wrapKeyID(opts.Password)
		payload := buildDiagRequest(nonce, passID, opts.DeviceID, 0, 0)

		stopRead := context.AfterFunc(probeCtx, func() {
			_ = relay.SetReadDeadline(time.Now())
		})
		defer stopRead()

		replyCh := make(chan *diagReply, 1)
		var readWg sync.WaitGroup
		readWg.Add(1)
		go func() {
			defer readWg.Done()
			buf := make([]byte, readBufSize+80)
			plain := make([]byte, readBufSize)
			var replay replayWindow
			var unwrapNonce [12]byte
			for {
				n, _, readErr := relay.ReadFrom(buf)
				if readErr != nil {
					return
				}
				pkt := buf[:n]
				if !obfsIsRTPPacket(pkt) {
					continue
				}
				m, unwrapErr := obfsUnwrapPacket(tp.WrapKey, pkt, plain, &unwrapNonce)
				if unwrapErr != nil {
					continue
				}
				if !replay.accept(pkt) {
					continue
				}
				reply, ok := parseDiagReply(plain[:m])
				if !ok || reply.Nonce != nonce {
					continue
				}
				select {
				case replyCh <- reply:
				default:
				}
				return
			}
		}()

		retransmits := []time.Duration{
			0,
			700 * time.Millisecond,
			1700 * time.Millisecond,
			3200 * time.Millisecond,
			5000 * time.Millisecond,
		}
		wrapBuf := make([]byte, len(payload)+200)
		probeStart := time.Now()
		for i := 0; ; i++ {
			if i < len(retransmits) {
				if wait := time.Until(probeStart.Add(retransmits[i])); wait > 0 {
					select {
					case reply := <-replyCh:
						probeCancel()
						readWg.Wait()
						if v, bad := passwordVerdict(reply.Status, nil); bad {
							return 0, fmt.Errorf("FATAL_AUTH: %s", v.Title)
						}
						opts.Health.markDataOK(usedTarget)
						return time.Since(startPing).Milliseconds(), nil
					case <-time.After(wait):
					case <-probeCtx.Done():
						readWg.Wait()
						if ctx.Err() != nil {
							return 0, ctx.Err()
						}
						pingErr := fmt.Errorf("direct/raw ping timeout (%s)", usedTarget.Addr)
						opts.Health.markDataFailed(usedTarget, pingErr)
						return 0, pingErr
					}
				}
				if wrapped, werr := obfsWrapPacket(wrapBuf[:0], payload, obfsCfg, obfsWriteState); werr == nil {
					wrapBuf = wrapped[:0]
					_, _ = relay.WriteTo(wrapped, peer)
				}
				continue
			}
			select {
			case reply := <-replyCh:
				probeCancel()
				readWg.Wait()
				if v, bad := passwordVerdict(reply.Status, nil); bad {
					return 0, fmt.Errorf("FATAL_AUTH: %s", v.Title)
				}
				opts.Health.markDataOK(usedTarget)
				return time.Since(startPing).Milliseconds(), nil
			case <-probeCtx.Done():
				readWg.Wait()
				if ctx.Err() != nil {
					return 0, ctx.Err()
				}
				pingErr := fmt.Errorf("direct/raw ping timeout (%s)", usedTarget.Addr)
				opts.Health.markDataFailed(usedTarget, pingErr)
				return 0, pingErr
			}
		}
	}

	pipeA, pipeB := connutil.AsyncPacketPipe()
	sessCtx, sessCancel := context.WithCancel(ctx)
	var relayWg sync.WaitGroup
	stopRelay := context.AfterFunc(sessCtx, func() {
		_ = relay.SetDeadline(time.Now())
		_ = pipeA.SetDeadline(time.Now())
	})
	defer func() {
		sessCancel()
		stopRelay()
		_ = pipeA.Close()
		_ = pipeB.Close()
		closeAlloc()
		relayWg.Wait()
	}()

	var obfsCfg *ObfsConfig
	var obfsWriteState *ObfsState
	if useWrap {
		obfsCfg, err = NewObfsConfig(tp.ObfsMode)
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs config: %w", err)
		}
		obfsWriteState, err = NewObfsState(tp.WrapKey)
		if err != nil {
			return 0, fmt.Errorf("RTP-obfs state: %w", err)
		}
	}

	relayWg.Add(2)
	// relay → pipeA
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		buf := make([]byte, readBufSize+80)
		plain := make([]byte, readBufSize)
		var replay replayWindow
		var unwrapNonce [12]byte
		for {
			n, _, readErr := relay.ReadFrom(buf)
			if readErr != nil {
				return
			}
			payload := buf[:n]
			if useWrap {
				if !obfsIsRTPPacket(payload) {
					continue
				}
				m, unwrapErr := obfsUnwrapPacket(tp.WrapKey, payload, plain, &unwrapNonce)
				if unwrapErr != nil {
					continue
				}
				if !replay.accept(payload) {
					continue
				}
				if isDiagReplyPayload(plain[:m]) {
					continue
				}
				payload = plain[:m]
			}
			if _, writeErr := pipeA.WriteTo(payload, peer); writeErr != nil {
				return
			}
		}
	}()

	// pipeA → relay
	go func() {
		defer relayWg.Done()
		defer sessCancel()
		b := make([]byte, readBufSize)
		wrapBuf := make([]byte, readBufSize+160)
		for {
			n, _, readErr := pipeA.ReadFrom(b)
			if readErr != nil {
				return
			}
			out := b[:n]
			if useWrap {
				wrapped, wrapErr := obfsWrapPacket(wrapBuf[:0], out, obfsCfg, obfsWriteState)
				if wrapErr != nil {
					return
				}
				wrapBuf = wrapped[:0]
				out = wrapped
			}
			if _, writeErr := relay.WriteTo(out, peer); writeErr != nil {
				return
			}
		}
	}()

	cert, err := selfsign.GenerateSelfSigned()
	if err != nil {
		return 0, err
	}

	dtlsCfg := &dtls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true,
		ExtendedMasterSecret:  dtls.RequireExtendedMasterSecret,
		CipherSuites:          []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		ConnectionIDGenerator: dtls.OnlySendCIDGenerator(),
		MTU:                   1100,
		FlightInterval:        dtlsFlightInterval,
	}

	dtlsConn, err := dtls.Client(pipeB, peer, dtlsCfg)
	if err != nil {
		return 0, err
	}
	defer dtlsConn.Close()

	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = 15 * time.Second
	}
	hctx, hcancel := context.WithTimeout(sessCtx, handshakeTimeout)
	defer hcancel()

	if err = dtlsConn.HandshakeContext(hctx); err != nil {
		if ctx.Err() == nil && !isAuthError(err) && !isQuotaError(err) {
			opts.Health.markDataFailed(usedTarget, err)
		}
		return 0, err
	}

	opts.Health.markDataOK(usedTarget)
	rtt := time.Since(startPing).Milliseconds()
	// Handshake completes -> we have a successful round trip!
	return rtt, nil
}
