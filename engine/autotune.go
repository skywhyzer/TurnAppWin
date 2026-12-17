package main

// Одноразовый автоподбор рабочих параметров соединения (-auto-tune):
// проверяет транспорт до TURN (UDP / TCP), режим/порт сервера (Raw 56003,
// Direct 56002, DTLS 56000) и при необходимости маскировку (audio -> video),
// выводя машинные маркеры AUTOTUNE_STEP| и AUTOTUNE_DONE| для UI.

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	autoTuneStepPrefix = "AUTOTUNE_STEP|"
	autoTuneDonePrefix = "AUTOTUNE_DONE|"

	autoTuneModeRaw       = "rawtun"
	autoTuneModeVpnDirect = "vpn_direct"
	autoTuneModeVpnDtls   = "vpn_dtls"

	autoTuneProbeTimeout  = 3500 * time.Millisecond
	autoTuneRelayTimeout  = 8 * time.Second
	autoTunePingTimeout   = 6 * time.Second
	autoTuneSmallReqBytes = 200
	autoTuneLargeReqBytes = 1100
)

type autoTuneCandidate struct {
	Mode      string
	Transport string
	Obfs      string
}

type autoTuneResult struct {
	Candidate autoTuneCandidate
	OK        bool
	RTTMs     int64
	Detail    string
}

type autoTuneConfig struct {
	PeerHost string
	Ports    map[string]int
	TP       *TurnParams
	DiagKey  []byte
	Password string
	DeviceID string
	DNS      string
	CredsCfg remoteCredsConfig
	Hashes   []string
}

type autoTuneGroup struct {
	Transport  string
	Obfs       string
	Candidates []autoTuneCandidate
}

type autoTuneGroupProber func(ctx context.Context, creds *Credentials, group autoTuneGroup, total int, startIdx int) []autoTuneResult

var autoTuneProbeGroupFunc autoTuneGroupProber

func buildAutoTunePrimaryCandidates() []autoTuneCandidate {
	return []autoTuneCandidate{
		{Mode: autoTuneModeRaw, Transport: turnTransportUDP, Obfs: "audio"},
		{Mode: autoTuneModeVpnDirect, Transport: turnTransportUDP, Obfs: "audio"},
		{Mode: autoTuneModeVpnDtls, Transport: turnTransportUDP, Obfs: "audio"},
		{Mode: autoTuneModeRaw, Transport: turnTransportTCP, Obfs: "audio"},
		{Mode: autoTuneModeVpnDirect, Transport: turnTransportTCP, Obfs: "audio"},
		{Mode: autoTuneModeVpnDtls, Transport: turnTransportTCP, Obfs: "audio"},
	}
}

func buildAutoTuneVideoFallbackCandidates() []autoTuneCandidate {
	return []autoTuneCandidate{
		{Mode: autoTuneModeRaw, Transport: turnTransportUDP, Obfs: "video"},
		{Mode: autoTuneModeRaw, Transport: turnTransportTCP, Obfs: "video"},
		{Mode: autoTuneModeVpnDtls, Transport: turnTransportTCP, Obfs: "video"},
	}
}

func groupAutoTuneCandidates(candidates []autoTuneCandidate) []autoTuneGroup {
	var groups []autoTuneGroup
	for _, c := range candidates {
		if len(groups) > 0 {
			last := &groups[len(groups)-1]
			if last.Transport == c.Transport && last.Obfs == c.Obfs {
				last.Candidates = append(last.Candidates, c)
				continue
			}
		}
		groups = append(groups, autoTuneGroup{
			Transport:  c.Transport,
			Obfs:       c.Obfs,
			Candidates: []autoTuneCandidate{c},
		})
	}
	return groups
}

func formatAutoTuneStep(idx, total int, c autoTuneCandidate, status string, rttMs int64, detail string) string {
	cleanStatus := strings.ToLower(strings.TrimSpace(status))
	switch cleanStatus {
	case "testing", "ok", "fail":
	default:
		cleanStatus = "fail"
	}
	cleanDetail := sanitizeProbeErr(detail)
	if cleanDetail == "" {
		if cleanStatus == "ok" {
			cleanDetail = "OK"
		} else {
			cleanDetail = "нет ответа"
		}
	}
	return fmt.Sprintf(
		"%s%d|%d|%s|%s|%s|%s|%d|%s",
		autoTuneStepPrefix,
		idx,
		total,
		c.Mode,
		c.Transport,
		c.Obfs,
		cleanStatus,
		rttMs,
		cleanDetail,
	)
}

func formatAutoTuneDone(ok bool, best autoTuneResult, dns, summary string) string {
	state := "fail"
	mode := ""
	transport := ""
	obfs := ""
	var rttMs int64 = -1
	if ok {
		state = "ok"
		mode = best.Candidate.Mode
		transport = best.Candidate.Transport
		obfs = best.Candidate.Obfs
		rttMs = best.RTTMs
	}
	cleanDNS := sanitizeProbeErr(dns)
	cleanSummary := sanitizeProbeErr(summary)
	if cleanSummary == "" {
		if ok {
			cleanSummary = "Подобран рабочий режим"
		} else {
			cleanSummary = "Ни один режим не ответил"
		}
	}
	return fmt.Sprintf(
		"%s%s|%s|%s|%s|%d|%s|%s",
		autoTuneDonePrefix,
		state,
		mode,
		transport,
		obfs,
		rttMs,
		cleanDNS,
		cleanSummary,
	)
}

func autoTunePenalty(c autoTuneCandidate) int64 {
	var p int64
	switch c.Mode {
	case autoTuneModeRaw:
		p += 0
	case autoTuneModeVpnDirect:
		p += 10
	case autoTuneModeVpnDtls:
		p += 20
	default:
		p += 30
	}
	if strings.EqualFold(c.Transport, turnTransportTCP) {
		p += 15
	}
	if strings.EqualFold(c.Obfs, "video") {
		p += 25
	}
	return p
}

// pickBestAutoTuneResult выбирает лучший рабочий вариант с минимальной стоимостью:
// реальный RTT + небольшой приоритет Raw TUN / UDP / Audio при близких задержках.
func pickBestAutoTuneResult(results []autoTuneResult) (autoTuneResult, bool) {
	var best autoTuneResult
	found := false
	var bestScore int64
	for _, r := range results {
		if !r.OK {
			continue
		}
		rtt := r.RTTMs
		if rtt < 0 {
			rtt = 0
		}
		score := rtt + autoTunePenalty(r.Candidate)
		if !found || score < bestScore || (score == bestScore && r.RTTMs < best.RTTMs) {
			best = r
			bestScore = score
			found = true
		}
	}
	return best, found
}

func autoTunePortForMode(ports map[string]int, mode string) int {
	key := "dtls"
	def := 56000
	switch mode {
	case autoTuneModeRaw:
		key = "raw"
		def = 56003
	case autoTuneModeVpnDirect:
		key = "direct"
		def = 56002
	}
	if p := ports[key]; p > 0 {
		return p
	}
	return def
}

func resolveAutoTuneCreds(ctx context.Context, cfg autoTuneConfig) (*Credentials, error) {
	if cfg.CredsCfg.enabled() {
		var codes []string
		if cfg.CredsCfg.CachePath != "" {
			cachedCodes, cachedN, _, _, _ := loadRemoteCredsCache(cfg.CredsCfg.CachePath, time.Now())
			if cachedN > 0 {
				codes = cachedCodes
			}
		}
		if len(codes) == 0 {
			fetchedCodes, n, err := refreshRemoteCredsWithRetry(ctx, cfg.CredsCfg, 1, 0)
			if err == nil && n > 0 {
				codes = fetchedCodes
			} else if err != nil && credsAutonomousFallbackEnabled && isAutonomousFallbackAllowed(err) {
				fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout)
				fbCodes, fbN, _, fbErr := refreshAutonomousFallbackCreds(fbCtx, cfg.CredsCfg)
				fbCancel()
				if fbErr == nil && fbN > 0 {
					codes = fbCodes
				} else if fbErr != nil {
					err = fbErr
				}
			}
			if len(codes) == 0 && err != nil {
				return nil, err
			}
		}
		for _, code := range codes {
			u, p, urls, ok := getInjectedTurnCreds(code)
			if ok && len(urls) > 0 {
				return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: 997}, nil
			}
		}
		return nil, fmt.Errorf("нет пригодных TURN-кредов")
	}

	if len(cfg.Hashes) == 0 {
		if cfg.CredsCfg.CachePath != "" {
			if cachedCodes, cachedN, _, _, _ := loadRemoteCredsCache(cfg.CredsCfg.CachePath, time.Now()); cachedN > 0 {
				for _, code := range cachedCodes {
					if u, p, urls, ok := getInjectedTurnCreds(code); ok && len(urls) > 0 {
						return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: 997}, nil
					}
				}
			}
		}
		if credsAutonomousFallbackEnabled || getLocalAccountsConfig().enabled() {
			fbCtx, fbCancel := context.WithTimeout(ctx, vkTeamsFallbackTimeout+accountMintTimeout)
			fbCodes, fbN, _, fbErr := refreshLocalAutonomousCreds(fbCtx, cfg.CredsCfg)
			fbCancel()
			if fbErr != nil || fbN == 0 {
				if fbErr != nil {
					return nil, fbErr
				}
				return nil, fmt.Errorf("локальное получение кредов не удалось")
			}
			for _, code := range fbCodes {
				if u, p, urls, ok := getInjectedTurnCreds(code); ok && len(urls) > 0 {
					return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: 997}, nil
				}
			}
			return nil, fmt.Errorf("нет пригодных TURN-кредов")
		}
		return nil, fmt.Errorf("не заданы креды подписки или звонки")
	}
	var lastErr error
	for _, h := range cfg.Hashes {
		u, p, urls, err := GetCreds(ctx, h, 997)
		if err == nil && len(urls) > 0 {
			return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: 997}, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("не удалось получить TURN-креды")
	}
	return nil, lastErr
}

func runAutoTuneGroupReal(ctx context.Context, cfg autoTuneConfig, creds *Credentials, group autoTuneGroup, total int, startIdx int) []autoTuneResult {
	results := make([]autoTuneResult, 0, len(group.Candidates))

	peerIP := net.ParseIP(strings.TrimSpace(cfg.PeerHost))
	if peerIP == nil {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, strings.TrimSpace(cfg.PeerHost))
		if err != nil || len(addrs) == 0 {
			msg := "DNS сервера не разрешился"
			if err != nil {
				msg = sanitizeProbeErr(err.Error())
			}
			for i, c := range group.Candidates {
				fmt.Printf("%s\n", formatAutoTuneStep(startIdx+i, total, c, "fail", -1, msg))
				results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: msg})
			}
			return results
		}
		for _, a := range addrs {
			if a.IP.To4() != nil {
				peerIP = a.IP
				break
			}
		}
		if peerIP == nil {
			peerIP = addrs[0].IP
		}
	}

	tpCopy := *cfg.TP
	tpCopy.Transport = group.Transport
	tpCopy.ObfsMode = group.Obfs
	firstPort := autoTunePortForMode(cfg.Ports, group.Candidates[0].Mode)

	dCfg := &diagConfig{
		TP:       &tpCopy,
		Peer:     &net.UDPAddr{IP: peerIP, Port: firstPort},
		Listener: "dtls",
		Ports:    cfg.Ports,
		Password: cfg.Password,
		DiagKey:  cfg.DiagKey,
		DeviceID: cfg.DeviceID,
	}
	keys, err := dCfg.keys()
	if err != nil {
		msg := sanitizeProbeErr(err.Error())
		for i, c := range group.Candidates {
			fmt.Printf("%s\n", formatAutoTuneStep(startIdx+i, total, c, "fail", -1, msg))
			results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: msg})
		}
		return results
	}

	relayCtx, relayCancel := context.WithTimeout(ctx, autoTuneRelayTimeout)
	relay, err := dCfg.openRelay(relayCtx, creds, 0, group.Transport, keys)
	relayCancel()
	if err != nil {
		msg := sanitizeProbeErr(err.Error())
		for i, c := range group.Candidates {
			fmt.Printf("%s\n", formatAutoTuneStep(startIdx+i, total, c, "fail", -1, msg))
			results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: msg})
		}
		return results
	}
	defer relay.Close()

	passID := wrapKeyID(cfg.Password)
	for i, c := range group.Candidates {
		idx := startIdx + i
		fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "testing", -1, "проверка"))
		port := autoTunePortForMode(cfg.Ports, c.Mode)
		dst := &net.UDPAddr{IP: peerIP, Port: port}
		reqSize := autoTuneSmallReqBytes
		replySize := autoTuneSmallReqBytes
		if c.Mode == autoTuneModeVpnDtls {
			reqSize = autoTuneLargeReqBytes
			replySize = autoTuneLargeReqBytes
		}

		pCtx, pCancel := context.WithTimeout(ctx, autoTuneProbeTimeout)
		probeRes := relay.probeAnyKey(pCtx, dst, passID, cfg.DeviceID, reqSize, replySize)
		pCancel()

		if probeRes.ok {
			if probeRes.reply != nil && probeRes.reply.Status != "" && probeRes.reply.Status != diagStatusOK {
				reason := "пароль отклонён (" + probeRes.reply.Status + ")"
				if v, bad := passwordVerdict(probeRes.reply.Status, nil); bad && v.Title != "" {
					reason = v.Title
				}
				fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "fail", -1, reason))
				results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: reason})
				continue
			}
			rttMs := probeRes.rtt.Milliseconds()
			fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "ok", rttMs, "OK"))
			results = append(results, autoTuneResult{Candidate: c, OK: true, RTTMs: rttMs, Detail: "OK"})
			continue
		}

		// Фолбэк для старых серверов без QWDTT-DIAG: для DTLS проверяем реальный DTLS-пинг.
		if c.Mode == autoTuneModeVpnDtls {
			ltp := tpCopy
			ltp.NoDTLS = false
			ltp.RawMode = false
			pingCtx, pingCancel := context.WithTimeout(ctx, autoTunePingTimeout)
			rtt, pingErr := RunPing(pingCtx, &ltp, dst, creds)
			pingCancel()
			if pingErr == nil {
				fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "ok", rtt, "DTLS OK"))
				results = append(results, autoTuneResult{Candidate: c, OK: true, RTTMs: rtt, Detail: "DTLS OK"})
				continue
			}
			msg := sanitizeProbeErr(pingErr.Error())
			fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "fail", -1, msg))
			results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: msg})
			continue
		}

		fmt.Printf("%s\n", formatAutoTuneStep(idx, total, c, "fail", -1, "нет ответа от сервера"))
		results = append(results, autoTuneResult{Candidate: c, OK: false, RTTMs: -1, Detail: "нет ответа от сервера"})
	}
	return results
}

func runAutoTuneMode(ctx context.Context, cfg autoTuneConfig) int {
	if strings.TrimSpace(cfg.PeerHost) == "" {
		fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "не указан адрес сервера"))
		return 1
	}
	if cfg.TP == nil || len(cfg.TP.WrapKey) != wrapKeyLen {
		fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "неверный ключ профиля"))
		return 1
	}

	creds, err := resolveAutoTuneCreds(ctx, cfg)
	if err != nil {
		fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "креды: "+sanitizeProbeErr(err.Error())))
		return 1
	}

	prober := autoTuneProbeGroupFunc
	if prober == nil {
		prober = func(pCtx context.Context, cr *Credentials, group autoTuneGroup, total int, startIdx int) []autoTuneResult {
			return runAutoTuneGroupReal(pCtx, cfg, cr, group, total, startIdx)
		}
	}

	primary := buildAutoTunePrimaryCandidates()
	primaryGroups := groupAutoTuneCandidates(primary)
	totalPrimary := len(primary)
	var allResults []autoTuneResult
	idx := 1
	for _, g := range primaryGroups {
		if ctx.Err() != nil {
			fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "отменено"))
			return 1
		}
		res := prober(ctx, creds, g, totalPrimary, idx)
		allResults = append(allResults, res...)
		idx += len(g.Candidates)
	}

	if best, ok := pickBestAutoTuneResult(allResults); ok {
		fmt.Printf("%s\n", formatAutoTuneDone(true, best, cfg.DNS, "Подобран рабочий режим"))
		return 0
	}

	// Если ни один UDP/TCP с audio не прошёл — пробуем video-маскировку.
	fallback := buildAutoTuneVideoFallbackCandidates()
	fallbackGroups := groupAutoTuneCandidates(fallback)
	totalAll := totalPrimary + len(fallback)
	for _, g := range fallbackGroups {
		if ctx.Err() != nil {
			fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "отменено"))
			return 1
		}
		res := prober(ctx, creds, g, totalAll, idx)
		allResults = append(allResults, res...)
		idx += len(g.Candidates)
	}

	if best, ok := pickBestAutoTuneResult(allResults); ok {
		fmt.Printf("%s\n", formatAutoTuneDone(true, best, cfg.DNS, "Подобран рабочий режим (видео-маскировка)"))
		return 0
	}

	fmt.Printf("%s\n", formatAutoTuneDone(false, autoTuneResult{}, cfg.DNS, "Ни один режим не ответил"))
	return 1
}
