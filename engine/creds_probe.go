package main

// Фазовая проба минтера кредов подписки (cred-minter).
//
// Зачем: при старте клиента неудачный fetch кредов раньше выглядел как одна
// общая ошибка. Приложение просит повтор, но не знает, на какой фазе минтер
// недоступен: DNS не резолвится, порт закрыт, TLS не поднимается, HTTP висит
// или тело не разбирается. CREDS_PROBE/CREDS_UNAVAILABLE публикуют стадию и
// замеры фаз, чтобы UI показал точную причину, а не «ошибка кредов».
//
// Проба намеренно одноразовая (DisableKeepAlives): каждая проба обязана пройти
// полный путь DNS -> TCP -> TLS, иначе замеры врут — переиспользованный
// keep-alive коннект не даёт ни DNS, ни TCP, ни TLS.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	credsProbePrefix       = "CREDS_PROBE|"
	credsUnavailablePrefix = "CREDS_UNAVAILABLE|"
	// credsProbeReasonMissing — подставляется в CREDS_UNAVAILABLE, если
	// санитизированная причина пуста: маркер всегда должен иметь поле причины.
	credsProbeReasonMissing = "причина не указана"
)

// minterProbe — результат одной фазовой пробы минтера.
type minterProbe struct {
	OK         bool
	Stage      string // "dns"|"tcp"|"tls"|"http"|"payload"|"disabled"
	DNSMs      int64  // -1 = фаза не выполнялась
	TCPMs      int64
	TLSMs      int64
	HTTPMs     int64
	HTTPStatus int
	Err        string // уже санитизированный
}

// minterProbeStamp — снимок замеров из httptrace в один момент времени.
type minterProbeStamp struct {
	dnsMs, tcpMs, tlsMs, httpMs int64
	dnsOK, tcpOK, tlsOK         bool
	firstByte                   bool
	dnsErr, tcpErr, tlsErr      error
}

// minterProbeTrace копит замеры фаз из httptrace-колбэков. Колбэки приходят из
// разных горутин (резолвер, dialer, TLS-хендшейк, транспорт), поэтому все поля
// защищены мьютексом.
type minterProbeTrace struct {
	mu sync.Mutex

	dnsStart time.Time
	dnsEnd   time.Time
	dnsDone  bool
	dnsErr   error

	// tcpStarts — старт connect-попытки по адресу: при dual-stack/happy-eyeballs
	// ConnectStart приходит на каждый адрес, а успешный ConnectDone — один.
	tcpStarts map[string]time.Time
	tcpStart  time.Time
	tcpEnd    time.Time
	tcpOK     bool
	tcpErr    error

	tlsStart time.Time
	tlsEnd   time.Time
	tlsOK    bool
	tlsErr   error

	httpStart time.Time
	httpEnd   time.Time
	firstByte bool
}

// clientTrace собирает httptrace.ClientTrace, пишущий замеры в t.
func (t *minterProbeTrace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.dnsStart = time.Now()
		},
		DNSDone: func(info httptrace.DNSDoneInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.dnsDone = true
			t.dnsEnd = time.Now()
			t.dnsErr = info.Err
		},
		ConnectStart: func(network, addr string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.tcpStarts == nil {
				t.tcpStarts = make(map[string]time.Time, 2)
			}
			t.tcpStarts[network+"|"+addr] = time.Now()
		},
		ConnectDone: func(network, addr string, err error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if err != nil {
				// Happy-eyeballs/двойной стек: неудача одного адреса не значит,
				// что TCP-фаза провалена — ждём успешный ConnectDone.
				t.tcpErr = err
				// Длительность неудачной попытки (таймаут dial) — часть
				// диагноза: фиксируем границы фазы до первого успеха.
				if !t.tcpOK {
					if start, ok := t.tcpStarts[network+"|"+addr]; ok && t.tcpStart.IsZero() {
						t.tcpStart = start
					}
					if t.tcpEnd.IsZero() {
						t.tcpEnd = time.Now()
					}
				}
				return
			}
			t.tcpOK = true
			t.tcpErr = nil
			if start, ok := t.tcpStarts[network+"|"+addr]; ok {
				t.tcpStart = start
			}
			t.tcpEnd = time.Now()
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.tlsStart = time.Now()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if err != nil {
				t.tlsErr = err
				// Инцидент 04.12: TLS до минтера висел минутами — длительность
				// неудачного рукопожатия обязана попасть в маркер.
				if !t.tlsOK {
					t.tlsEnd = time.Now()
				}
				return
			}
			t.tlsOK = true
			t.tlsErr = nil
			t.tlsEnd = time.Now()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			// Запрос записан — с этого момента считаем HTTP-фазу.
			t.httpStart = time.Now()
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.firstByte = true
			t.httpEnd = time.Now()
		},
	}
}

// snapshot возвращает согласованный снимок замеров; невыполненные фазы — -1.
func (t *minterProbeTrace) snapshot() minterProbeStamp {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := minterProbeStamp{
		dnsMs:     -1,
		tcpMs:     -1,
		tlsMs:     -1,
		httpMs:    -1,
		dnsOK:     t.dnsDone && t.dnsErr == nil,
		tcpOK:     t.tcpOK,
		tlsOK:     t.tlsOK,
		firstByte: t.firstByte,
		dnsErr:    t.dnsErr,
		tcpErr:    t.tcpErr,
		tlsErr:    t.tlsErr,
	}
	if !t.dnsStart.IsZero() && !t.dnsEnd.IsZero() {
		st.dnsMs = phaseMs(t.dnsStart, t.dnsEnd)
	}
	// Замер пишется и при неудаче фазы: длительность упавшей стадии —
	// ключевая улика (TLS-таймаут 15 с против мгновенного отказа).
	if !t.tcpStart.IsZero() && !t.tcpEnd.IsZero() {
		st.tcpMs = phaseMs(t.tcpStart, t.tcpEnd)
	}
	if !t.tlsStart.IsZero() && !t.tlsEnd.IsZero() {
		st.tlsMs = phaseMs(t.tlsStart, t.tlsEnd)
	}
	st.httpMs = phaseMs(t.httpStart, t.httpEnd)
	return st
}

// markHTTPDone фиксирует конец HTTP-фазы, когда ответа не дождались
// (таймаут заголовков/обрыв): длительность упавшей фазы важнее, чем -1.
// Вызывается после возврата hc.Do, до снятия снимка трассы.
func (t *minterProbeTrace) markHTTPDone() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.firstByte && !t.httpStart.IsZero() && t.httpEnd.IsZero() {
		t.httpEnd = time.Now()
	}
}

// phaseMs — длительность фазы в миллисекундах; -1, если фаза не выполнялась
// (нет старта или конца). Отрицательные значения (колбэки из разных горутин)
// вырождаются в 0: замер не должен ломать маркер.
func phaseMs(start, end time.Time) int64 {
	if start.IsZero() || end.IsZero() {
		return -1
	}
	d := end.Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

// newMinterProbeClient — транспорт для фазовой пробы: те же таймауты, что у
// newRemoteCredsHTTPClient, но с DisableKeepAlives: каждая проба обязана пройти
// полный путь DNS -> TCP -> TLS, а не переиспользовать idle-коннект.
func newMinterProbeClient() *http.Client {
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
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   remoteCredsRequestTimeout + remoteCredsTLSHandshakeTimeout,
	}
}

// probeMinterEndpoint: DNS(глобальный резолвер движка) -> TCP -> TLS(SNI, проверка сертификата)
// -> HTTP-запрос существующим remoteCredsHTTPClient. Возвращает замеры; payload для разбора.
func probeMinterEndpoint(ctx context.Context, cfg remoteCredsConfig) (minterProbe, []byte) {
	return probeMinterEndpointWithClient(ctx, cfg, newMinterProbeClient())
}

// probeMinterEndpointWithClient — вся логика пробы; клиент передаётся, чтобы
// юнит-тесты не ждали 15-секундные константы продакшн-транспорта.
func probeMinterEndpointWithClient(ctx context.Context, cfg remoteCredsConfig, hc *http.Client) (minterProbe, []byte) {
	out := minterProbe{DNSMs: -1, TCPMs: -1, TLSMs: -1, HTTPMs: -1}
	if !cfg.enabled() {
		out.Stage = "disabled"
		return out, nil
	}
	endpoint := strings.TrimSpace(cfg.URL)
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		// Разбор URL упал до сети: ни одна фаза не выполнялась.
		out.Stage = "http"
		out.Err = sanitizeProbeErr("некорректный URL минтера")
		return out, nil
	}
	// Endpoint как в fetchRemoteCreds: key подписчика едет в query, если его нет.
	if cfg.Key != "" {
		q := u.Query()
		if q.Get("key") == "" {
			q.Set("key", cfg.Key)
		}
		u.RawQuery = q.Encode()
		endpoint = u.String()
	}
	if hc == nil {
		hc = newMinterProbeClient()
	}
	trace := &minterProbeTrace{}
	reqCtx := httptrace.WithClientTrace(ctx, trace.clientTrace())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		out.Stage = "http"
		out.Err = sanitizeProbeErr(fmt.Sprintf(
			"remote creds: build request: %s",
			sanitizeCredsErrText(err.Error()),
		))
		return out, nil
	}
	req.Header.Set("Accept", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	resp, doErr := hc.Do(req)
	// Ответа не дождались (таймаут заголовков/обрыв) — фиксируем конец
	// HTTP-фазы, чтобы её длительность попала в замеры.
	trace.markHTTPDone()
	st := trace.snapshot()
	isIP := net.ParseIP(u.Hostname()) != nil

	// IP-литерал: DNS не выполнялся, но это не сбой — считаем фазу успешной за 0 мс.
	out.DNSMs = st.dnsMs
	if isIP {
		out.DNSMs = 0
	}
	out.TCPMs = st.tcpMs
	out.TLSMs = st.tlsMs
	out.HTTPMs = st.httpMs

	var body []byte
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if resp != nil && doErr == nil {
		out.HTTPStatus = resp.StatusCode
		body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			out.Stage = "http"
			out.Err = sanitizeProbeErr(fmt.Sprintf(
				"remote creds: read: %s",
				sanitizeCredsErrText(err.Error()),
			))
			return out, nil
		}
	}

	// DNS пройден, если хост — IP-литерал, трасса подтвердила успех, либо
	// запрос уже ушёл дальше DNS (прокси/особый резолвер не дали DNS-трассу).
	dnsOK := isIP || st.dnsOK || st.tcpOK || st.firstByte

	switch {
	case !dnsOK:
		out.Stage = "dns"
		out.Err = sanitizeProbeErr(probeStageErrText(st.dnsErr, doErr))
	case !st.tcpOK:
		out.Stage = "tcp"
		out.Err = sanitizeProbeErr(probeStageErrText(st.tcpErr, doErr))
	case u.Scheme == "https" && !st.tlsOK:
		out.Stage = "tls"
		out.Err = sanitizeProbeErr(probeStageErrText(st.tlsErr, doErr))
	case doErr != nil || !st.firstByte:
		out.Stage = "http"
		if doErr != nil {
			out.Err = sanitizeProbeErr(credsRequestError(doErr))
		} else {
			// Ответа так и не было, но и ошибки транспорта нет — не должно
			// случаться; всё равно даём санитизированную причину.
			out.Err = sanitizeProbeErr("remote creds: минтер не ответил")
		}
	case out.HTTPStatus != http.StatusOK:
		out.Stage = "http"
		out.Err = sanitizeProbeErr(fmt.Sprintf(
			"remote creds: HTTP %d: %s",
			out.HTTPStatus,
			truncateForLog(sanitizeCredsErrText(string(body)), 160),
		))
	default:
		var payload remoteCredsPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			out.Stage = "payload"
			out.Err = sanitizeProbeErr(fmt.Sprintf(
				"remote creds: bad payload: %s",
				sanitizeCredsErrText(err.Error()),
			))
			return out, body
		}
		out.OK = true
		// Тело разобрано в remoteCredsPayload — последняя пройденная фаза payload.
		out.Stage = "payload"
		out.Err = ""
	}
	return out, body
}

// probeStageErrText выбирает текст причины стадии: сначала ошибка самой трассы
// (точная), затем ошибка запроса (санитизируется в credsRequestError).
func probeStageErrText(stageErr, doErr error) string {
	if stageErr != nil {
		return sanitizeCredsErrText(stageErr.Error())
	}
	if doErr != nil {
		return credsRequestError(doErr)
	}
	return ""
}

// sanitizeProbeErr приводит причину к виду «одна строка без | и секретов».
// Defense in depth: тексты уже проходят sanitizeCredsErrText/credsRequestError,
// но маркер уходит в stdout, поэтому прогоняем полный набор фильтров.
func sanitizeProbeErr(text string) string {
	return sanitizeHashCheckMessage(strings.TrimSpace(sanitizeCredsErrText(text)))
}

// okWord — слово состояния для машинных маркеров.
func okWord(ok bool) string {
	if ok {
		return "ok"
	}
	return "error"
}

// formatCredsProbe собирает маркер результата пробы:
//
//	CREDS_PROBE|<ok|error>|<stage>|<dnsMs>|<tcpMs>|<tlsMs>|<httpMs>|<httpStatus>|<detail>
//
// Чистая функция (юнит-тесты): detail санитизируется — без переводов строк и
// символа «|», чтобы маркер оставался одной строкой для парсера.
func formatCredsProbe(p minterProbe) string {
	return fmt.Sprintf(
		"%s%s|%s|%d|%d|%d|%d|%d|%s",
		credsProbePrefix,
		okWord(p.OK),
		sanitizeHashCheckMessage(p.Stage),
		p.DNSMs,
		p.TCPMs,
		p.TLSMs,
		p.HTTPMs,
		p.HTTPStatus,
		sanitizeProbeErr(p.Err),
	)
}

// probeStageMs возвращает тайминг упавшей фазы для CREDS_UNAVAILABLE.
// -1 — фаза не выполнялась (в т.ч. disabled).
func probeStageMs(p minterProbe) int64 {
	switch p.Stage {
	case "dns":
		return p.DNSMs
	case "tcp":
		return p.TCPMs
	case "tls":
		return p.TLSMs
	case "http", "payload":
		return p.HTTPMs
	default:
		return -1
	}
}

// formatCredsUnavailable собирает маркер недоступности минтера:
//
//	CREDS_UNAVAILABLE|<stage>|<ms>|<sanitized reason>
//
// Старый формат CREDS_UNAVAILABLE|<reason> тоже валиден: парсер приложения
// различает его по числу полей. Чистая функция (юнит-тесты).
func formatCredsUnavailable(p minterProbe) string {
	reason := sanitizeProbeErr(p.Err)
	if reason == "" {
		reason = credsProbeReasonMissing
	}
	return fmt.Sprintf(
		"%s%s|%d|%s",
		credsUnavailablePrefix,
		sanitizeHashCheckMessage(p.Stage),
		probeStageMs(p),
		reason,
	)
}

// credsStartupRetryPlan — расписание повторных проб минтера при старте:
// 2, 3, 5, 8, 13, 20, 30 секунд (сумма 81 с, укладывается в 5 минут).
// После исчерпания плана старт переходит на фоновое обновление кредов.
func credsStartupRetryPlan() []time.Duration {
	return []time.Duration{
		2 * time.Second,
		3 * time.Second,
		5 * time.Second,
		8 * time.Second,
		13 * time.Second,
		20 * time.Second,
		30 * time.Second,
	}
}
