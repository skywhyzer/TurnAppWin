package main

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"strings"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/html"
)

// ─── Креды TURN через гостевой вход в звонки ОК (после закрытия VK анонимного входа) ───
//
// 02.12.2026 VK закрыл анонимный вход в звонки: api.vk.me (creds_vkcalls.go) и
// legacy api.vk.ru (creds.go/getTokenChain) отвечают 960/9005 «Call requires
// auth: anonymous calls are disabled». Живой альтернативный путь — гостевой
// вход в звонки Одноклассников (та же платформа и тот же TURN-бэкенд), без
// аккаунта и без капчи:
//
//  1. GET  https://ok.ru/joincall/<token> — лендинг «Вас пригласили в звонок»,
//     забирает анонимные куки (JSESSIONID и др.).
//  2. POST https://ok.ru/dk?cmd=VideoChatCall&st.call.link=<token>&st.call.dir=JOINING&st.call.ft=CALL_AUDIO&st.cmd=anonymJoinCall&st.location=landing_anonym
//     с телом формы st.call.anonymName=<urlencoded имя>.
//  3. В HTML-ответе лежит <div ... data-conversation-by-link="{&quot;...&quot;}">
//     с за-HTML-escaped JSON: iceServers[].username/credential — TURN-креды
//     (`<expiry_unix>:<userid>`, ~8 ч жизни), urls — turn:-адреса.
//
// Приглашение нового формата — ПОЛНАЯ ОК-ссылка, хранится и передаётся
// целиком (см. isOKCallLink/normalizeOKCallLink и диспетчер fetchVkCreds).

const (
	// okJoinCallBaseURL — лендинг приглашения в звонок ОК.
	okJoinCallBaseURL = "https://ok.ru/joincall/"
	// okDkEndpoint — универсальный POST-эндпоинт ОК (cmd=VideoChatCall).
	okDkEndpoint = "https://ok.ru/dk"

	// okCallsPathSegment — путь лендинга гостевого приглашения.
	okCallsPathSegment = "/joincall/"
)

// okCallLink — разобранная ОК-ссылка-приглашение.
type okCallLink struct {
	// Canonical — канонический вид https://ok.ru/joincall/<token>.
	Canonical string
	// Token — токен звонка (то, что уходит в st.call.link).
	Token string
}

// parseOKCallLink разбирает ОК-ссылку-приглашение. Допускаются http:// и
// https://, другой регистр схемы/хоста/пути, хосты ok.ru, www.ok.ru, m.ok.ru,
// query и fragment (обрезаются), лишние слэши. Ссылка без схемы
// (ok.ru/joincall/<token>) тоже принимается.
func parseOKCallLink(raw string) (okCallLink, bool) {
	s := strings.Trim(strings.TrimSpace(raw), "<>\"'")
	if s == "" {
		return okCallLink{}, false
	}

	// Схема — только http/https; без схемы считаем, что начинается с хоста.
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "://"); idx >= 0 {
		switch lower[:idx] {
		case "http", "https":
		default:
			return okCallLink{}, false
		}
		s = s[idx+3:]
		lower = lower[idx+3:]
	}

	hostEnd := strings.IndexAny(s, "/?#")
	if hostEnd < 0 {
		return okCallLink{}, false
	}
	host := lower[:hostEnd]
	if idx := strings.LastIndexByte(host, '@'); idx >= 0 { // userinfo
		host = host[idx+1:]
	}
	if idx := strings.IndexByte(host, ':'); idx >= 0 { // порт
		host = host[:idx]
	}
	host = strings.TrimSuffix(host, ".")
	switch host {
	case "ok.ru", "www.ok.ru", "m.ok.ru":
	default:
		return okCallLink{}, false
	}

	rest := s[hostEnd:]
	if !strings.HasPrefix(strings.ToLower(rest), okCallsPathSegment) {
		return okCallLink{}, false
	}
	tokenRaw := rest[len(okCallsPathSegment):]
	// Токен — один path-сегмент: обрезаем /, query и fragment.
	if idx := strings.IndexAny(tokenRaw, "/?#"); idx >= 0 {
		tokenRaw = tokenRaw[:idx]
	}
	token := strings.TrimSpace(tokenRaw)
	if !isValidOKCallToken(token) {
		return okCallLink{}, false
	}
	return okCallLink{Canonical: okJoinCallBaseURL + token, Token: token}, true
}

// isValidOKCallToken проверяет токен приглашения ОК: непустой URL-safe сегмент
// без пробелов/разделителей. Токены ОК — случайные base62/base64url-подобные
// строки, поэтому допускаем буквы, цифры и типичные url-safe символы.
func isValidOKCallToken(token string) bool {
	if len(token) < 4 {
		return false
	}
	for _, r := range token {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == '~' || r == '=':
		default:
			return false
		}
	}
	return true
}

// isOKCallLink сообщает, что приглашение — ПОЛНАЯ ОК-ссылка
// (https://ok.ru/joincall/<token>). Такая ссылка — «хеш» нового формата: VK
// методы к ней неприменимы, её обслуживает только ОК-путь.
func isOKCallLink(raw string) bool {
	_, ok := parseOKCallLink(raw)
	return ok
}

// normalizeOKCallLink приводит ОК-ссылку к каноническому виду
// https://ok.ru/joincall/<token> и возвращает токен звонка.
func normalizeOKCallLink(raw string) (canonical, token string, ok bool) {
	parsed, valid := parseOKCallLink(raw)
	if !valid {
		return "", "", false
	}
	return parsed.Canonical, parsed.Token, true
}

// ─── Разбор HTML-ответа ОК ───

// okCallIceServer — элемент iceServers из data-conversation-by-link.
type okCallIceServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username"`
	Credential string   `json:"credential"`
}

// okCallConversation — полезная часть JSON из data-conversation-by-link.
type okCallConversation struct {
	ConversationID string            `json:"conversationId"`
	Endpoint       string            `json:"endpoint"`
	ICEServers     []okCallIceServer `json:"iceServers"`
}

// extractHTMLAttrValue достаёт значение HTML-атрибута из сырой страницы.
// Поиск имени атрибута регистронезависимый, кавычки — двойные, одинарные или
// без кавычек. Возвращает значение в исходном (HTML-escaped) виде.
func extractHTMLAttrValue(doc, attr string) (string, bool) {
	if doc == "" || attr == "" {
		return "", false
	}
	lower := strings.ToLower(doc)
	needle := strings.ToLower(attr) + "="
	idx := strings.Index(lower, needle)
	if idx < 0 {
		return "", false
	}
	rest := doc[idx+len(needle):]

	i := 0
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\n' || rest[i] == '\r') {
		i++
	}
	if i >= len(rest) {
		return "", false
	}
	if quote := rest[i]; quote == '"' || quote == '\'' {
		start := i + 1
		if end := strings.IndexByte(rest[start:], quote); end >= 0 {
			return rest[start : start+end], true
		}
		return "", false
	}
	start := i
	for i < len(rest) {
		c := rest[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '>' || c == '/' {
			break
		}
		i++
	}
	if i == start {
		return "", false
	}
	return rest[start:i], true
}

// decodeOKCallConversation раз-HTML-escape'ит и разбирает JSON из атрибута
// data-conversation-by-link. В HTML кавычки закодированы как &quot;, амперсанды
// в endpoint — как &amp; (см. подтверждённый живой ответ ОК).
func decodeOKCallConversation(rawAttr string) (*okCallConversation, error) {
	rawAttr = strings.TrimSpace(rawAttr)
	if rawAttr == "" {
		return nil, fmt.Errorf("пустое значение data-conversation-by-link")
	}
	decoded := html.UnescapeString(rawAttr)
	var conv okCallConversation
	if err := json.Unmarshal([]byte(decoded), &conv); err != nil {
		return nil, fmt.Errorf("unmarshal conversation JSON: %w (%d символов)", err, len(decoded))
	}
	return &conv, nil
}

// okCallTurnCreds выбирает из iceServers первую пару с непустыми
// username/credential (это и есть TURN-креды ОК) и её turn:-адреса.
// STUN-записи (без кредов) для TURN Allocate непригодны — их пропускаем.
func okCallTurnCreds(conv *okCallConversation) (user, pass string, turnURLs []string, err error) {
	if conv == nil {
		return "", "", nil, fmt.Errorf("conversation пустая")
	}
	for idx := range conv.ICEServers {
		srv := &conv.ICEServers[idx]
		if srv.Username == "" || srv.Credential == "" {
			continue
		}
		for _, u := range srv.URLs {
			u = strings.TrimSpace(u)
			lower := strings.ToLower(u)
			if strings.HasPrefix(lower, "turn:") || strings.HasPrefix(lower, "turns:") {
				turnURLs = append(turnURLs, u)
			}
		}
		if len(turnURLs) == 0 {
			// Креды есть, а turn:-схемы в urls нет — отдаём как есть,
			// turnURLsToAddresses разберётся с префиксами.
			for _, u := range srv.URLs {
				if u = strings.TrimSpace(u); u != "" {
					turnURLs = append(turnURLs, u)
				}
			}
		}
		return srv.Username, srv.Credential, turnURLs, nil
	}
	return "", "", nil, fmt.Errorf("в iceServers нет записи с username/credential")
}

// okCallsUnique отбрасывает дубликаты адресов с сохранением порядка.
func okCallsUnique(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// Маркеры видимой капчи в ответе ОК. Проверяются только когда в ответе нет
// data-conversation-by-link (капча в подтверждённом флоу не встречалась, но
// если появится — автосолва не делаем, см. vkCallsFailureCaptcha).
var okCallCaptchaMarkers = []string{
	`id="captcha"`,
	`id='captcha'`,
	`class="captcha`,
	`class='captcha`,
	"captcha_v2",
	"checkboxcaptcha",
	"h-captcha",
	"captcha-challenge",
	"captcha_sid",
	"captcha_img",
}

// okCallPageHasCaptcha сообщает, что ответ ОК похож на страницу с капчей.
func okCallPageHasCaptcha(page string) bool {
	if !strings.Contains(strings.ToLower(page), "captcha") {
		return false
	}
	lower := strings.ToLower(page)
	for _, marker := range okCallCaptchaMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// okCallPageEnded сообщает, что звонок завершён/закрыт (признаки в HTML).
func okCallPageEnded(page string) bool {
	lower := strings.ToLower(page)
	return strings.Contains(lower, "звонок заверш") ||
		strings.Contains(lower, "call has ended") ||
		strings.Contains(lower, "call was ended") ||
		strings.Contains(lower, "call ended") ||
		strings.Contains(lower, "conversation has ended")
}

// ─── HTTP-обвязка ОК ───

// okCallsHTMLHeaders — заголовки навигации Chrome для лендинга и POST-формы ОК.
func okCallsHTMLHeaders(profile Profile) map[string]string {
	return map[string]string{
		"User-Agent":                profile.UserAgent,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		"Accept-Language":           "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
		"Accept-Encoding":           "gzip, deflate, br, zstd",
		"sec-ch-ua":                 profile.SecChUa,
		"sec-ch-ua-mobile":          profile.SecChUaMobile,
		"sec-ch-ua-platform":        profile.SecChUaPlatform,
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
}

// okCallsJoinHeaders — заголовки POST-формы анонимного входа (навигация
// same-origin с лендинга).
func okCallsJoinHeaders(profile Profile, referer string) map[string]string {
	headers := okCallsHTMLHeaders(profile)
	headers["Content-Type"] = "application/x-www-form-urlencoded"
	headers["Origin"] = "https://ok.ru"
	headers["Referer"] = referer
	headers["Sec-Fetch-Site"] = "same-origin"
	return headers
}

// okCallsHTTPResponse — тело и статус ответа ОК.
type okCallsHTTPResponse struct {
	Body   []byte
	Status int
}

// okCallsDecodeBody распаковывает тело ответа по Content-Encoding.
//
// Нужно из-за особенности fhttp: он прозрачно распаковывает gzip только когда
// сам добавил Accept-Encoding, а мы отправляем «родной» Chrome-овский
// `gzip, deflate, br, zstd` (fhttp/net/http в этом случае тело не трогает), и
// ok.ru отдаёт HTML сжатым. Кодировки применяются в обратном порядке списка.
func okCallsDecodeBody(raw []byte, contentEncoding string) ([]byte, error) {
	encodings := strings.Split(contentEncoding, ",")
	body := raw
	for i := len(encodings) - 1; i >= 0; i-- {
		encoding := strings.ToLower(strings.TrimSpace(encodings[i]))
		switch encoding {
		case "", "identity":
			continue
		case "gzip", "x-gzip":
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil, fmt.Errorf("gzip reader: %w", err)
			}
			decoded, readErr := io.ReadAll(zr)
			closeErr := zr.Close()
			if readErr != nil {
				return nil, fmt.Errorf("gzip decode: %w", readErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("gzip close: %w", closeErr)
			}
			body = decoded
		case "deflate":
			// RFC 7230: deflate — zlib-обёртка; на всякий случай принимаем и raw flate.
			zr, err := zlib.NewReader(bytes.NewReader(body))
			if err != nil {
				fr := flate.NewReader(bytes.NewReader(body))
				decoded, readErr := io.ReadAll(fr)
				closeErr := fr.Close()
				if readErr != nil {
					return nil, fmt.Errorf("deflate decode: %w", readErr)
				}
				if closeErr != nil {
					return nil, fmt.Errorf("deflate close: %w", closeErr)
				}
				body = decoded
				continue
			}
			decoded, readErr := io.ReadAll(zr)
			closeErr := zr.Close()
			if readErr != nil {
				return nil, fmt.Errorf("deflate decode: %w", readErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("deflate close: %w", closeErr)
			}
			body = decoded
		case "br":
			decoded, err := io.ReadAll(brotli.NewReader(bytes.NewReader(body)))
			if err != nil {
				return nil, fmt.Errorf("brotli decode: %w", err)
			}
			body = decoded
		case "zstd":
			zr, err := zstd.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil, fmt.Errorf("zstd reader: %w", err)
			}
			decoded, readErr := io.ReadAll(zr)
			zr.Close()
			if readErr != nil {
				return nil, fmt.Errorf("zstd decode: %w", readErr)
			}
			body = decoded
		default:
			return nil, fmt.Errorf("неизвестный Content-Encoding %q", encoding)
		}
	}
	return body, nil
}

// okCallsDo выполняет запрос к ОК через tls-client (TLS-профиль Chrome_146)
// и возвращает распакованное тело целиком. Ошибки оборачиваются в
// vkCallsFailure — чтобы диагностика шла теми же типами, что и у VK-путей.
func okCallsDo(
	ctx context.Context,
	client tlsclient.HttpClient,
	step, method, reqURL, body string,
	headers map[string]string,
) (*okCallsHTTPResponse, error) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := fhttp.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return nil, newVKCallsFailure(step, vkCallsFailureSetup, fmt.Errorf("create request: %w", err))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	httpResp, err := client.Do(req)
	if err != nil {
		// *url.Error печатает полный URL: в query join-формы едет токен
		// приглашения. Оставляем только метод/хост/путь (P1-8).
		return nil, newVKCallsFailure(step, vkCallsFailureNetwork, fmt.Errorf("request failed: %s", sanitizeCredsErrText(err.Error())))
	}
	defer func() {
		if closeErr := httpResp.Body.Close(); closeErr != nil {
			log.Printf("close response body: %s", closeErr)
		}
	}()

	raw, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, newVKCallsFailure(step, vkCallsFailureNetwork, fmt.Errorf("read response: %w", err))
	}

	decoded := raw
	if encoding := httpResp.Header.Get("Content-Encoding"); encoding != "" {
		decodedBody, decErr := okCallsDecodeBody(raw, encoding)
		if decErr != nil {
			// Не роняем запрос из-за распаковки: если fhttp всё-таки отдал
			// готовое тело, разбор ниже сработает на сыром варианте.
			log.Printf("[OKCalls] %s: распаковка Content-Encoding=%q не удалась: %v", step, encoding, decErr)
		} else {
			decoded = decodedBody
		}
	}
	return &okCallsHTTPResponse{Body: decoded, Status: httpResp.StatusCode}, nil
}

// okCallsJoinQuery собирает query для POST /dk анонимного входа в звонок ОК.
func okCallsJoinQuery(token string) neturl.Values {
	q := neturl.Values{}
	q.Set("cmd", "VideoChatCall")
	q.Set("st.call.link", token)
	q.Set("st.call.dir", "JOINING")
	q.Set("st.call.ft", "CALL_AUDIO")
	q.Set("st.cmd", "anonymJoinCall")
	q.Set("st.location", "landing_anonym")
	return q
}

// okCallsHTTPStatusError классифицирует HTTP-статус ответа ОК: 404/410 —
// приглашение недействительно (фатально, пул помечает хеш нерабочим),
// остальные 4xx/5xx — сетевая ошибка (повторяем). 2xx/3xx — nil.
func okCallsHTTPStatusError(step string, status int) error {
	switch {
	case status == 404 || status == 410:
		return &CallUnavailableError{
			Code:    status,
			Message: fmt.Sprintf("ОК: HTTP %d — ссылка приглашения недействительна", status),
		}
	case status >= 400:
		return newVKCallsFailure(step, vkCallsFailureNetwork, fmt.Errorf("HTTP %d", status))
	}
	return nil
}

// ─── Основной флоу ───

// getVKCredsViaOKCallsPath получает TURN-креды через гостевой вход в звонок
// ОК (без аккаунта и капчи). link — ОК-ссылка в любом допустимом виде,
// нормализация выполняется здесь. Возвращает те же user/pass/адреса, что и
// VK-пути: user — `<expiry_unix>:<userid>`, addrs — host:port из turn:-urls.
func getVKCredsViaOKCallsPath(ctx context.Context, link string, streamID int) (string, string, []string, error) {
	canonical, token, ok := normalizeOKCallLink(link)
	if !ok {
		return "", "", nil, &CallUnavailableError{Code: 0, Message: "некорректная ОК-ссылка ok.ru/joincall/"}
	}

	step1 := "step1 landing"
	step2 := "step2 anonymJoinCall"

	name := generateName()
	profile := vkCallsProfile
	deviceID := "okcalls"

	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
	)
	if err != nil {
		return "", "", nil, newVKCallsFailure("setup", vkCallsFailureSetup, fmt.Errorf("create tls client: %w", err))
	}

	// Полную ok.ru-ссылку (с токеном приглашения) не логируем — только
	// маскированный вид ok.ru/joincall/<начало>... (P1-8).
	log.Printf("[STREAM %d] [OKCalls] Identity - Name: %s | device=%s | TLS=Chrome_146 | link=%s", streamID, name, deviceID, shortLink(canonical))

	// Шаг 1: лендинг приглашения — получаем анонимные куки (JSESSIONID и др.).
	landing, err := okCallsDo(ctx, client, step1, "GET", canonical, "", okCallsHTMLHeaders(profile))
	if err != nil {
		return "", "", nil, err
	}
	if statusErr := okCallsHTTPStatusError(step1, landing.Status); statusErr != nil {
		return "", "", nil, statusErr
	}
	log.Printf("[STREAM %d] [OKCalls] step1 OK, landing %d bytes (HTTP %d)", streamID, len(landing.Body), landing.Status)

	// Шаг 2: анонимный вход в звонок через POST-форму.
	joinURL := okDkEndpoint + "?" + okCallsJoinQuery(token).Encode()
	form := neturl.Values{}
	form.Set("st.call.anonymName", name)
	page, err := okCallsDo(ctx, client, step2, "POST", joinURL, form.Encode(), okCallsJoinHeaders(profile, canonical))
	if err != nil {
		return "", "", nil, err
	}
	if statusErr := okCallsHTTPStatusError(step2, page.Status); statusErr != nil {
		return "", "", nil, statusErr
	}
	log.Printf("[STREAM %d] [OKCalls] step2 OK, call page %d bytes (HTTP %d)", streamID, len(page.Body), page.Status)

	htmlPage := string(page.Body)

	// Шаг 3: parse data-conversation-by-link из страницы звонка.
	if attr, found := extractHTMLAttrValue(htmlPage, "data-conversation-by-link"); found {
		conv, convErr := decodeOKCallConversation(attr)
		if convErr != nil {
			return "", "", nil, newVKCallsFailure(step2, vkCallsFailureParse, convErr)
		}
		user, pass, turnURLs, credsErr := okCallTurnCreds(conv)
		if credsErr != nil {
			return "", "", nil, newVKCallsFailure(step2, vkCallsFailureParse,
				fmt.Errorf("%w (conversationId=%q)", credsErr, conv.ConversationID))
		}
		// TURN username — это часть секрета кредов, в лог не пишем.
		log.Printf("[STREAM %d] [OKCalls] TURN creds получены: urls=%d", streamID, len(turnURLs))
		for i, u := range turnURLs {
			log.Printf("[STREAM %d] [OKCalls]   turn_url[%d]=%s", streamID, i, u)
		}
		addrs := okCallsUnique(turnURLsToAddresses(turnURLs))
		if len(addrs) == 0 {
			return "", "", nil, newVKCallsFailure(step2, vkCallsFailureParse,
				fmt.Errorf("turn urls пусты после разбора: %v", turnURLs))
		}
		log.Printf("[STREAM %d] [OKCalls] SUCCESS, TURN urls=%d, conversationId=%s", streamID, len(addrs), conv.ConversationID)
		return user, pass, addrs, nil
	}

	// data-conversation-by-link нет: капча / завершённый звонок / мёртвая ссылка.
	if okCallPageHasCaptcha(htmlPage) {
		log.Printf("[STREAM %d] [OKCalls] в ответе ОК появилась капча (автосолв не делаем)", streamID)
		return "", "", nil, newVKCallsFailure(step2, vkCallsFailureCaptcha,
			fmt.Errorf("captcha_required: ОК показал капчу на анонимном входе в звонок"))
	}
	if okCallPageEnded(htmlPage) {
		log.Printf("[STREAM %d] [OKCalls] звонок завершён/закрыт (ссылка недействительна)", streamID)
		return "", "", nil, &CallUnavailableError{Code: 0, Message: "ОК: звонок завершён или ссылка недействительна"}
	}

	// Тело страницы может содержать токены/креды — в лог только размер.
	log.Printf("[STREAM %d] [OKCalls] в ответе нет data-conversation-by-link: %d байт", streamID, len(htmlPage))
	return "", "", nil, &CallUnavailableError{Code: 0, Message: "ОК: в ответе нет data-conversation-by-link — звонок завершён или ссылка недействительна"}
}

// okCallsCredsFunc позволяет подменять ОК-флоу в юнит-тестах (по аналогии с
// getCredsFunc/probeTURNWithCredsFunc): сами тесты сеть не дёргают.
var okCallsCredsFunc = getVKCredsViaOKCallsPath
