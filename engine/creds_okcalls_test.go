package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// okCallPageSample — фрагмент ответа ОК на anonymJoinCall со значениями,
// синтетическими по образцу реального (TEST-NET IP, тестовые креды):
// data-conversation-by-link с за-HTML-escaped JSON, несколько
// iceServers (stun без кредов первым, turn с кредов вторым), &amp; в endpoint.
const okCallPageSample = `<html><body><div id="hook_Block_VideoChatCall" class="hookBlock"><div data-conversation-id="conversation-777" data-conversation-by-link="{&quot;conversationId&quot;:&quot;conversation-777&quot;,&quot;endpoint&quot;:&quot;wss://videowebrtc.okcdn.ru/ws2?joinConversationId=777&amp;sid=turn-sid&quot;,&quot;iceServers&quot;:[{&quot;urls&quot;:[&quot;stun:videostun.okcdn.ru:19302&quot;]},{&quot;urls&quot;:[&quot;turn:192.0.2.88:19302&quot;,&quot;turn:198.51.100.135:19302&quot;],&quot;username&quot;:&quot;1700000000:1000000000000000&quot;,&quot;credential&quot;:&quot;test-cred-1234&quot;}]}" data-test="x"></div></div></body></html>`

func TestIsOKCallLink(t *testing.T) {
	valid := []string{
		"https://ok.ru/joincall/AbCdEf12",
		"http://ok.ru/joincall/AbCdEf12",
		"HTTPS://OK.RU/JoinCall/AbCdEf12",
		"https://m.ok.ru/joincall/AbCdEf12",
		"https://www.ok.ru/joincall/AbCdEf12",
		"ok.ru/joincall/AbCdEf12",
		"https://ok.ru/joincall/AbCdEf12?utm_source=x#frag",
		"  https://ok.ru/joincall/AbCdEf12/  ",
		`<https://ok.ru/joincall/AbCdEf12>`,
	}
	for _, raw := range valid {
		if !isOKCallLink(raw) {
			t.Errorf("isOKCallLink(%q) = false, ожидалось true", raw)
		}
	}

	invalid := []string{
		"",
		"AbCdEf12345",
		"https://vk.com/call/join/AbCdEf12",
		"https://ok.ru/dk?cmd=VideoChatCall",
		"https://example.com/joincall/AbCdEf12",
		"https://ok.ru/joincall/",
		"https://ok.ru/joincall/ab",
		"ftp://ok.ru/joincall/AbCdEf12",
		"https://ok.ru/other/AbCdEf12",
		"https://ok.ru/joincall/Ab CdEf12",
	}
	for _, raw := range invalid {
		if isOKCallLink(raw) {
			t.Errorf("isOKCallLink(%q) = true, ожидалось false", raw)
		}
	}
}

func TestNormalizeOKCallLink(t *testing.T) {
	cases := []struct {
		raw       string
		canonical string
		token     string
	}{
		{
			raw:       "https://ok.ru/joincall/AbCdEf12?utm=1#frag",
			canonical: "https://ok.ru/joincall/AbCdEf12",
			token:     "AbCdEf12",
		},
		{
			raw:       "HTTP://M.OK.RU/JoinCall/AbCdEf12///",
			canonical: "https://ok.ru/joincall/AbCdEf12",
			token:     "AbCdEf12",
		},
		{
			raw:       "ok.ru/joincall/tok-123_x.y",
			canonical: "https://ok.ru/joincall/tok-123_x.y",
			token:     "tok-123_x.y",
		},
	}
	for _, tc := range cases {
		canonical, token, ok := normalizeOKCallLink(tc.raw)
		if !ok {
			t.Fatalf("normalizeOKCallLink(%q) = невалидно", tc.raw)
		}
		if canonical != tc.canonical || token != tc.token {
			t.Errorf("normalizeOKCallLink(%q) = (%q, %q), ожидалось (%q, %q)",
				tc.raw, canonical, token, tc.canonical, tc.token)
		}
	}

	if canonical, token, ok := normalizeOKCallLink("https://example.com/joincall/AbCdEf12"); ok || canonical != "" || token != "" {
		t.Fatalf("чужая ссылка нормализовалась: (%q, %q, %v)", canonical, token, ok)
	}
}

func TestExtractHTMLAttrValue(t *testing.T) {
	value, ok := extractHTMLAttrValue(okCallPageSample, "data-conversation-by-link")
	if !ok {
		t.Fatal("data-conversation-by-link не найден в HTML-фрагменте ОК")
	}
	if !strings.Contains(value, "&quot;conversationId&quot;") {
		t.Fatalf("значение атрибута должно быть в escaped-виде, получено: %s", value)
	}
	if !strings.Contains(value, "&amp;sid=turn-sid") {
		t.Fatalf("в значении атрибута потерян &amp;: %s", value)
	}

	if got, ok := extractHTMLAttrValue(`<div data-conversation-by-link='{"a":"b"}'></div>`, "data-conversation-by-link"); !ok || got != `{"a":"b"}` {
		t.Fatalf("одинарные кавычки: (%q, %v)", got, ok)
	}
	if _, ok := extractHTMLAttrValue(`<div id="hook_Block_VideoChatCall"></div>`, "data-conversation-by-link"); ok {
		t.Fatal("атрибут не должен находиться в обычной странице")
	}
}

func TestDecodeOKCallConversationFromSampleFragment(t *testing.T) {
	attr, ok := extractHTMLAttrValue(okCallPageSample, "data-conversation-by-link")
	if !ok {
		t.Fatal("data-conversation-by-link не найден")
	}
	conv, err := decodeOKCallConversation(attr)
	if err != nil {
		t.Fatalf("decodeOKCallConversation: %v", err)
	}
	if conv.ConversationID != "conversation-777" {
		t.Errorf("conversationId = %q", conv.ConversationID)
	}
	// &amp; должен разэкранироваться в обычный & и JSON распарситься.
	wantEndpoint := "wss://videowebrtc.okcdn.ru/ws2?joinConversationId=777&sid=turn-sid"
	if conv.Endpoint != wantEndpoint {
		t.Errorf("endpoint = %q, ожидалось %q", conv.Endpoint, wantEndpoint)
	}
	if len(conv.ICEServers) != 2 {
		t.Fatalf("iceServers = %d, ожидалось 2", len(conv.ICEServers))
	}

	user, pass, turnURLs, err := okCallTurnCreds(conv)
	if err != nil {
		t.Fatalf("okCallTurnCreds: %v", err)
	}
	if user != "1700000000:1000000000000000" {
		t.Errorf("username = %q", user)
	}
	if pass != "test-cred-1234" {
		t.Errorf("credential = %q", pass)
	}
	if len(turnURLs) != 2 || turnURLs[0] != "turn:192.0.2.88:19302" || turnURLs[1] != "turn:198.51.100.135:19302" {
		t.Fatalf("turnURLs = %v", turnURLs)
	}

	addrs := okCallsUnique(turnURLsToAddresses(turnURLs))
	wantAddrs := []string{"192.0.2.88:19302", "198.51.100.135:19302"}
	if len(addrs) != len(wantAddrs) {
		t.Fatalf("addrs = %v", addrs)
	}
	for i := range wantAddrs {
		if addrs[i] != wantAddrs[i] {
			t.Fatalf("addrs = %v, ожидалось %v", addrs, wantAddrs)
		}
	}

	// Креды должны быть фатальны для пула при ошибке «звонок завершён», и
	// неприменимы, если в iceServers нет пары username/credential.
	if _, _, _, err := okCallTurnCreds(&okCallConversation{ICEServers: []okCallIceServer{{URLs: []string{"stun:videostun.okcdn.ru:19302"}}}}); err == nil {
		t.Fatal("ожидалась ошибка: в iceServers нет username/credential")
	}
}

func TestOKCallPageCaptchaAndEndedDetection(t *testing.T) {
	if okCallPageHasCaptcha(okCallPageSample) {
		t.Fatal("страница звонка не должна распознаваться как капча")
	}
	if !okCallPageHasCaptcha(`<div id="captcha" class="captcha-block">Введите код</div>`) {
		t.Fatal("страница с id=\"captcha\" должна распознаваться")
	}
	if !okCallPageHasCaptcha(`<form><input type="hidden" name="captcha_sid" value="1"></form>`) {
		t.Fatal("captcha_sid должен распознаваться")
	}

	if okCallPageEnded(okCallPageSample) {
		t.Fatal("страница звонка не должна распознаваться как завершённая")
	}
	if !okCallPageEnded("<div>Звонок завершён</div>") {
		t.Fatal("«Звонок завершён» должно распознаваться")
	}
	if !okCallPageEnded("<div>The call has ended</div>") {
		t.Fatal("«call has ended» должно распознаваться")
	}
}

// TestParseHashesKeepsOKLinkWhole проверяет, что полная ОК-ссылка проходит
// разбор -vk/пула целиком (в каноническом виде) и дедуплицируется, а VK-хеши
// нормализуются как раньше.
func TestParseHashesKeepsOKLinkWhole(t *testing.T) {
	raw := "https://ok.ru/joincall/AbCdEf12?utm=1, " +
		"http://m.ok.ru/joincall/AbCdEf12#frag, " +
		"https://vk.com/call/join/VkHash123456"
	got := ParseHashes(raw)
	if len(got) != 2 {
		t.Fatalf("ParseHashes вернул %d элементов: %v", len(got), got)
	}
	if got[0] != "https://ok.ru/joincall/AbCdEf12" {
		t.Errorf("ОК-ссылка должна сохраниться целиком в каноническом виде, получено %q", got[0])
	}
	if got[1] != "VkHash123456" {
		t.Errorf("VK-хеш должен нормализоваться как раньше, получено %q", got[1])
	}

	if norm := normalizeVKJoinHash("https://ok.ru/joincall/AbCdEf12?x=1"); norm != "https://ok.ru/joincall/AbCdEf12" {
		t.Errorf("normalizeVKJoinHash(ОК-ссылка) = %q", norm)
	}
	if norm := normalizeVKJoinHash("https://vk.com/call/join/VkHash123456"); norm != "VkHash123456" {
		t.Errorf("normalizeVKJoinHash(VK-ссылка) = %q", norm)
	}
}

func TestIsValidInvitationInput(t *testing.T) {
	if !isValidInvitationInput("https://ok.ru/joincall/AbCdEf12") {
		t.Fatal("каноническая ОК-ссылка должна быть валидной")
	}
	if !isValidInvitationInput("AbCdEf_12345-xy") {
		t.Fatal("VK-хеш должен быть валидным как раньше")
	}
	// ОК-ссылка не проходит VK-валидатор — именно поэтому нужна отдельная ветка.
	if isValidNormalizedVKHash("https://ok.ru/joincall/AbCdEf12") {
		t.Fatal("VK-валидатор не должен принимать ОК-ссылку")
	}
	if isValidInvitationInput("bad/url") {
		t.Fatal("мусор не должен быть валидным")
	}
	if isValidInvitationInput("") {
		t.Fatal("пустая строка не должна быть валидной")
	}
}

// TestVKAnonymousDisabledDetectedAsFatal проверяет распознавание 960/9005
// «anonymous calls are disabled»: отдельный тип, фатальность для пула и
// сохранение прежней трактовки диапазона 9000-9999 без этого текста.
func TestVKAnonymousDisabledDetectedAsFatal(t *testing.T) {
	mkResp := func(code int, msg string) map[string]interface{} {
		return map[string]interface{}{
			"error": map[string]interface{}{
				"error_code": float64(code),
				"error_msg":  msg,
			},
		}
	}

	// 9005 с текстом «anonymous calls are disabled» — новое распознавание.
	err := vkCallsAPIError(mkResp(9005, "Call requires auth: anonymous calls are disabled"))
	anonErr, ok := asVKAnonymousDisabledError(err)
	if !ok {
		t.Fatalf("9005 с текстом про анонимный вход не распознан: %v", err)
	}
	if anonErr.Code != 9005 {
		t.Errorf("код ошибки = %d, ожидалось 9005", anonErr.Code)
	}
	if _, isCall := asCallUnavailableError(err); isCall {
		t.Fatal("9005 «anonymous calls are disabled» не должен трактоваться как CallUnavailableError")
	}
	if !isFatalCallCredsError(err) {
		t.Fatal("VKAnonymousDisabledError должен быть фатальным для пула")
	}
	if got := vkCallsAPIErrorKind(err); got != vkCallsFailureVKAnonDisabled {
		t.Errorf("kind = %q, ожидалось %q", got, vkCallsFailureVKAnonDisabled)
	}
	if !strings.Contains(err.Error(), "ok.ru/joincall/") || !strings.Contains(err.Error(), "9005") {
		t.Errorf("текст ошибки должен указывать ОК-ссылку и код: %v", err)
	}
	if st, msg := classifyHashCheckError(err); st != "dead" || !strings.Contains(msg, "ОК-ссылк") {
		t.Errorf("classifyHashCheckError = (%q, %q), ожидалось dead-с-подсказкой", st, msg)
	}

	// 960 + текст — тоже распознаётся.
	if _, ok := asVKAnonymousDisabledError(vkCallsAPIError(mkResp(960, "Call requires auth: anonymous calls are disabled"))); !ok {
		t.Fatal("960 с текстом про анонимный вход не распознан")
	}
	// 960 — специализированный код, распознаётся и без текста.
	if _, ok := asVKAnonymousDisabledError(vkCallsAPIError(mkResp(960, ""))); !ok {
		t.Fatal("960 должен распознаваться как закрытый анонимный вход")
	}
	// 9005 + «requires auth» (без точной фразы про anonymous) — распознаётся.
	if _, ok := asVKAnonymousDisabledError(vkCallsAPIError(mkResp(9005, "Call requires auth"))); !ok {
		t.Fatal("9005 с «requires auth» не распознан")
	}

	// Распознавание по тексту, если код не 960/9005.
	if _, ok := asVKAnonymousDisabledError(vkCallsAPIError(mkResp(100, "Error: anonymous calls are disabled"))); !ok {
		t.Fatal("распознавание по тексту «anonymous calls are disabled» не сработало")
	}

	// 9005 БЕЗ текста про анонимный вход — прежняя трактовка (диапазон 9000-9999
	// не меняем: это CallUnavailableError «call not found»).
	legacy := vkCallsAPIError(mkResp(9005, "Call not found"))
	callErr, isCall := asCallUnavailableError(legacy)
	if !isCall {
		t.Fatalf("9005 без anon-текста должен остаться CallUnavailableError, получено %v", legacy)
	}
	if callErr.Code != 9005 {
		t.Errorf("код CallUnavailableError = %d", callErr.Code)
	}

	// 951/954 — как раньше.
	for _, code := range []int{951, 954} {
		if _, isCall := asCallUnavailableError(vkCallsAPIError(mkResp(code, "invalid join link"))); !isCall {
			t.Fatalf("код %d должен остаться CallUnavailableError", code)
		}
	}

	// Сетевая ошибка не фатальна.
	if isFatalCallCredsError(errors.New("network unreachable")) {
		t.Fatal("сетевая ошибка не должна быть фатальной для пула")
	}
	// Обёрнутая в vkCallsFailure ошибка всё равно фатальна (errors.As через Unwrap).
	wrapped := newVKCallsFailure("step2 messages.getCallPreview", vkCallsFailureVKAnonDisabled, err)
	if !isFatalCallCredsError(wrapped) {
		t.Fatal("обёрнутый VKAnonymousDisabledError должен быть фатальным")
	}
}

// TestFetchVkCredsDispatchesOKLink проверяет диспетчер fetchVkCreds: ОК-ссылка
// идёт в ОК-путь (даже в account-режиме), VK-хеш ОК-путь не трогает, а ошибка
// ОК-пути не уходит в VK-fallback.
func TestFetchVkCredsDispatchesOKLink(t *testing.T) {
	prevMode := getVkAuthMode()
	setVkAuthMode("account")
	t.Cleanup(func() { setVkAuthMode(prevMode) })

	prevOKCreds := okCallsCredsFunc
	t.Cleanup(func() { okCallsCredsFunc = prevOKCreds })

	okLink := "https://ok.ru/joincall/AbCdEf12"
	okCalls := 0
	okCallsCredsFunc = func(_ context.Context, link string, _ int) (string, string, []string, error) {
		okCalls++
		if !isOKCallLink(link) {
			t.Fatalf("ОК-путь получил не ОК-ссылку: %q", link)
		}
		return "ok-user", "ok-pass", []string{"1.2.3.4:19302"}, nil
	}

	user, pass, addrs, err := fetchVkCreds(context.Background(), okLink, 1)
	if err != nil {
		t.Fatalf("fetchVkCreds(ОК-ссылка): %v", err)
	}
	if user != "ok-user" || pass != "ok-pass" || len(addrs) != 1 || addrs[0] != "1.2.3.4:19302" {
		t.Fatalf("fetchVkCreds(ОК-ссылка) = (%q, %q, %v)", user, pass, addrs)
	}
	if okCalls != 1 {
		t.Fatalf("ОК-путь вызван %d раз, ожидалось 1", okCalls)
	}

	// VK-хеш ОК-путь не трогает: в account-режиме берутся инъецированные креды
	// (без сети).
	const vkHash = "VkHash123456"
	injectTurnCreds(vkHash, "acc-user", "acc-pass", []string{"turn:5.6.7.8:3478"})
	user, pass, addrs, err = fetchVkCreds(context.Background(), vkHash, 2)
	if err != nil {
		t.Fatalf("fetchVkCreds(VK-хеш, account): %v", err)
	}
	if user != "acc-user" || pass != "acc-pass" || len(addrs) != 1 || addrs[0] != "5.6.7.8:3478" {
		t.Fatalf("fetchVkCreds(VK-хеш, account) = (%q, %q, %v)", user, pass, addrs)
	}
	if okCalls != 1 {
		t.Fatalf("ОК-путь дёрнулся для VK-хеша (%d вызовов)", okCalls)
	}

	// Ошибка ОК-пути — терминальная: VK/account-fallback недопустим, хотя креды
	// для этой ссылки инъецированы.
	failLink := "https://ok.ru/joincall/DeadBeef01"
	injectTurnCreds(failLink, "should-not", "be-used", []string{"turn:9.9.9.9:3478"})
	okCallsCredsFunc = func(_ context.Context, _ string, _ int) (string, string, []string, error) {
		return "", "", nil, errors.New("OK boom")
	}
	if _, _, _, err := fetchVkCreds(context.Background(), failLink, 3); err == nil {
		t.Fatal("ошибка ОК-пути не должна приводить к VK-fallback")
	} else if !strings.Contains(err.Error(), "OK boom") {
		t.Fatalf("ожидалась ошибка ОК-пути, получено: %v", err)
	}
}

// TestOKCallsDecodeBody проверяет распаковку ответов ОК: мы сами отправляем
// Chrome-овский Accept-Encoding, поэтому fhttp тело не распаковывает.
func TestOKCallsDecodeBody(t *testing.T) {
	const plain = "<html>звонок</html>"

	gzipBuf := &bytes.Buffer{}
	gw := gzip.NewWriter(gzipBuf)
	if _, err := gw.Write([]byte(plain)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	deflateBuf := &bytes.Buffer{}
	zw := zlib.NewWriter(deflateBuf)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatalf("deflate write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("deflate close: %v", err)
	}

	brBuf := &bytes.Buffer{}
	bw := brotli.NewWriter(brBuf)
	if _, err := bw.Write([]byte(plain)); err != nil {
		t.Fatalf("brotli write: %v", err)
	}
	if err := bw.Close(); err != nil {
		t.Fatalf("brotli close: %v", err)
	}

	zstdBuf := &bytes.Buffer{}
	zsw, err := zstd.NewWriter(zstdBuf)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	if _, err := zsw.Write([]byte(plain)); err != nil {
		t.Fatalf("zstd write: %v", err)
	}
	if err := zsw.Close(); err != nil {
		t.Fatalf("zstd close: %v", err)
	}

	cases := []struct {
		name     string
		encoding string
		raw      []byte
	}{
		{name: "без сжатия", encoding: "", raw: []byte(plain)},
		{name: "identity", encoding: "identity", raw: []byte(plain)},
		{name: "gzip", encoding: "gzip", raw: gzipBuf.Bytes()},
		{name: "deflate", encoding: "deflate", raw: deflateBuf.Bytes()},
		{name: "brotli", encoding: "br", raw: brBuf.Bytes()},
		{name: "zstd", encoding: "zstd", raw: zstdBuf.Bytes()},
	}
	for _, tc := range cases {
		got, err := okCallsDecodeBody(tc.raw, tc.encoding)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(got) != plain {
			t.Fatalf("%s: тело = %q", tc.name, got)
		}
	}

	if _, err := okCallsDecodeBody([]byte(plain), "br, gzip"); err == nil {
		t.Fatal("испорченное тело должно давать ошибку распаковки")
	}
	if _, err := okCallsDecodeBody([]byte(plain), "unknown-encoding"); err == nil {
		t.Fatal("неизвестный Content-Encoding должен давать ошибку")
	}
}

// TestOKCallsHTTPStatusError проверяет классификацию HTTP-статусов ОК:
// 404/410 — недействительная ссылка (фатально), 5xx — сетевая ошибка (retry).
func TestOKCallsHTTPStatusError(t *testing.T) {
	for _, status := range []int{404, 410} {
		err := okCallsHTTPStatusError("step1 landing", status)
		if _, ok := asCallUnavailableError(err); !ok {
			t.Fatalf("HTTP %d должен давать CallUnavailableError, получено %v", status, err)
		}
		if !isFatalCallCredsError(err) {
			t.Fatalf("HTTP %d должен быть фатальным для пула", status)
		}
		if st, _ := classifyHashCheckError(err); st != "dead" {
			t.Fatalf("HTTP %d должен классифицироваться как dead, получено %q", status, st)
		}
	}
	for _, status := range []int{200, 302} {
		if err := okCallsHTTPStatusError("step1 landing", status); err != nil {
			t.Fatalf("HTTP %d не должен быть ошибкой: %v", status, err)
		}
	}
	if err := okCallsHTTPStatusError("step2 anonymJoinCall", 500); err == nil {
		t.Fatal("HTTP 500 должен быть ошибкой")
	} else if isFatalCallCredsError(err) {
		t.Fatal("HTTP 500 не должен быть фатальной ошибкой (это сетевой сбой)")
	}
}

// TestOKCallPathRejectsInvalidLink проверяет, что ОК-путь без сети отбраковывает
// не-ОК ссылку как фатальную (CallUnavailableError).
func TestOKCallPathRejectsInvalidLink(t *testing.T) {
	_, _, _, err := getVKCredsViaOKCallsPath(context.Background(), "https://example.com/joincall/AbCdEf12", 42)
	if _, ok := asCallUnavailableError(err); !ok {
		t.Fatalf("ожидался CallUnavailableError, получено: %v", err)
	}
	if !isFatalCallCredsError(err) {
		t.Fatal("некорректная ОК-ссылка должна быть фатальной для хеша")
	}
}
