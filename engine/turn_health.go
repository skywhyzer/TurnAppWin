package main

// turnHealth — короткоживущая health-таблица TURN-эндпоинтов (host:port +
// транспорт). В отличие от hashPool (пул VK-звонков с необратимым failover по
// хешу), здесь ошибка TURN-адреса — временная: адрес «остывает» на
// turnHealthCooldown и снова считается живым, когда TTL истёк. Логика
// повторяет dns_chain.go (failedUntil/order/markFailed/markOK), но ключ —
// TURN-адрес, а не DNS-сервер.
//
// Таблица нужна для двух вещей:
//   - selectTurnTarget сначала перебирает живые адреса, «остывающие» — только
//     если живых не осталось;
//   - серия UDP-отказов на одном адресе (turnTCPFallbackAfterUDPFails)
//     включает одну попытку TCP на тот же адрес (см. RunSession).

import (
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// turnHealthCooldown — сколько адрес считается «мёртвым» после ошибки
	// dial/Allocate/data. 45 с — в пределах требуемых 30–60 с.
	turnHealthCooldown = 45 * time.Second
	// turnFallbackAfterFails — сколько подряд отказов по одному транспорту
	// нужно на адресе, чтобы попробовать альтернативный транспорт (UDP<->TCP).
	turnFallbackAfterFails = 2
	// turnTCPFallbackAfterUDPFails — алиас для обратной совместимости тестов.
	turnTCPFallbackAfterUDPFails = turnFallbackAfterFails
	// maxPinnedTurnTTL — максимальный TTL закреплённого TURN-хоста.
	maxPinnedTurnTTL = 10 * time.Minute
)

// turnHealthKey — адрес вместе с транспортом: один и тот же host:port по UDP
// и по TCP — разные эндпоинты, и «мёртвый UDP» не должен охлаждать TCP.
type turnHealthKey struct {
	addr      string
	transport string
}

type turnHealth struct {
	mu               sync.Mutex
	cooldown         time.Duration
	now              func() time.Time
	failedUntilAlloc map[turnHealthKey]time.Time
	failedUntilData  map[turnHealthKey]time.Time
	udpFails         map[string]int // серия UDP-отказов по host:port
	tcpFails         map[string]int // серия TCP-отказов по host:port
	pinnedHost       string
	pinnedUntil      time.Time
}

// turnHealthEntry — снимок состояния одного TURN-эндпоинта для диагностики.
type turnHealthEntry struct {
	Addr            string
	Transport       string
	AllocCoolingSec int
	DataCoolingSec  int
	UDPFails        int
	TCPFails        int
}

// turnHealthSnapshot — консистентный срез состояния turnHealth без секретов.
type turnHealthSnapshot struct {
	PinnedHost string
	Entries    []turnHealthEntry
}

func newTurnHealth() *turnHealth {
	return newTurnHealthWithClock(time.Now)
}

// newTurnHealthWithClock — вариант с инъекцией часов для тестов.
func newTurnHealthWithClock(now func() time.Time) *turnHealth {
	if now == nil {
		now = time.Now
	}
	return &turnHealth{
		cooldown:         turnHealthCooldown,
		now:              now,
		failedUntilAlloc: make(map[turnHealthKey]time.Time),
		failedUntilData:  make(map[turnHealthKey]time.Time),
		udpFails:         make(map[string]int),
		tcpFails:         make(map[string]int),
	}
}

func (h *turnHealth) key(t turnTarget) turnHealthKey {
	return turnHealthKey{addr: t.Addr, transport: t.Transport}
}

func (h *turnHealth) incFailStreakLocked(t turnTarget) {
	switch t.Transport {
	case turnTransportUDP:
		h.udpFails[t.Addr]++
	case turnTransportTCP:
		h.tcpFails[t.Addr]++
	}
}

func (h *turnHealth) resetFailStreakLocked(t turnTarget) {
	switch t.Transport {
	case turnTransportUDP:
		h.udpFails[t.Addr] = 0
	case turnTransportTCP:
		h.tcpFails[t.Addr] = 0
	}
}

// isCooling — адрес сейчас в alloc- или data-cooldown после ошибки.
func (h *turnHealth) isCooling(t turnTarget) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	k := h.key(t)
	return now.Before(h.failedUntilAlloc[k]) || now.Before(h.failedUntilData[k])
}

// isDataCooling — адрес сейчас в data-cooldown (не прошёл data-path).
func (h *turnHealth) isDataCooling(t turnTarget) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now().Before(h.failedUntilData[h.key(t)])
}

func (h *turnHealth) markBucketFailed(bucket map[turnHealthKey]time.Time, t turnTarget) (first bool, cooldown time.Duration) {
	h.mu.Lock()
	now := h.now()
	k := h.key(t)
	prev := bucket[k]
	first = prev.IsZero() || !now.Before(prev)
	bucket[k] = now.Add(h.cooldown)
	h.incFailStreakLocked(t)
	cooldown = h.cooldown
	h.mu.Unlock()
	return first, cooldown
}

// markAllocFailed помечает эндпоинт мёртвым по alloc-каналу на cooldown и
// увеличивает серию отказов соответствующего транспорта.
func (h *turnHealth) markAllocFailed(t turnTarget, err error) {
	if h == nil {
		return
	}
	first, cooldown := h.markBucketFailed(h.failedUntilAlloc, t)
	if first {
		log.Printf("[TURN Health] %s (%s) не отвечает (alloc): %v — охлаждаем на %v",
			t.Addr, t.Transport, err, cooldown)
	}
}

// markDataFailed помечает эндпоинт мёртвым по data-каналу на cooldown и
// увеличивает серию отказов соответствующего транспорта.
func (h *turnHealth) markDataFailed(t turnTarget, err error) {
	if h == nil {
		return
	}
	first, cooldown := h.markBucketFailed(h.failedUntilData, t)
	if first {
		log.Printf("[TURN Health] %s (%s) не отвечает: %v — охлаждаем на %v",
			t.Addr, t.Transport, err, cooldown)
	}
}

// markAllocOK снимает только alloc-cooldown с эндпоинта. Data-cooldown и
// счётчики отказов не сбрасываются, пока не подтверждён реальный data-path.
func (h *turnHealth) markAllocOK(t turnTarget) {
	if h == nil {
		return
	}
	h.mu.Lock()
	delete(h.failedUntilAlloc, h.key(t))
	h.mu.Unlock()
}

// markDataOK снимает alloc- и data-cooldown с эндпоинта и сбрасывает серию
// отказов соответствующего транспорта.
func (h *turnHealth) markDataOK(t turnTarget) {
	if h == nil {
		return
	}
	h.mu.Lock()
	k := h.key(t)
	delete(h.failedUntilAlloc, k)
	delete(h.failedUntilData, k)
	h.resetFailStreakLocked(t)
	h.mu.Unlock()
}

// markFailed — обёртка обратной совместимости, делегирует в markDataFailed.
func (h *turnHealth) markFailed(t turnTarget, err error) {
	h.markDataFailed(t, err)
}

// markOK — обёртка обратной совместимости, делегирует в markDataOK.
func (h *turnHealth) markOK(t turnTarget) {
	h.markDataOK(t)
}

// shouldFallbackTransport симметрично проверяет, накопилась ли на адресе серия
// отказов текущего транспорта (UDP->TCP или TCP->UDP).
func (h *turnHealth) shouldFallbackTransport(t turnTarget) (string, bool) {
	if h == nil {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if t.Transport == turnTransportUDP && h.udpFails[t.Addr] >= turnFallbackAfterFails {
		return turnTransportTCP, true
	}
	if t.Transport == turnTransportTCP && h.tcpFails[t.Addr] >= turnFallbackAfterFails {
		return turnTransportUDP, true
	}
	return "", false
}

// shouldFallbackToTCP — совместимый с прежними тестами метод для UDP->TCP.
func (h *turnHealth) shouldFallbackToTCP(t turnTarget) bool {
	if t.Transport != turnTransportUDP {
		return false
	}
	alt, ok := h.shouldFallbackTransport(t)
	return ok && alt == turnTransportTCP
}

// udpFailStreak — текущая серия UDP-отказов по адресу.
func (h *turnHealth) udpFailStreak(addr string) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.udpFails[addr]
}

// tcpFailStreak — текущая серия TCP-отказов по адресу.
func (h *turnHealth) tcpFailStreak(addr string) int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tcpFails[addr]
}

// allDataCooling возвращает true, если targets не пуст и каждый кандидат в нём
// сейчас находится в data-cooldown.
func (h *turnHealth) allDataCooling(targets []turnTarget) bool {
	if h == nil || len(targets) == 0 {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	for _, t := range targets {
		if !now.Before(h.failedUntilData[h.key(t)]) {
			return false
		}
	}
	return true
}

// reset полностью очищает накопленное состояние здоровья и закреплённый хост.
func (h *turnHealth) reset() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.failedUntilAlloc)
	clear(h.failedUntilData)
	clear(h.udpFails)
	clear(h.tcpFails)
	h.pinnedHost = ""
	h.pinnedUntil = time.Time{}
}

func normalizePinnedHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	return host
}

// pinHost закрепляет предпочтительный TURN-хост на срок ttl (по умолчанию и
// сверху ограничено maxPinnedTurnTTL). Пустой host снимает закрепление.
func (h *turnHealth) pinHost(host string, ttl time.Duration) {
	if h == nil {
		return
	}
	host = normalizePinnedHost(host)
	h.mu.Lock()
	defer h.mu.Unlock()
	if host == "" {
		h.pinnedHost = ""
		h.pinnedUntil = time.Time{}
		return
	}
	if ttl <= 0 || ttl > maxPinnedTurnTTL {
		ttl = maxPinnedTurnTTL
	}
	h.pinnedHost = host
	h.pinnedUntil = h.now().Add(ttl)
}

// pinned возвращает активный закреплённый хост или "", если TTL истёк.
func (h *turnHealth) pinned() string {
	if h == nil {
		return ""
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pinnedHost != "" && h.now().Before(h.pinnedUntil) {
		return h.pinnedHost
	}
	return ""
}

// orderTargets стабильно переставляет кандидатов по приоритетным корзинам:
//  1. живые цели, совпадающие с активным pinnedHost;
//  2. остальные живые цели;
//  3. цели только в alloc-cooldown;
//  4. цели в data-cooldown (в самом конце как последний шанс).
func (h *turnHealth) orderTargets(targets []turnTarget) []turnTarget {
	if h == nil || len(targets) <= 1 {
		return targets
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	pinned := ""
	if h.pinnedHost != "" && now.Before(h.pinnedUntil) {
		pinned = h.pinnedHost
	}

	pinnedAlive := make([]turnTarget, 0, len(targets))
	alive := make([]turnTarget, 0, len(targets))
	allocOnly := make([]turnTarget, 0, len(targets))
	dataCooling := make([]turnTarget, 0, len(targets))

	for _, t := range targets {
		k := h.key(t)
		isData := now.Before(h.failedUntilData[k])
		if isData {
			dataCooling = append(dataCooling, t)
			continue
		}
		isAlloc := now.Before(h.failedUntilAlloc[k])
		if isAlloc {
			allocOnly = append(allocOnly, t)
			continue
		}
		if pinned != "" {
			if host, _, err := splitHostPortDefault(t.Addr, ""); err == nil && strings.EqualFold(host, pinned) {
				pinnedAlive = append(pinnedAlive, t)
				continue
			}
		}
		alive = append(alive, t)
	}

	out := make([]turnTarget, 0, len(targets))
	out = append(out, pinnedAlive...)
	out = append(out, diversifyTargetsBySubnet(alive)...)
	out = append(out, diversifyTargetsBySubnet(allocOnly)...)
	out = append(out, diversifyTargetsBySubnet(dataCooling)...)
	return out
}

func remainingCoolingSec(now, until time.Time) int {
	if !now.Before(until) {
		return 0
	}
	rem := until.Sub(now)
	return int((rem + time.Second - 1) / time.Second)
}

// snapshot возвращает детерминированный срез текущего состояния здоровья.
func (h *turnHealth) snapshot() turnHealthSnapshot {
	if h == nil {
		return turnHealthSnapshot{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	now := h.now()
	snap := turnHealthSnapshot{}
	if h.pinnedHost != "" && now.Before(h.pinnedUntil) {
		snap.PinnedHost = h.pinnedHost
	}

	keys := make(map[turnHealthKey]struct{})
	for k, until := range h.failedUntilAlloc {
		if now.Before(until) {
			keys[k] = struct{}{}
		}
	}
	for k, until := range h.failedUntilData {
		if now.Before(until) {
			keys[k] = struct{}{}
		}
	}
	for addr, fails := range h.udpFails {
		if fails > 0 {
			keys[turnHealthKey{addr: addr, transport: turnTransportUDP}] = struct{}{}
		}
	}
	for addr, fails := range h.tcpFails {
		if fails > 0 {
			keys[turnHealthKey{addr: addr, transport: turnTransportTCP}] = struct{}{}
		}
	}

	snap.Entries = make([]turnHealthEntry, 0, len(keys))
	for k := range keys {
		entry := turnHealthEntry{
			Addr:            k.addr,
			Transport:       k.transport,
			AllocCoolingSec: remainingCoolingSec(now, h.failedUntilAlloc[k]),
			DataCoolingSec:  remainingCoolingSec(now, h.failedUntilData[k]),
		}
		switch k.transport {
		case turnTransportUDP:
			entry.UDPFails = h.udpFails[k.addr]
		case turnTransportTCP:
			entry.TCPFails = h.tcpFails[k.addr]
		}
		snap.Entries = append(snap.Entries, entry)
	}

	sort.Slice(snap.Entries, func(i, j int) bool {
		if snap.Entries[i].Addr != snap.Entries[j].Addr {
			return snap.Entries[i].Addr < snap.Entries[j].Addr
		}
		return snap.Entries[i].Transport < snap.Entries[j].Transport
	})
	return snap
}

// formatCompact формирует компактную диагностическую сводку без секретов.
func (s turnHealthSnapshot) formatCompact() string {
	var parts []string
	if s.PinnedHost != "" {
		parts = append(parts, "pinned="+s.PinnedHost)
	}
	for _, e := range s.Entries {
		details := []string{e.Transport}
		if e.AllocCoolingSec > 0 {
			details = append(details, fmt.Sprintf("alloc=%ds", e.AllocCoolingSec))
		}
		if e.DataCoolingSec > 0 {
			details = append(details, fmt.Sprintf("data=%ds", e.DataCoolingSec))
		}
		fails := e.UDPFails
		if e.Transport == turnTransportTCP {
			fails = e.TCPFails
		}
		if fails > 0 {
			details = append(details, fmt.Sprintf("fails=%d", fails))
		}
		parts = append(parts, fmt.Sprintf("%s(%s)", e.Addr, strings.Join(details, " ")))
	}
	return strings.Join(parts, "; ")
}
