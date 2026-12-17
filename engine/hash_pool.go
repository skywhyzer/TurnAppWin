package main

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
)

type hashSlot struct {
	hash   string
	failed bool
	reason string
}

// hashPool координирует список VK-звонков на время активной сессии:
// закрепляет рабочий звонок за группой, при фатальном отказе исключает
// нерабочий звонок из пула на текущую сессию и переключает группу на следующий.
type hashPool struct {
	mu        sync.Mutex
	slots     []hashSlot
	exhausted bool
}

func newHashPool(hashes []string) *hashPool {
	slots := make([]hashSlot, 0, len(hashes))
	for _, h := range hashes {
		if h == "" {
			continue
		}
		slots = append(slots, hashSlot{hash: h})
	}
	return &hashPool{slots: slots}
}

// updateSlots replaces the pool with a fresh list of invite codes, keeping the
// "failed" mark for codes that survived the refresh. Used when the credential
// minter rotates its call pool: the client gets new codes without a restart.
func (p *hashPool) updateSlots(codes []string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	failed := make(map[string]string, len(p.slots))
	for _, slot := range p.slots {
		if slot.failed {
			failed[slot.hash] = slot.reason
		}
	}
	slots := make([]hashSlot, 0, len(codes))
	for _, code := range codes {
		if code == "" {
			continue
		}
		slot := hashSlot{hash: code}
		if reason, ok := failed[code]; ok {
			slot.failed = true
			slot.reason = reason
		}
		slots = append(slots, slot)
	}
	if len(slots) == 0 {
		return
	}
	p.slots = slots
	p.exhausted = false
}

// globalHashPool is the pool of the running session, so a credential refresh can
// hand the client the minter's new invite codes without a restart.
var globalHashPool atomic.Pointer[hashPool]

func setGlobalHashPool(pool *hashPool) { globalHashPool.Store(pool) }

func currentGlobalHashPool() *hashPool { return globalHashPool.Load() }

// pickForGroup выбирает рабочий звонок для группы groupIndex.
// Если предпочтительный слот уже помечен нерабочим, берётся первый живой из пула.
func (p *hashPool) pickForGroup(groupIndex int) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.slots) == 0 {
		return "", false
	}
	pref := groupIndex
	if pref < 0 {
		pref = 0
	}
	pref %= len(p.slots)
	if !p.slots[pref].failed {
		return p.slots[pref].hash, true
	}
	for i := 0; i < len(p.slots); i++ {
		idx := (pref + i) % len(p.slots)
		if !p.slots[idx].failed {
			return p.slots[idx].hash, true
		}
	}
	return "", false
}

// isFailed сообщает, помечен ли указанный звонок как нерабочий в пуле.
func (p *hashPool) isFailed(hash string) bool {
	if p == nil || hash == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, slot := range p.slots {
		if slot.hash == hash {
			return slot.failed
		}
	}
	return false
}

// rotateToNextAlive мягко переключает на следующий не-failed звонок после cur
// (с обёртыванием по кругу), НЕ помечая cur как failed. Возвращает ("", false),
// если другого живого звонка в пуле нет.
func (p *hashPool) rotateToNextAlive(cur string) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.slots) <= 1 {
		return "", false
	}
	curIdx := -1
	for i := range p.slots {
		if p.slots[i].hash == cur {
			curIdx = i
			break
		}
	}
	start := 0
	if curIdx >= 0 {
		start = (curIdx + 1) % len(p.slots)
	}
	for i := 0; i < len(p.slots); i++ {
		idx := (start + i) % len(p.slots)
		slot := p.slots[idx]
		if slot.hash == cur {
			continue
		}
		if !slot.failed {
			return slot.hash, true
		}
	}
	return "", false
}

// markFailedAndNext помечает failedHash как нерабочий и возвращает следующий живой
// звонок из пула. При первом отказе звонка печатает HASH_FAILED, при переключении —
// HASH_SWITCHED, при исчерпании всего пула — HASH_POOL_EXHAUSTED.
func (p *hashPool) markFailedAndNext(failedHash, reason string) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	failedIdx := -1
	newlyFailed := false
	for i := range p.slots {
		if p.slots[i].hash == failedHash {
			failedIdx = i
			if !p.slots[i].failed {
				p.slots[i].failed = true
				p.slots[i].reason = reason
				newlyFailed = true
			}
			break
		}
	}
	if newlyFailed {
		cleanReason := sanitizeHashCheckMessage(reason)
		fmt.Printf("HASH_FAILED|%s|%s\n", failedHash, cleanReason)
		log.Printf("[VK Pool] Звонок %s помечен нерабочим: %s", shortLink(failedHash), cleanReason)
	}

	if len(p.slots) == 0 {
		return "", false
	}
	start := 0
	if failedIdx >= 0 {
		start = (failedIdx + 1) % len(p.slots)
	}
	for i := 0; i < len(p.slots); i++ {
		idx := (start + i) % len(p.slots)
		if !p.slots[idx].failed {
			nextHash := p.slots[idx].hash
			if newlyFailed {
				fmt.Printf("HASH_SWITCHED|%s|%s\n", failedHash, nextHash)
				log.Printf("[VK Pool] Переключение на запасной звонок: %s -> %s", shortLink(failedHash), shortLink(nextHash))
			}
			return nextHash, true
		}
	}

	if !p.exhausted {
		p.exhausted = true
		fmt.Printf("HASH_POOL_EXHAUSTED|%s\n", sanitizeHashCheckMessage(reason))
		log.Printf("[VK Pool] Все звонки в пуле оказались нерабочими (%s)", sanitizeHashCheckMessage(reason))
	}
	return "", false
}

func isFatalCallCredsError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := asCallUnavailableError(err); ok {
		return true
	}
	// VK закрыл анонимный вход в звонки: VK-хеш нерабочий навсегда, пул должен
	// пометить его HASH_FAILED и переключиться на следующий (нужна ОК-ссылка).
	if _, ok := asVKAnonymousDisabledError(err); ok {
		return true
	}
	var vkErr *vkCallsVKAPIError
	if errors.As(err, &vkErr) {
		if vkErr.Code == 951 || vkErr.Code == 954 || (vkErr.Code >= 9000 && vkErr.Code <= 9999) {
			return true
		}
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "call not found") ||
		strings.Contains(text, "invalid join link") ||
		strings.Contains(text, "callunavailable") ||
		strings.Contains(text, "хеш мёртв") ||
		strings.Contains(text, "anonymous calls are disabled") ||
		strings.Contains(text, "анонимный вход")
}
