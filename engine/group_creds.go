package main

// Реестр живых WorkerGroup и доставка им свежих TURN-кредов.
//
// Каждая группа воркеров держит одну пару (currentHash, creds) и подхватывает
// её из этого реестра на каждой итерации воркера. Раньше пришедшие извне
// креды (CREDS_RELOAD_CACHE / CREDS_REFRESH / фоновый refresh) обновляли только
// injectedCredsByLink и hashPool, а воркеры продолжали работать со снимком,
// сделанным при старте группы: после ротации пула у минтера код A оставался
// в группе навсегда, и поток не мог переподключиться (P0-1/P0-2).

import (
	"log"
	"sync"
)

// activeWorkerGroup — живая группа воркеров с общими TURN-кредами. Поля
// защищены credsMu: воркеры читают снимок на каждой итерации, а апдейтер
// (stdin-команда или фоновый refresher) заменяет hash/creds целиком.
type activeWorkerGroup struct {
	credsMu     sync.RWMutex
	creds       *Credentials
	currentHash string
	streamID    int
}

func newActiveWorkerGroup(hash string, creds *Credentials, streamID int) *activeWorkerGroup {
	return &activeWorkerGroup{creds: creds, currentHash: hash, streamID: streamID}
}

// snapshot возвращает согласованную пару (hash, копия кредов) для одной
// итерации воркера: копия нужна, чтобы апдейтер мог заменить creds целиком,
// пока воркер работает с текущей сессией.
func (g *activeWorkerGroup) snapshot() (string, Credentials) {
	g.credsMu.RLock()
	defer g.credsMu.RUnlock()
	if g.creds == nil {
		return g.currentHash, Credentials{}
	}
	c := *g.creds
	c.TurnURLs = cloneStringSlice(g.creds.TurnURLs)
	return g.currentHash, c
}

func (g *activeWorkerGroup) hash() string {
	g.credsMu.RLock()
	defer g.credsMu.RUnlock()
	return g.currentHash
}

func (g *activeWorkerGroup) replace(hash string, creds *Credentials) {
	g.credsMu.Lock()
	g.currentHash = hash
	if creds != nil {
		g.creds = creds
	}
	var turnURLs []string
	if creds != nil {
		turnURLs = cloneStringSlice(creds.TurnURLs)
	}
	g.credsMu.Unlock()
	// Новые TURN-relay должны успеть получить bypass-маршрут до того, как
	// воркеры пойдут через них (Windows -mode wintun). Хук неблокирующий.
	notifyTurnTargetsChanged(turnURLs)
}

func (g *activeWorkerGroup) setHash(hash string) {
	g.credsMu.Lock()
	g.currentHash = hash
	g.credsMu.Unlock()
}

var activeWorkerGroups = struct {
	mu     sync.Mutex
	nextID uint64
	groups map[uint64]*activeWorkerGroup
}{
	groups: make(map[uint64]*activeWorkerGroup),
}

// registerActiveWorkerGroup ставит группу в реестр; id нужен для снятия.
func registerActiveWorkerGroup(g *activeWorkerGroup) uint64 {
	activeWorkerGroups.mu.Lock()
	defer activeWorkerGroups.mu.Unlock()
	activeWorkerGroups.nextID++
	id := activeWorkerGroups.nextID
	activeWorkerGroups.groups[id] = g
	return id
}

func unregisterActiveWorkerGroup(id uint64) {
	activeWorkerGroups.mu.Lock()
	delete(activeWorkerGroups.groups, id)
	activeWorkerGroups.mu.Unlock()
}

func activeWorkerGroupCount() int {
	activeWorkerGroups.mu.Lock()
	defer activeWorkerGroups.mu.Unlock()
	return len(activeWorkerGroups.groups)
}

// applyCredsToActiveGroups доставляет свежие креды всем живым группам: каждая
// группа переключается на свой текущий код, если он ещё есть в новом пуле, иначе
// на первый код пула. StreamCredentialsCache группы инвалидируется, чтобы
// следующая итерация воркера гарантированно пошла за свежими кредами, а не
// взяла устаревший снимок из кэша.
//
// Возвращает число обновлённых групп (для логов/тестов).
func applyCredsToActiveGroups(codes []string) int {
	fresh := make([]string, 0, len(codes))
	seen := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		code = normalizeVKJoinHash(code)
		if code == "" {
			continue
		}
		if _, ok := seen[code]; ok {
			continue
		}
		seen[code] = struct{}{}
		fresh = append(fresh, code)
	}
	if len(fresh) == 0 {
		return 0
	}

	activeWorkerGroups.mu.Lock()
	groups := make([]*activeWorkerGroup, 0, len(activeWorkerGroups.groups))
	for _, g := range activeWorkerGroups.groups {
		groups = append(groups, g)
	}
	activeWorkerGroups.mu.Unlock()

	pool := currentGlobalHashPool()
	firstAlive := ""
	for _, code := range fresh {
		if pool == nil || !pool.isFailed(code) {
			firstAlive = code
			break
		}
	}
	if firstAlive == "" {
		firstAlive = fresh[0]
	}

	updated := 0
	for _, g := range groups {
		cur := g.hash()
		next := cur
		if _, ok := seen[cur]; !ok || (pool != nil && pool.isFailed(cur)) {
			next = firstAlive
		}
		user, pass, urls, ok := getInjectedTurnCreds(next)
		if !ok || user == "" || pass == "" || len(urls) == 0 {
			continue
		}
		g.replace(next, &Credentials{
			User:          user,
			Pass:          pass,
			TurnURLs:      urls,
			CacheStreamID: g.streamID,
		})
		getStreamCache(g.streamID).invalidate(g.streamID)
		updated++
		if next != cur {
			log.Printf("[CREDS] группа (stream %d) переключена на звонок %s..., TURN urls=%d", g.streamID, shortLink(next), len(urls))
		} else {
			log.Printf("[CREDS] группа (stream %d) получила обновлённые креды для %s..., TURN urls=%d", g.streamID, shortLink(next), len(urls))
		}
	}
	return updated
}
