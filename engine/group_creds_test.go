package main

import (
	"testing"
	"time"
)

// Реестр активных групп: апдейт меняет creds/currentHash группы и
// инвалидирует её StreamCredentialsCache, чтобы воркер увидел новые креды на
// следующей итерации (P0-1).
func TestApplyCredsToActiveGroupsUpdatesHashCredsAndCache(t *testing.T) {
	const (
		oldCode   = "GroupOldCode_1"
		newCode   = "GroupNewCode_1"
		streamID  = 3300
		oldTurnIP = "1.1.1.1:3478"
	)
	invalidateInjectedTurnCreds(oldCode)
	invalidateInjectedTurnCreds(newCode)
	defer invalidateInjectedTurnCreds(newCode)

	if !injectTurnCredsWithExpiry(newCode, "newuser", "newpass", []string{"turn:9.9.9.9:3478"}, time.Now().Add(time.Hour)) {
		t.Fatal("не удалось инжектировать новые креды для теста")
	}

	group := newActiveWorkerGroup(oldCode, &Credentials{
		User:          "olduser",
		Pass:          "oldpass",
		TurnURLs:      []string{"turn:" + oldTurnIP},
		CacheStreamID: streamID,
	}, streamID)
	id := registerActiveWorkerGroup(group)
	defer unregisterActiveWorkerGroup(id)

	// Группа уже успела положить в кэш старый набор — после апдейта он обязан
	// быть инвалидирован.
	cache := getStreamCache(streamID)
	cache.mutex.Lock()
	cache.creds = TurnCredentials{
		Username:    "olduser",
		ServerAddrs: []string{oldTurnIP},
		ExpiresAt:   time.Now().Add(time.Hour),
		Link:        oldCode,
	}
	cache.mutex.Unlock()

	if updated := applyCredsToActiveGroups([]string{newCode}); updated != 1 {
		t.Fatalf("обновлено групп: %d, want 1", updated)
	}

	hash, snap := group.snapshot()
	if hash != newCode {
		t.Fatalf("currentHash группы = %q, want %q", hash, newCode)
	}
	if snap.User != "newuser" || snap.Pass != "newpass" || len(snap.TurnURLs) != 1 || snap.TurnURLs[0] != "9.9.9.9:3478" {
		t.Fatalf("creds группы не обновились: %+v", snap)
	}

	cache.mutex.RLock()
	staleLink := cache.creds.Link
	cache.mutex.RUnlock()
	if staleLink == oldCode {
		t.Fatal("StreamCredentialsCache группы не инвалидирован — воркер возьмёт старые креды")
	}
}

// Если текущий код группы остался в новом пуле, группа сохраняет его и только
// обновляет user/pass/urls (не переключается на codes[0] зря).
func TestApplyCredsToActiveGroupsKeepsExistingHash(t *testing.T) {
	const (
		code   = "GroupKeepCode_1"
		stream = 3400
	)
	injectTurnCredsWithExpiry(code, "user2", "pass2", []string{"turn:7.7.7.7:3478"}, time.Now().Add(time.Hour))
	defer invalidateInjectedTurnCreds(code)

	group := newActiveWorkerGroup(code, &Credentials{
		User:          "user1",
		Pass:          "pass1",
		TurnURLs:      []string{"turn:1.2.3.4:3478"},
		CacheStreamID: stream,
	}, stream)
	id := registerActiveWorkerGroup(group)
	defer unregisterActiveWorkerGroup(id)

	if updated := applyCredsToActiveGroups([]string{"OtherCode_1", code}); updated != 1 {
		t.Fatalf("обновлено групп: %d, want 1", updated)
	}
	hash, snap := group.snapshot()
	if hash != code {
		t.Fatalf("currentHash группы переключён на %q, хотя текущий код в пуле", hash)
	}
	if snap.User != "user2" || snap.Pass != "pass2" {
		t.Fatalf("creds группы не обновились: %+v", snap)
	}
}

func TestApplyCredsToActiveGroupsIgnoresEmptyPool(t *testing.T) {
	if updated := applyCredsToActiveGroups(nil); updated != 0 {
		t.Fatalf("пустой пул не должен ничего обновлять, обновлено: %d", updated)
	}
	if updated := applyCredsToActiveGroups([]string{"", "  "}); updated != 0 {
		t.Fatalf("пул из пустых кодов не должен ничего обновлять, обновлено: %d", updated)
	}
}

func TestActiveWorkerGroupRegistryLifecycle(t *testing.T) {
	before := activeWorkerGroupCount()
	group := newActiveWorkerGroup("reg-code", &Credentials{User: "u", Pass: "p"}, 1)
	id := registerActiveWorkerGroup(group)
	if got := activeWorkerGroupCount(); got != before+1 {
		t.Fatalf("после регистрации групп: %d, want %d", got, before+1)
	}
	unregisterActiveWorkerGroup(id)
	if got := activeWorkerGroupCount(); got != before {
		t.Fatalf("после снятия групп: %d, want %d", got, before)
	}
}

func TestApplyCredsSkipsFailed(t *testing.T) {
	const (
		oldCode   = "GroupOldSkip_1"
		deadCode  = "GroupDeadSkip_1"
		aliveCode = "GroupAliveSkip_1"
		streamID  = 3500
	)
	origPool := currentGlobalHashPool()
	defer setGlobalHashPool(origPool)

	invalidateInjectedTurnCreds(oldCode)
	invalidateInjectedTurnCreds(deadCode)
	invalidateInjectedTurnCreds(aliveCode)
	defer invalidateInjectedTurnCreds(deadCode)
	defer invalidateInjectedTurnCreds(aliveCode)

	injectTurnCredsWithExpiry(deadCode, "u-dead", "p-dead", []string{"turn:192.0.2.10:3478"}, time.Now().Add(time.Hour))
	injectTurnCredsWithExpiry(aliveCode, "u-alive", "p-alive", []string{"turn:198.51.100.10:3478"}, time.Now().Add(time.Hour))

	pool := newHashPool([]string{deadCode, aliveCode})
	pool.markFailedAndNext(deadCode, "call not found")
	setGlobalHashPool(pool)

	group := newActiveWorkerGroup(oldCode, &Credentials{
		User:          "u-old",
		Pass:          "p-old",
		TurnURLs:      []string{"turn:203.0.113.10:3478"},
		CacheStreamID: streamID,
	}, streamID)
	id := registerActiveWorkerGroup(group)
	defer unregisterActiveWorkerGroup(id)

	if updated := applyCredsToActiveGroups([]string{deadCode, aliveCode}); updated != 1 {
		t.Fatalf("обновлено групп: %d, want 1", updated)
	}
	hash, snap := group.snapshot()
	if hash != aliveCode {
		t.Fatalf("group switched to %q, want %q (must skip failed %q)", hash, aliveCode, deadCode)
	}
	if snap.User != "u-alive" {
		t.Fatalf("group user = %q, want u-alive", snap.User)
	}

	// Если текущий код группы оказался в новом списке, но помечен failed в пуле — тоже переключаемся на живой.
	group.setHash(deadCode)
	if updated := applyCredsToActiveGroups([]string{deadCode, aliveCode}); updated != 1 {
		t.Fatalf("обновлено групп при failed cur: %d, want 1", updated)
	}
	if got := group.hash(); got != aliveCode {
		t.Fatalf("group with failed cur switched to %q, want %q", got, aliveCode)
	}

	// Если все коды в fresh помечены failed — fallback на fresh[0].
	pool.markFailedAndNext(aliveCode, "954")
	group.setHash(oldCode)
	if updated := applyCredsToActiveGroups([]string{deadCode, aliveCode}); updated != 1 {
		t.Fatalf("обновлено групп при всех failed: %d, want 1", updated)
	}
	if got := group.hash(); got != deadCode {
		t.Fatalf("all-failed fallback = %q, want %q", got, deadCode)
	}
}
