package main

import (
	"strings"
	"sync/atomic"
)

// Смена TURN-целей живой группы. В Windows-режиме системного туннеля весь
// трафик уходит в WinTUN, поэтому адреса TURN-relay и сервера обязаны иметь
// bypass-маршрут через физический шлюз: иначе пакеты к relay уйдут в собственный
// туннель, а туннель держится на этом же relay — петля и полная остановка.
//
// Хук устанавливает windows-реализация (-mode wintun); на Android/Linux он nil
// и вызовы бесплатны.

type turnTargetsFunc func(urls []string)

var turnTargetsChangedHook atomic.Pointer[turnTargetsFunc]

// setTurnTargetsChangedHook устанавливает обработчик смены TURN-целей; nil —
// снимает (teardown туннеля).
func setTurnTargetsChangedHook(fn turnTargetsFunc) {
	if fn == nil {
		turnTargetsChangedHook.Store(nil)
		return
	}
	turnTargetsChangedHook.Store(&fn)
}

// notifyTurnTargetsChanged вызывается после того, как живая группа получила
// свежие TURN-креды (group_creds.go: activeWorkerGroup.replace). Обработчик
// должен быть неблокирующим: replace зовётся из горячего пути воркеров.
func notifyTurnTargetsChanged(urls []string) {
	fn := turnTargetsChangedHook.Load()
	if fn == nil || len(urls) == 0 {
		return
	}
	(*fn)(urls)
}

// snapshotActiveTurnURLs собирает TURN URL всех живых групп: при поднятии
// системного туннеля нужно сразу закрыть bypass-маршрутами уже выданные relay.
func snapshotActiveTurnURLs() []string {
	activeWorkerGroups.mu.Lock()
	groups := make([]*activeWorkerGroup, 0, len(activeWorkerGroups.groups))
	for _, group := range activeWorkerGroups.groups {
		groups = append(groups, group)
	}
	activeWorkerGroups.mu.Unlock()

	out := make([]string, 0, len(groups))
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		_, creds := group.snapshot()
		for _, raw := range creds.TurnURLs {
			url := strings.TrimSpace(raw)
			if url == "" {
				continue
			}
			if _, dup := seen[url]; dup {
				continue
			}
			seen[url] = struct{}{}
			out = append(out, url)
		}
	}
	return out
}
