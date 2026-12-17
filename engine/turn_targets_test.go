package main

import "testing"

func TestTurnTargetsChangedHook(t *testing.T) {
	var got []string
	setTurnTargetsChangedHook(func(urls []string) {
		got = append(got, urls...)
	})
	defer setTurnTargetsChangedHook(nil)

	notifyTurnTargetsChanged([]string{"turn:192.0.2.1:3478"})
	if len(got) != 1 || got[0] != "turn:192.0.2.1:3478" {
		t.Fatalf("хук получил %v", got)
	}
	// Пустой список не должен дергать обработчик (replace вызывается часто).
	notifyTurnTargetsChanged(nil)
	if len(got) != 1 {
		t.Fatalf("пустой notify вызвал хук: %v", got)
	}

	setTurnTargetsChangedHook(nil)
	notifyTurnTargetsChanged([]string{"turn:198.51.100.2:3478"})
	if len(got) != 1 {
		t.Fatalf("снятый хук всё равно вызван: %v", got)
	}
}

func TestSnapshotActiveTurnURLs(t *testing.T) {
	group := newActiveWorkerGroup("link", &Credentials{
		User:     "user",
		Pass:     "pass",
		TurnURLs: []string{"turn:192.0.2.1:3478", "turn:198.51.100.2:3478"},
	}, 100)
	id := registerActiveWorkerGroup(group)
	defer unregisterActiveWorkerGroup(id)

	urls := snapshotActiveTurnURLs()
	seen := make(map[string]bool, len(urls))
	for _, url := range urls {
		seen[url] = true
	}
	for _, want := range []string{"turn:192.0.2.1:3478", "turn:198.51.100.2:3478"} {
		if !seen[want] {
			t.Fatalf("snapshotActiveTurnURLs не содержит %q: %v", want, urls)
		}
	}
}
