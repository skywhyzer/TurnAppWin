package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestCredsRefreshBackoffGrowsAndCaps(t *testing.T) {
	cases := []struct {
		streak int
		want   time.Duration
	}{
		{0, 15 * time.Second},
		{1, 15 * time.Second},
		{2, 30 * time.Second},
		{3, time.Minute},
		{4, 2 * time.Minute},
		{5, 4 * time.Minute},
		{6, 5 * time.Minute},
		{50, 5 * time.Minute},
	}
	for _, tc := range cases {
		if got := credsRefreshBackoff(tc.streak); got != tc.want {
			t.Errorf("credsRefreshBackoff(%d) = %v, want %v", tc.streak, got, tc.want)
		}
	}
}

// P1-4: серия неудачных refreshCreds не должна давать больше одной реальной
// попытки в окне — гейт закрыт и после ошибки (раньше закрывался только успех).
func TestCredsRefreshGateBlocksAfterFailure(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	var gate credsRefreshGate
	gate.jitterFn = func() time.Duration { return 0 }

	if _, blocked := gate.blocked(t0); blocked {
		t.Fatal("свежий гейт не должен блокировать")
	}

	gate.onFailure(t0)
	if _, blocked := gate.blocked(t0.Add(time.Second)); !blocked {
		t.Fatal("сразу после неудачи окно должно быть закрыто")
	}
	if _, blocked := gate.blocked(t0.Add(credsRefreshMinInterval - time.Second)); !blocked {
		t.Fatal("окно должно держаться почти весь credsRefreshMinInterval")
	}
	if _, blocked := gate.blocked(t0.Add(credsRefreshMinInterval)); blocked {
		t.Fatal("после окна первая попытка должна быть разрешена")
	}

	// Вторая неудача подряд — backoff растёт.
	t1 := t0.Add(20 * time.Second)
	gate.onFailure(t1)
	if _, blocked := gate.blocked(t1.Add(20 * time.Second)); !blocked {
		t.Fatal("вторая неудача должна держать окно дольше 20 с")
	}
	if _, blocked := gate.blocked(t1.Add(31 * time.Second)); blocked {
		t.Fatal("через 30 с после второй неудачи окно должно открыться")
	}

	// Успех сбрасывает серию и открывает окно минимальной длины.
	t2 := t1.Add(time.Minute)
	gate.onSuccess(t2)
	if _, blocked := gate.blocked(t2); !blocked {
		t.Fatal("после успеха окно credsRefreshMinInterval должно действовать")
	}
	if _, blocked := gate.blocked(t2.Add(credsRefreshMinInterval - time.Second)); !blocked {
		t.Fatal("после успеха окно должно держаться почти весь credsRefreshMinInterval")
	}
	if _, blocked := gate.blocked(t2.Add(credsRefreshMinInterval)); blocked {
		t.Fatal("после окна, открытого успехом, попытка должна быть разрешена")
	}
	if gate.failStreak != 0 {
		t.Fatalf("успех должен сбрасывать failStreak, осталось %d", gate.failStreak)
	}
}

func TestCredsRefreshGateJitterWidensWindow(t *testing.T) {
	t0 := time.Unix(1_700_000_500, 0)
	var gate credsRefreshGate
	gate.jitterFn = func() time.Duration { return 700 * time.Millisecond }
	gate.onFailure(t0)
	if _, blocked := gate.blocked(t0.Add(15*time.Second + 500*time.Millisecond)); !blocked {
		t.Fatal("джиттер должен держать окно чуть дольше базового backoff")
	}
	if _, blocked := gate.blocked(t0.Add(15*time.Second + 800*time.Millisecond)); blocked {
		t.Fatal("после базового backoff+джиттера окно должно открыться")
	}
}

func TestWaitForResume(t *testing.T) {
	var pause int32 = 1
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan bool, 1)
	go func() { done <- waitForResume(ctx, &pause) }()

	select {
	case <-done:
		t.Fatal("waitForResume не должен возвращаться, пока pauseFlag установлен")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("при отменённом ctx waitForResume должен вернуть false")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitForResume завис после отмены ctx")
	}

	// Снятый флаг: сразу true и без ожидания.
	atomic.StoreInt32(&pause, 0)
	if !waitForResume(context.Background(), &pause) {
		t.Fatal("при снятом pauseFlag waitForResume должен вернуть true")
	}
}

func TestWaitForResumeDetectsFlagCleared(t *testing.T) {
	var pause int32 = 1
	done := make(chan bool, 1)
	go func() { done <- waitForResume(context.Background(), &pause) }()

	time.Sleep(100 * time.Millisecond)
	atomic.StoreInt32(&pause, 0)

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("после RESUME waitForResume должен вернуть true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitForResume не заметил снятие pauseFlag")
	}
}
