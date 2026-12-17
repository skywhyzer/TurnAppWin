package main

import "testing"

// TestPktBufPoolNoAllocs — T10.6: пул пакетов на *[]byte не должен боксить
// []byte в interface{} и аллоцировать на каждый get/put.
func TestPktBufPoolNoAllocs(t *testing.T) {
	p := getPktBuf(128)
	if len(p.buf) != 128 || p.slot == nil {
		t.Fatalf("getPktBuf(128): len=%d slot=%v", len(p.buf), p.slot)
	}
	putPktBuf(p)

	allocs := testing.AllocsPerRun(1000, func() {
		q := getPktBuf(128)
		q.buf[0] = 0xAB
		putPktBuf(q)
	})
	if allocs > 0 {
		t.Fatalf("pktPool get/put allocations = %v, want 0", allocs)
	}
}

func TestPktBufPoolGrowsAndReturns(t *testing.T) {
	p := getPktBuf(4096) // больше дефолтных 2048 — должен вырасти
	if len(p.buf) != 4096 || cap(p.buf) < 4096 {
		t.Fatalf("large getPktBuf: len=%d cap=%d", len(p.buf), cap(p.buf))
	}
	putPktBuf(p)
	q := getPktBuf(64)
	if cap(q.buf) < 4096 {
		t.Fatalf("large buffer was not returned to the pool: cap=%d", cap(q.buf))
	}
	putPktBuf(q)
}
