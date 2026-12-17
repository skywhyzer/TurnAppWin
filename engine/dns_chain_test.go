package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDNS — UDP DNS-сервер для тестов. mode: "answer" (A-запись ip),
// "silent" (молчит), "refused" (REFUSED).
type fakeDNS struct {
	pc    net.PacketConn
	ip    net.IP
	mode  string
	count atomic.Int32
}

func startFakeDNS(t *testing.T, mode string, ip string) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	f := &fakeDNS{pc: pc, ip: net.ParseIP(ip).To4(), mode: mode}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.count.Add(1)
			if f.mode == "silent" || n < 12 {
				continue
			}
			_, _ = pc.WriteTo(f.reply(buf[:n]), from)
		}
	}()
	return f
}

func (f *fakeDNS) addr() string { return f.pc.LocalAddr().String() }

func (f *fakeDNS) reply(q []byte) []byte {
	// Конец вопроса: заголовок 12 байт + QNAME + QTYPE/QCLASS.
	i := 12
	for i < len(q) && q[i] != 0 {
		i += int(q[i]) + 1
	}
	qEnd := i + 5
	if qEnd > len(q) {
		qEnd = len(q)
	}
	r := append([]byte(nil), q[:qEnd]...)
	r[2] = 0x81 // QR + RD
	if f.mode == "refused" {
		r[3] = 0x05
		binary.BigEndian.PutUint16(r[6:8], 0)
		return r
	}
	r[3] = 0x80 // RA, rcode 0
	qtype := binary.BigEndian.Uint16(q[qEnd-4 : qEnd-2])
	if qtype != 1 { // только A
		binary.BigEndian.PutUint16(r[6:8], 0)
		return r
	}
	binary.BigEndian.PutUint16(r[6:8], 1) // ANCOUNT
	r = append(r, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	return append(r, f.ip...)
}

func dnsQueryA(id uint16, name string) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	q[2] = 0x01
	q[5] = 1
	for _, label := range splitLabels(name) {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				out = append(out, name[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func udpChain(primary, fallback []string) *dnsChain {
	var ups []dnsUpstream
	for _, a := range primary {
		ups = append(ups, dnsUpstream{kind: "udp", addr: a})
	}
	for _, a := range fallback {
		ups = append(ups, dnsUpstream{kind: "udp", addr: a, network: true, backup: true})
	}
	return newDNSChain("test", ups)
}

func answerIP(t *testing.T, resp []byte) net.IP {
	t.Helper()
	if len(resp) < 4 {
		t.Fatalf("short response")
	}
	return net.IP(resp[len(resp)-4:])
}

func TestDNSChainPrimaryWorks(t *testing.T) {
	primary := startFakeDNS(t, "answer", "1.1.1.1")
	network := startFakeDNS(t, "answer", "2.2.2.2")
	c := udpChain([]string{primary.addr()}, []string{network.addr()})
	resp, err := c.resolve(context.Background(), dnsQueryA(1, "login.vk.ru"))
	if err != nil {
		t.Fatal(err)
	}
	if got := answerIP(t, resp); !got.Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("answer from %v, want primary", got)
	}
	if network.count.Load() != 0 {
		t.Fatal("network DNS must not be asked while the primary works")
	}
}

func TestDNSChainFallsBackToNetworkDNS(t *testing.T) {
	primary := startFakeDNS(t, "silent", "")
	network := startFakeDNS(t, "answer", "2.2.2.2")
	c := udpChain([]string{primary.addr()}, []string{network.addr()})

	start := time.Now()
	resp, err := c.resolve(context.Background(), dnsQueryA(2, "login.vk.ru"))
	if err != nil {
		t.Fatal(err)
	}
	if got := answerIP(t, resp); !got.Equal(net.ParseIP("2.2.2.2")) {
		t.Fatalf("answer from %v, want network DNS", got)
	}
	if took := time.Since(start); took > dnsUDPTimeout+dnsTCPTimeout+time.Second {
		t.Fatalf("fallback took %v", took)
	}

	// Пока основной «остывает», следующий запрос идёт сразу на DNS сети.
	start = time.Now()
	if _, err := c.resolve(context.Background(), dnsQueryA(3, "api.vk.me")); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 300*time.Millisecond {
		t.Fatalf("second query waited %v for the dead primary again", took)
	}
	if primary.count.Load() != 1 {
		t.Fatalf("dead primary asked %d times during cooldown, want 1", primary.count.Load())
	}
}

func TestDNSChainRefusedGoesToNext(t *testing.T) {
	primary := startFakeDNS(t, "refused", "")
	network := startFakeDNS(t, "answer", "2.2.2.2")
	c := udpChain([]string{primary.addr()}, []string{network.addr()})
	resp, err := c.resolve(context.Background(), dnsQueryA(4, "login.vk.ru"))
	if err != nil {
		t.Fatal(err)
	}
	if got := answerIP(t, resp); !got.Equal(net.ParseIP("2.2.2.2")) {
		t.Fatalf("answer from %v after REFUSED, want network DNS", got)
	}
}

func TestDNSChainAllDead(t *testing.T) {
	a := startFakeDNS(t, "silent", "")
	b := startFakeDNS(t, "silent", "")
	c := udpChain([]string{a.addr()}, []string{b.addr()})
	if _, err := c.resolve(context.Background(), dnsQueryA(5, "login.vk.ru")); err == nil {
		t.Fatal("expected error when every server is silent")
	}
}

func TestDNSChainThroughGoResolver(t *testing.T) {
	// Полный путь, как в клиенте: net.DefaultResolver → chainConn → цепочка.
	primary := startFakeDNS(t, "silent", "")
	network := startFakeDNS(t, "answer", "3.3.3.3")
	old := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = old })

	setupGlobalResolver("custom:"+primary.addr(), []string{network.addr()})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, "login.vk.ru")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ip := range ips {
		if ip.IP.Equal(net.ParseIP("3.3.3.3")) {
			found = true
		}
	}
	if !found {
		t.Fatalf("resolved %v, want 3.3.3.3 from network DNS", ips)
	}
}

func TestParseDNSFallback(t *testing.T) {
	got := parseDNSFallback(" 10.0.0.1, 2a00:1fa0::1,127.0.0.1, fe80::1, 10.0.0.1, [2a00::2]:53, 8.8.8.8:5353, junk")
	want := []string{"10.0.0.1:53", "[2a00:1fa0::1]:53", "[2a00::2]:53", "8.8.8.8:5353"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBuildDNSUpstreams(t *testing.T) {
	net := []string{"10.0.0.1:53"}

	ups := buildDNSUpstreams("operator", net)
	if len(ups) < 2 || ups[0].addr != "10.0.0.1:53" || !ups[0].network || ups[0].backup || !ups[1].backup {
		t.Fatalf("operator: network DNS main, Yandex backup; got %+v", ups)
	}
	if ups := buildDNSUpstreams("operator", nil); len(ups) == 0 || ups[0].backup {
		t.Fatalf("operator without network DNS: Yandex becomes main: %+v", ups)
	}

	ups = buildDNSUpstreams("cloudflare", net)
	if len(ups) != 5 || ups[0].addr != "1.1.1.1:53" || ups[0].backup ||
		!ups[2].backup || !ups[2].network || ups[2].addr != "10.0.0.1:53" ||
		ups[3].kind != "doh" || !ups[3].backup || ups[3].addr != "https://77.88.8.8/dns-query" ||
		ups[4].kind != "doh" || !ups[4].backup || ups[4].addr != "https://1.1.1.1/dns-query" {
		t.Fatalf("cloudflare: preset main, network backup, IP-DoH fallback; got %+v", ups)
	}

	ups = buildDNSUpstreams("doh-yandex", net)
	if ups[0].kind != "doh" || ups[len(ups)-1].kind != "udp" || !ups[len(ups)-1].backup {
		t.Fatalf("doh: DoH first, network UDP last (no extra DoH fallback); got %+v", ups)
	}

	ups = buildDNSUpstreams("yandex", nil)
	if len(ups) != 4 || ups[0].kind != "udp" || ups[2].kind != "doh" || !ups[2].backup || ups[3].kind != "doh" || !ups[3].backup {
		t.Fatalf("yandex without network DNS: preset UDP + IP-DoH fallback; got %+v", ups)
	}

	ups = buildDNSUpstreams("operator", net)
	if len(ups) < 5 || ups[len(ups)-2].addr != "https://77.88.8.8/dns-query" || ups[len(ups)-1].addr != "https://1.1.1.1/dns-query" {
		t.Fatalf("operator: must append IP-DoH fallback; got %+v", ups)
	}

	ups = buildDNSUpstreams("custom:192.0.2.53", net)
	for _, u := range ups {
		if u.kind == "doh" {
			t.Fatalf("custom DNS must not append DoH fallback; got %+v", ups)
		}
	}
}

func TestValidateDNSReply(t *testing.T) {
	q := dnsQueryA(0xABCD, "vk.ru")
	ok := (&fakeDNS{ip: net.ParseIP("1.2.3.4").To4(), mode: "answer"}).reply(q)
	if err := validateDNSReply(q, ok); err != nil {
		t.Fatal(err)
	}
	wrongID := append([]byte(nil), ok...)
	wrongID[1] ^= 0xFF
	if validateDNSReply(q, wrongID) == nil {
		t.Fatal("reply to another query must be rejected")
	}
	nx := append([]byte(nil), ok...)
	nx[3] = 0x83 // NXDOMAIN — нормальный ответ
	if err := validateDNSReply(q, nx); err != nil {
		t.Fatalf("NXDOMAIN must be accepted: %v", err)
	}
}

func TestDNSChainUDPTimeoutFallsBackToTCPOnSameUpstream(t *testing.T) {
	c := newDNSChain("test", []dnsUpstream{
		{kind: "udp", addr: "192.0.2.53:53"},
		{kind: "udp", addr: "198.51.100.53:53", network: true, backup: true},
	})
	var udpCalls, tcpCalls int
	var tcpAddr string
	c.udpExchangeFn = func(ctx context.Context, addr string, query []byte) ([]byte, error) {
		udpCalls++
		return nil, context.DeadlineExceeded
	}
	c.tcpExchangeFn = func(ctx context.Context, addr string, query []byte) ([]byte, error) {
		tcpCalls++
		tcpAddr = addr
		return (&fakeDNS{ip: net.ParseIP("203.0.113.7").To4(), mode: "answer"}).reply(query), nil
	}

	resp, err := c.resolve(context.Background(), dnsQueryA(0x1122, "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if udpCalls != 1 || tcpCalls != 1 {
		t.Fatalf("expected 1 UDP and 1 TCP call, got udp=%d tcp=%d", udpCalls, tcpCalls)
	}
	if tcpAddr != "192.0.2.53:53" {
		t.Fatalf("TCP fallback went to %q, want same upstream 192.0.2.53:53", tcpAddr)
	}
	if got := answerIP(t, resp); !got.Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("got IP %v, want 203.0.113.7", got)
	}
}

func TestTCPDNSExchangeRespectsContextDeadline(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(500 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = tcpDNSExchange(ctx, ln.Addr().String(), dnsQueryA(0x2233, "example.com"))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if took := time.Since(start); took > 400*time.Millisecond {
		t.Fatalf("tcpDNSExchange did not respect ctx deadline, took %v", took)
	}
}

func TestDNSChainFallsBackToIPDoHWhenAllUDPTCPFail(t *testing.T) {
	var hitURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitURL = r.URL.String()
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("unexpected Content-Type: %q", ct)
		}
		q, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		reply := (&fakeDNS{ip: net.ParseIP("203.0.113.42").To4(), mode: "answer"}).reply(q)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	}))
	t.Cleanup(srv.Close)

	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}

	ups := buildDNSUpstreams("yandex", []string{"192.0.2.53:53"})
	c := newDNSChain("yandex", ups)
	c.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	c.udpExchangeFn = func(ctx context.Context, addr string, query []byte) ([]byte, error) {
		return nil, errors.New("udp i/o timeout")
	}
	c.tcpExchangeFn = func(ctx context.Context, addr string, query []byte) ([]byte, error) {
		return nil, errors.New("tcp i/o timeout")
	}

	var logBuf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	resp, err := c.resolve(context.Background(), dnsQueryA(0x3344, "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := answerIP(t, resp); !got.Equal(net.ParseIP("203.0.113.42")) {
		t.Fatalf("got IP %v, want 203.0.113.42 from IP-DoH fallback", got)
	}
	if hitURL != "/dns-query" {
		t.Fatalf("expected /dns-query request, got %q", hitURL)
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "резервный DoH") {
		t.Fatalf("expected backup DoH log message, got %q", logged)
	}
}

func TestDNSChainDoHFallbackBudgetBounded(t *testing.T) {
	ups := []dnsUpstream{
		{kind: "doh", addr: "https://77.88.8.8/dns-query", backup: true},
		{kind: "doh", addr: "https://1.1.1.1/dns-query", backup: true},
	}
	c := newDNSChain("test", ups)
	var attempts int
	c.dohExchangeFn = func(ctx context.Context, client *http.Client, endpoint string, query []byte, timeout time.Duration) ([]byte, error) {
		attempts++
		<-ctx.Done()
		return nil, ctx.Err()
	}

	start := time.Now()
	_, err := c.resolve(context.Background(), dnsQueryA(0x4455, "example.com"))
	took := time.Since(start)
	if err == nil {
		t.Fatal("expected error when all backup DoH servers time out")
	}
	if attempts != 2 {
		t.Fatalf("expected both backup DoH servers to be tried, got %d", attempts)
	}
	if took > dohFallbackTimeout+500*time.Millisecond {
		t.Fatalf("DoH fallback exceeded budget: took %v, budget %v", took, dohFallbackTimeout)
	}
}

func TestDoHBootstrapDialerAndIPLiteralFallbacks(t *testing.T) {
	d := newDoHBootstrapDialer()
	if d.Resolver == nil || d.Resolver.PreferGo {
		t.Fatalf("bootstrap dialer must use system resolver (PreferGo == false), got %+v", d.Resolver)
	}
	endpoints := goDoHFallbackEndpoints()
	if len(endpoints) != 2 {
		t.Fatalf("expected 2 fallback DoH endpoints, got %v", endpoints)
	}
	for _, ep := range endpoints {
		u, err := neturl.Parse(ep)
		if err != nil {
			t.Fatalf("invalid fallback URL %q: %v", ep, err)
		}
		if net.ParseIP(u.Hostname()) == nil {
			t.Fatalf("fallback DoH endpoint %q must use an IP literal to avoid recursive DNS", ep)
		}
	}
}
