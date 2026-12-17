package main

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
)

func TestTurnURLsToAddresses(t *testing.T) {
	got := turnURLsToAddresses([]string{
		"turn:1.2.3.4:3478?transport=udp",
		"turns:turn.example.com:443?transport=tcp",
		"  ",
		"5.6.7.8:3478",
	})
	want := []string{"1.2.3.4:3478", "turn.example.com:443", "5.6.7.8:3478"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestTurnURLsToEntriesAndTransportFilter(t *testing.T) {
	entries := turnURLsToEntries([]string{
		"turn:198.51.100.10:3478?transport=udp",
		"turn:198.51.100.10:443?transport=tcp",
		"turn:198.51.100.20:3478",
	})
	want := []string{
		"198.51.100.10:3478?transport=udp",
		"198.51.100.10:443?transport=tcp",
		"198.51.100.20:3478",
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("turnURLsToEntries = %v, want %v", entries, want)
	}

	// UDP mode must never pick the ?transport=tcp entry on port 443.
	for attempt := 0; attempt < 4; attempt++ {
		got, err := selectTurnTarget(&TurnParams{Transport: "udp"}, entries, 0, attempt, nil)
		if err != nil {
			t.Fatalf("udp attempt=%d: %v", attempt, err)
		}
		if got.Transport != "udp" || got.Addr == "198.51.100.10:443" {
			t.Fatalf("udp attempt=%d selected wrong target: %+v", attempt, got)
		}
	}

	// TCP mode must pick only ?transport=tcp (443) when explicit tcp entries exist.
	for attempt := 0; attempt < 3; attempt++ {
		got, err := selectTurnTarget(&TurnParams{Transport: "tcp"}, entries, 0, attempt, nil)
		if err != nil {
			t.Fatalf("tcp attempt=%d: %v", attempt, err)
		}
		if got != (turnTarget{Addr: "198.51.100.10:443", Transport: "tcp"}) {
			t.Fatalf("tcp attempt=%d = %+v, want 198.51.100.10:443/tcp", attempt, got)
		}
	}

	// Legacy VK/OK entries without ?transport= continue to work for both UDP and TCP.
	legacy := turnURLsToEntries([]string{"turn:203.0.113.5:3478"})
	if got, err := selectTurnTarget(&TurnParams{Transport: "tcp"}, legacy, 0, 0, nil); err != nil || got != (turnTarget{Addr: "203.0.113.5:3478", Transport: "tcp"}) {
		t.Fatalf("legacy tcp = %+v, err=%v", got, err)
	}
}

func TestParseTurnHosts(t *testing.T) {
	got := parseTurnHosts(" 1.2.3.4, 5.6.7.8:3478;[2001:db8::1]:443\n9.9.9.9 ")
	want := []string{"1.2.3.4", "5.6.7.8:3478", "[2001:db8::1]:443", "9.9.9.9"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if hosts := parseTurnHosts(""); hosts != nil {
		t.Fatalf("empty input gave %v", hosts)
	}
}

func TestNormalizeTurnTransport(t *testing.T) {
	cases := map[string]string{"": "udp", "udp": "udp", "TCP": "tcp", " tcp ": "tcp", "tls": "udp", "junk": "udp"}
	for in, want := range cases {
		if got := normalizeTurnTransport(in); got != want {
			t.Errorf("normalizeTurnTransport(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSelectTurnTarget(t *testing.T) {
	vk := []string{"1.1.1.1:3478", "2.2.2.2:3478"}

	tests := []struct {
		name    string
		tp      TurnParams
		entries []string
		idx     int
		want    turnTarget
	}{
		{
			name: "udp rotates over VK addresses",
			tp:   TurnParams{Transport: "udp"}, entries: vk, idx: 1,
			want: turnTarget{Addr: "2.2.2.2:3478", Transport: "udp"},
		},
		{
			name: "tcp",
			tp:   TurnParams{Transport: "tcp"}, entries: vk, idx: 2,
			want: turnTarget{Addr: "1.1.1.1:3478", Transport: "tcp"},
		},
		{
			name: "own hosts replace VK host, keep VK port",
			tp:   TurnParams{Hosts: []string{"9.9.9.9", "8.8.8.8"}}, entries: vk, idx: 1,
			want: turnTarget{Addr: "8.8.8.8:3478", Transport: "udp"},
		},
		{
			name: "own host port wins over -port",
			tp:   TurnParams{Hosts: []string{"9.9.9.9:19302"}, Port: "1000"}, entries: vk, idx: 0,
			want: turnTarget{Addr: "9.9.9.9:19302", Transport: "udp"},
		},
		{
			name: "-port overrides VK port",
			tp:   TurnParams{Port: "1000"}, entries: vk, idx: 0,
			want: turnTarget{Addr: "1.1.1.1:1000", Transport: "udp"},
		},
		{
			name: "own IPv6 host",
			tp:   TurnParams{Transport: "tcp", Hosts: []string{"[2001:db8::1]:443"}}, entries: vk, idx: 0,
			want: turnTarget{Addr: "[2001:db8::1]:443", Transport: "tcp"},
		},
		{
			name: "address without port gets default",
			tp:   TurnParams{}, entries: []string{"1.1.1.1"}, idx: 0,
			want: turnTarget{Addr: "1.1.1.1:3478", Transport: "udp"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectTurnTarget(&tt.tp, tt.entries, tt.idx, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}

	if _, err := selectTurnTarget(&TurnParams{}, nil, 0, 0, nil); err == nil {
		t.Fatal("expected error for empty TURN list")
	}
}

// TestSelectTurnTargetAttemptRotation — T10.1: адрес сдвигается на attempt,
// а не долбится один и тот же на каждом ретрае воркера.
func TestSelectTurnTargetAttemptRotation(t *testing.T) {
	vk := []string{"1.1.1.1:3478", "2.2.2.2:3478", "3.3.3.3:3478"}
	tp := &TurnParams{}
	cases := []struct {
		idx, attempt int
		want         string
	}{
		{0, 0, "1.1.1.1:3478"},
		{0, 1, "2.2.2.2:3478"},
		{0, 2, "3.3.3.3:3478"},
		{0, 3, "1.1.1.1:3478"},
		{1, 1, "3.3.3.3:3478"},
		{5, 2, "2.2.2.2:3478"},
		{-1, 0, "2.2.2.2:3478"},
	}
	for _, c := range cases {
		got, err := selectTurnTarget(tp, vk, c.idx, c.attempt, nil)
		if err != nil {
			t.Fatalf("idx=%d attempt=%d: %v", c.idx, c.attempt, err)
		}
		if got.Addr != c.want {
			t.Fatalf("idx=%d attempt=%d: got %s, want %s", c.idx, c.attempt, got.Addr, c.want)
		}
	}

	// Свои адреса ротируются тем же индексом.
	tpOwn := &TurnParams{Hosts: []string{"9.9.9.9:19302", "8.8.8.8:19302"}}
	got, err := selectTurnTarget(tpOwn, vk, 0, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr != "8.8.8.8:19302" {
		t.Fatalf("own hosts attempt rotation: got %s, want 8.8.8.8:19302", got.Addr)
	}
}

// TestTURNOverTCPRelaysData поднимает настоящий pion TURN-сервер на TCP и
// проверяет весь путь клиента со своим TURN-адресом: Allocate и обмен данными
// через relay с UDP echo-сервером.
func TestTURNOverTCPRelaysData(t *testing.T) {
	const user, pass, realm = "u", "p", "test"

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm: realm,
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username != user {
				return "", nil, false
			}
			return user, turn.GenerateAuthKey(user, realm, pass), true
		},
		ListenerConfigs: []turn.ListenerConfig{{
			Listener: ln,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()

	// Адрес от "VK" заведомо мёртвый — подключение должно пойти на свой адрес.
	tp := &TurnParams{Transport: "tcp", Hosts: []string{ln.Addr().String()}}
	target, err := selectTurnTarget(tp, []string{"192.0.2.1:3478"}, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, closer, err := dialTURNConn(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()

	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr: target.Addr,
		TURNServerAddr: target.Addr,
		Conn:           conn,
		Net:            new(stdnet.Net),
		Username:       user,
		Password:       pass,
		LoggerFactory:  &NullLoggerFactory{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if err := tc.Listen(); err != nil {
		t.Fatal(err)
	}
	relay, err := tc.Allocate()
	if err != nil {
		t.Fatalf("Allocate over TCP: %v", err)
	}
	defer relay.Close()

	msg := []byte("qwdtt over turn tcp")
	if _, err := relay.WriteTo(msg, echo.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, _, err := relay.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read echo through relay: %v", err)
	}
	if string(buf[:n]) != string(msg) {
		t.Fatalf("echo = %q, want %q", buf[:n], msg)
	}
}

func TestBuildTurnCandidates(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	h := newTurnHealthWithClock(func() time.Time { return now })

	entries := []string{
		"192.0.2.10:3478",
		"192.0.2.20:3478",
		"192.0.2.10:3478", // дубликат
		"192.0.2.30:3478",
		"192.0.2.40:3478",
	}

	// Без health: дедупликация с сохранением порядка ротации (attempt=1 стартует с 192.0.2.20).
	cands, err := buildTurnCandidates(&TurnParams{Transport: turnTransportUDP}, entries, 0, 1, nil)
	if err != nil {
		t.Fatalf("buildTurnCandidates: %v", err)
	}
	wantPlain := []turnTarget{
		{Addr: "192.0.2.20:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.10:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.30:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.40:3478", Transport: turnTransportUDP},
	}
	if !reflect.DeepEqual(cands, wantPlain) {
		t.Fatalf("plain dedup candidates = %+v, want %+v", cands, wantPlain)
	}

	// С health: pinned alive -> alive -> alloc-only cooling -> data cooling.
	h.markDataFailed(turnTarget{Addr: "192.0.2.20:3478", Transport: turnTransportUDP}, errors.New("data fail"))
	h.markAllocFailed(turnTarget{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}, errors.New("alloc fail"))
	h.pinHost("192.0.2.40:3478", 2*time.Minute)

	ordered, err := buildTurnCandidates(&TurnParams{Transport: turnTransportUDP}, entries, 0, 1, h)
	if err != nil {
		t.Fatalf("buildTurnCandidates with health: %v", err)
	}
	wantOrdered := []turnTarget{
		{Addr: "192.0.2.40:3478", Transport: turnTransportUDP}, // pinned alive
		{Addr: "192.0.2.30:3478", Transport: turnTransportUDP}, // remaining alive
		{Addr: "192.0.2.10:3478", Transport: turnTransportUDP}, // alloc-only cooling
		{Addr: "192.0.2.20:3478", Transport: turnTransportUDP}, // data cooling
	}
	if !reflect.DeepEqual(ordered, wantOrdered) {
		t.Fatalf("ordered candidates = %+v, want %+v", ordered, wantOrdered)
	}

	// DION ?transport=udp|tcp сохраняется, а неразмеченные записи работают в обоих режимах.
	dion := turnURLsToEntries([]string{
		"turn:198.51.100.10:3478?transport=udp",
		"turn:198.51.100.10:443?transport=tcp",
		"turn:203.0.113.20:3478",
	})
	udpCands, err := buildTurnCandidates(&TurnParams{Transport: turnTransportUDP}, dion, 0, 0, nil)
	if err != nil {
		t.Fatalf("dion udp: %v", err)
	}
	wantUDPDion := []turnTarget{
		{Addr: "198.51.100.10:3478", Transport: turnTransportUDP},
		{Addr: "203.0.113.20:3478", Transport: turnTransportUDP},
	}
	if !reflect.DeepEqual(udpCands, wantUDPDion) {
		t.Fatalf("dion udp candidates = %+v, want %+v", udpCands, wantUDPDion)
	}

	tcpCands, err := buildTurnCandidates(&TurnParams{Transport: turnTransportTCP}, dion, 0, 0, nil)
	if err != nil {
		t.Fatalf("dion tcp: %v", err)
	}
	wantTCPDion := []turnTarget{
		{Addr: "198.51.100.10:443", Transport: turnTransportTCP},
	}
	if !reflect.DeepEqual(tcpCands, wantTCPDion) {
		t.Fatalf("dion tcp candidates = %+v, want %+v", tcpCands, wantTCPDion)
	}
}

func TestBuildTurnCandidatesDiversifiesSubnets(t *testing.T) {
	if got := turnTargetSubnetKey("192.0.2.10:3478"); got != "192.0.2.0/24" {
		t.Fatalf("turnTargetSubnetKey IPv4 = %q, want 192.0.2.0/24", got)
	}
	if got := turnTargetSubnetKey("[2001:db8:1234:5678::1]:3478"); got != "2001:db8:1234::/48" {
		t.Fatalf("turnTargetSubnetKey IPv6 = %q, want 2001:db8:1234::/48", got)
	}
	if got := turnTargetSubnetKey("TURN.Example.COM:443"); got != "turn.example.com" {
		t.Fatalf("turnTargetSubnetKey domain = %q, want turn.example.com", got)
	}

	// Повторяющиеся подсети вперемешку должны чередоваться (round-robin по /24).
	entries := []string{
		"192.0.2.10:3478",
		"192.0.2.20:3478",
		"198.51.100.10:3478",
		"198.51.100.20:3478",
		"203.0.113.10:3478",
	}
	cands, err := buildTurnCandidates(&TurnParams{Transport: turnTransportUDP}, entries, 0, 0, nil)
	if err != nil {
		t.Fatalf("buildTurnCandidates: %v", err)
	}
	want := []turnTarget{
		{Addr: "192.0.2.10:3478", Transport: turnTransportUDP},
		{Addr: "198.51.100.10:3478", Transport: turnTransportUDP},
		{Addr: "203.0.113.10:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.20:3478", Transport: turnTransportUDP},
		{Addr: "198.51.100.20:3478", Transport: turnTransportUDP},
	}
	if !reflect.DeepEqual(cands, want) {
		t.Fatalf("diversified candidates = %+v, want %+v", cands, want)
	}

	// Если все цели в одной /24 — порядок сохраняется без изменений.
	sameSubnet := []string{"192.0.2.1:3478", "192.0.2.2:3478", "192.0.2.3:3478"}
	sameCands, err := buildTurnCandidates(&TurnParams{Transport: turnTransportUDP}, sameSubnet, 0, 0, nil)
	if err != nil {
		t.Fatalf("buildTurnCandidates same subnet: %v", err)
	}
	wantSame := []turnTarget{
		{Addr: "192.0.2.1:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.2:3478", Transport: turnTransportUDP},
		{Addr: "192.0.2.3:3478", Transport: turnTransportUDP},
	}
	if !reflect.DeepEqual(sameCands, wantSame) {
		t.Fatalf("same-subnet order = %+v, want %+v", sameCands, wantSame)
	}
}
