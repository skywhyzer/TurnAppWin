//go:build windows

package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Фикстуры ниже используют только адреса RFC 5737 (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24) и RFC 3849 (2001:db8::/32).

const testWGPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const testWintunWGConf = `[Interface]
PrivateKey = ` + testWGPrivateKey + `
Address = 192.0.2.34/32, 2001:db8::1/128
DNS = 192.0.2.53, 198.51.100.53
MTU = 1280

[Peer]
PublicKey = ` + testWGPrivateKey + `
Endpoint = 127.0.0.1:9000
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
`

func TestAddressPrefixesFromWgConf(t *testing.T) {
	prefixes := addressPrefixesFromWgConf(testWintunWGConf)
	if len(prefixes) != 1 {
		t.Fatalf("addressPrefixesFromWgConf = %v, want ровно один IPv4", prefixes)
	}
	if prefixes[0].Addr.String() != "192.0.2.34" || prefixes[0].Prefix != 32 {
		t.Fatalf("addressPrefixesFromWgConf = %+v, want 192.0.2.34/32", prefixes[0])
	}
	// Без Address (неполный конфиг) — пусто, без паники.
	if got := addressPrefixesFromWgConf("[Interface]\nDNS = 192.0.2.53\n"); len(got) != 0 {
		t.Fatalf("addressPrefixesFromWgConf без Address = %v, want nil", got)
	}
	if got := addressPrefixesFromWgConf(""); len(got) != 0 {
		t.Fatalf("addressPrefixesFromWgConf пустой строки = %v, want nil", got)
	}
}

func TestIPv4MaskString(t *testing.T) {
	cases := []struct {
		prefix int
		want   string
	}{
		{32, "255.255.255.255"},
		{24, "255.255.255.0"},
		{16, "255.255.0.0"},
		{8, "255.0.0.0"},
		{0, "0.0.0.0"},
		{-5, "0.0.0.0"},
		{40, "255.255.255.255"},
	}
	for _, tc := range cases {
		if got := ipv4MaskString(tc.prefix); got != tc.want {
			t.Fatalf("ipv4MaskString(%d) = %q, want %q", tc.prefix, got, tc.want)
		}
	}
}

func TestBuildNetshCommandArgs(t *testing.T) {
	const ifName = "Turnplus Tunnel"
	cases := []struct {
		name string
		got  []string
		want []string
	}{
		{
			name: "static address",
			got:  buildNetshSetAddressArgs(ifName, "192.0.2.34", "255.255.255.255"),
			want: []string{"interface", "ipv4", "set", "address", "name=Turnplus Tunnel", "source=static", "address=192.0.2.34", "mask=255.255.255.255"},
		},
		{
			name: "interface metric",
			got:  buildNetshSetInterfaceMetricArgs(ifName, 5),
			want: []string{"interface", "ipv4", "set", "interface", "Turnplus Tunnel", "metric=5"},
		},
		{
			name: "primary dns",
			got:  buildNetshSetPrimaryDNSArgs(ifName, "192.0.2.53"),
			want: []string{"interface", "ipv4", "set", "dnsservers", "name=Turnplus Tunnel", "source=static", "address=192.0.2.53", "register=primary", "validate=no"},
		},
		{
			name: "secondary dns",
			got:  buildNetshAddDNSArgs(ifName, "198.51.100.53", 2),
			want: []string{"interface", "ipv4", "add", "dnsservers", "name=Turnplus Tunnel", "address=198.51.100.53", "index=2", "validate=no"},
		},
		{
			name: "reset dns",
			got:  buildNetshResetDNSArgs(ifName),
			want: []string{"interface", "ipv4", "set", "dnsservers", "name=Turnplus Tunnel", "source=dhcp"},
		},
		{
			name: "default route add",
			got:  buildNetshAddDefaultRouteArgs(41, 1),
			want: []string{"interface", "ipv4", "add", "route", "prefix=0.0.0.0/0", "interface=41", "nexthop=0.0.0.0", "metric=1", "store=active"},
		},
		{
			name: "default route delete",
			got:  buildNetshDeleteDefaultRouteArgs(41),
			want: []string{"interface", "ipv4", "delete", "route", "prefix=0.0.0.0/0", "interface=41", "store=active"},
		},
	}
	for _, tc := range cases {
		if strings.Join(tc.got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestBuildRouteCommandArgs(t *testing.T) {
	gateway := netip.MustParseAddr("192.0.2.1")
	bypass := netip.MustParseAddr("198.51.100.5")
	cases := []struct {
		name string
		got  []string
		want []string
	}{
		{
			name: "bypass add",
			got:  buildRouteAddBypassArgs(bypass, gateway, 7, 1),
			want: []string{"add", "198.51.100.5", "mask", "255.255.255.255", "192.0.2.1", "metric", "1", "if", "7"},
		},
		{
			name: "bypass add without ifindex",
			got:  buildRouteAddBypassArgs(bypass, gateway, 0, 1),
			want: []string{"add", "198.51.100.5", "mask", "255.255.255.255", "192.0.2.1", "metric", "1"},
		},
		{
			name: "bypass delete",
			got:  buildRouteDeleteBypassArgs(bypass, 7),
			want: []string{"delete", "198.51.100.5", "mask", "255.255.255.255", "if", "7"},
		},
		{
			name: "default add via route.exe",
			got:  buildRouteAddDefaultArgs(41, 1),
			want: []string{"add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0", "metric", "1", "if", "41"},
		},
		{
			name: "default delete via route.exe",
			got:  buildRouteDeleteDefaultArgs(41),
			want: []string{"delete", "0.0.0.0", "mask", "0.0.0.0", "if", "41"},
		},
	}
	for _, tc := range cases {
		if strings.Join(tc.got, "\x00") != strings.Join(tc.want, "\x00") {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, tc.got, tc.want)
		}
	}
}

// Английская фикстура route print -4: active default с метрикой 25,
// on-link строки (не IP-шлюз) и persistent default с метрикой 55.
const testRoutePrintEnglish = `===========================================================================
Interface List
  5...00 ff 12 34 56 78 ......TAP-Windows Adapter V9
 11...00 11 22 33 44 55 ......Ethernet
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.0.2.1     192.0.2.10     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
        192.0.2.0    255.255.255.0         On-link      192.0.2.10    281
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0      192.0.2.254       55
===========================================================================
`

// Русская фикстура: route.exe локализован, IP-адреса и формат строк — нет.
const testRoutePrintRussian = `Активные маршруты:
Сетевой адрес           Маска сети      Адрес шлюза     Интерфейс  Метрика
          0.0.0.0          0.0.0.0      203.0.113.1     203.0.113.10     10
        203.0.113.0    255.255.255.0         On-link      203.0.113.10    266
`

func TestParseRoutePrintV4(t *testing.T) {
	entries, err := parseRoutePrintV4(testRoutePrintEnglish)
	if err != nil {
		t.Fatalf("parseRoutePrintV4(english): %v", err)
	}
	// Persistent-строка в route print идёт без колонки Interface (4 поля),
	// поэтому намеренно отбрасывается: шлюз по ней не определить однозначно.
	if len(entries) != 1 {
		t.Fatalf("parseRoutePrintV4(english) = %d записей, want 1 (только active default): %+v", len(entries), entries)
	}
	def, err := selectDefaultRoute(entries)
	if err != nil {
		t.Fatalf("selectDefaultRoute(english): %v", err)
	}
	if def.Gateway.String() != "192.0.2.1" || def.Interface.String() != "192.0.2.10" || def.Metric != 25 {
		t.Fatalf("selectDefaultRoute(english) = %+v, want шлюз 192.0.2.1 через 192.0.2.10 metric 25", def)
	}

	russian, err := parseRoutePrintV4(testRoutePrintRussian)
	if err != nil {
		t.Fatalf("parseRoutePrintV4(russian): %v", err)
	}
	if len(russian) != 1 {
		t.Fatalf("parseRoutePrintV4(russian) = %d записей, want 1: %+v", len(russian), russian)
	}
	def, err = selectDefaultRoute(russian)
	if err != nil {
		t.Fatalf("selectDefaultRoute(russian): %v", err)
	}
	if def.Gateway.String() != "203.0.113.1" || def.Interface.String() != "203.0.113.10" || def.Metric != 10 {
		t.Fatalf("selectDefaultRoute(russian) = %+v", def)
	}

	if _, err := parseRoutePrintV4(""); err == nil {
		t.Fatal("parseRoutePrintV4(\"\") вернул nil-ошибку")
	}
	if _, err := parseRoutePrintV4("IPv6 Route Table\n::/0 2001:db8::1 12\n"); err == nil {
		t.Fatal("parseRoutePrintV4 без IPv4-маршрутов вернул nil-ошибку")
	}
}

func TestSelectDefaultRoute(t *testing.T) {
	entries := []ipv4RouteEntry{
		{Destination: netip.MustParseAddr("10.0.0.0"), Mask: netip.MustParseAddr("255.0.0.0"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: netip.MustParseAddr("192.0.2.10"), Metric: 5},
		{Destination: netip.MustParseAddr("0.0.0.0"), Mask: netip.MustParseAddr("0.0.0.0"), Gateway: netip.MustParseAddr("198.51.100.1"), Interface: netip.MustParseAddr("198.51.100.10"), Metric: 60},
		{Destination: netip.MustParseAddr("0.0.0.0"), Mask: netip.MustParseAddr("0.0.0.0"), Gateway: netip.MustParseAddr("203.0.113.1"), Interface: netip.MustParseAddr("203.0.113.10"), Metric: 15},
	}
	best, err := selectDefaultRoute(entries)
	if err != nil {
		t.Fatalf("selectDefaultRoute: %v", err)
	}
	if best.Gateway.String() != "203.0.113.1" || best.Metric != 15 {
		t.Fatalf("selectDefaultRoute = %+v, want маршрут с минимальной метрикой 15", best)
	}
	if _, err := selectDefaultRoute(entries[:1]); err == nil {
		t.Fatal("selectDefaultRoute без 0.0.0.0/0 вернул nil-ошибку")
	}
	if _, err := selectDefaultRoute(nil); err == nil {
		t.Fatal("selectDefaultRoute(nil) вернул nil-ошибку")
	}
}

func TestHostFromTurnEntry(t *testing.T) {
	cases := map[string]string{
		"turn:192.0.2.9:3478":                 "192.0.2.9",
		"192.0.2.9:3478":                      "192.0.2.9",
		"turn:198.51.100.7:443?transport=tcp": "198.51.100.7",
		"203.0.113.4":                         "203.0.113.4",
		"turn:[2001:db8::1]:3478":             "2001:db8::1",
		"":                                    "",
		"  turn:192.0.2.9:3478  ":             "192.0.2.9",
	}
	for input, want := range cases {
		if got := hostFromTurnEntry(input); got != want {
			t.Fatalf("hostFromTurnEntry(%q) = %q, want %q", input, got, want)
		}
	}
}

// fakeWintunRunner записывает команды вместо их выполнения.
type fakeWintunRunner struct {
	calls  []string
	failOn string
}

func (f *fakeWintunRunner) run(_ context.Context, tool string, args ...string) (string, error) {
	line := commandLine(tool, args)
	f.calls = append(f.calls, line)
	return "", nil
}

func TestWintunTeardownIdempotent(t *testing.T) {
	runner := &fakeWintunRunner{}
	tunnel := &wintunTunnel{
		name:   "Turnplus Tunnel",
		run:    runner.run,
		bypass: make(map[netip.Addr]struct{}),
		routes: []wintunRoute{
			{Kind: wintunRouteBypass, IP: netip.MustParseAddr("192.0.2.5"), Gateway: netip.MustParseAddr("192.0.2.1"), IfIndex: 7},
			{Kind: wintunRouteDefault, IfIndex: 41},
		},
	}
	tunnel.teardown()
	if len(runner.calls) != 2 {
		t.Fatalf("teardown выполнил %d команд, want 2: %v", len(runner.calls), runner.calls)
	}
	// Маршруты снимаются в обратном порядке: сначала default, потом bypass.
	if !strings.HasPrefix(runner.calls[0], "netsh interface ipv4 delete route prefix=0.0.0.0/0 interface=41") {
		t.Fatalf("первой должна сниматься default-маршрут, получено %q", runner.calls[0])
	}
	if runner.calls[1] != "route delete 192.0.2.5 mask 255.255.255.255 if 7" {
		t.Fatalf("bypass-маршрут снят неверной командой: %q", runner.calls[1])
	}
	tunnel.teardown()
	if len(runner.calls) != 2 {
		t.Fatalf("повторный teardown выполнил команды: %v", runner.calls)
	}
}

func TestWintunTeardownEmptyState(t *testing.T) {
	// Неполное состояние (туннель не успел настроиться) не должно паниковать
	// и не должно звать никакие команды.
	runner := &fakeWintunRunner{}
	tunnel := &wintunTunnel{name: "Turnplus Tunnel", run: runner.run}
	tunnel.teardown()
	tunnel.teardown()
	if len(runner.calls) != 0 {
		t.Fatalf("teardown пустого состояния выполнил команды: %v", runner.calls)
	}
}

func TestWintunAddBypassRouteIdempotent(t *testing.T) {
	runner := &fakeWintunRunner{}
	tunnel := &wintunTunnel{
		name:        "Turnplus Tunnel",
		run:         runner.run,
		physGateway: netip.MustParseAddr("192.0.2.1"),
		physIfIndex: 7,
		bypass:      make(map[netip.Addr]struct{}),
	}
	ctx := context.Background()
	ip := netip.MustParseAddr("198.51.100.5")
	if err := tunnel.addBypassRoute(ctx, ip); err != nil {
		t.Fatalf("addBypassRoute: %v", err)
	}
	if err := tunnel.addBypassRoute(ctx, ip); err != nil {
		t.Fatalf("повторный addBypassRoute: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("addBypassRoute вызвал route.exe %d раз, want 1: %v", len(runner.calls), runner.calls)
	}
	if runner.calls[0] != "route add 198.51.100.5 mask 255.255.255.255 192.0.2.1 metric 1 if 7" {
		t.Fatalf("addBypassRoute неверная команда: %q", runner.calls[0])
	}
	// После teardown новые bypass-маршруты не добавляются.
	tunnel.teardown()
	before := len(runner.calls)
	if err := tunnel.addBypassRoute(ctx, netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatalf("addBypassRoute после teardown: %v", err)
	}
	if len(runner.calls) != before {
		t.Fatalf("addBypassRoute после teardown выполнил команды: %v", runner.calls[before:])
	}
}

func TestWintunCollectBypassTargets(t *testing.T) {
	tunnel := &wintunTunnel{opts: wintunOptions{
		PeerAddr:  "192.0.2.10:56000",
		TurnHosts: []string{"198.51.100.5:3478", "198.51.100.5"},
		DNS:       []string{"203.0.113.7"},
	}}
	targets := tunnel.collectBypassTargets(context.Background())
	want := map[string]bool{"192.0.2.10": true, "198.51.100.5": true, "203.0.113.7": true}
	if len(targets) < len(want) {
		t.Fatalf("collectBypassTargets = %v, want содержит %v", targets, want)
	}
	for _, addr := range targets {
		if !want[addr.String()] {
			t.Fatalf("collectBypassTargets вернул лишний адрес %s", addr)
		}
		delete(want, addr.String())
	}
	if len(want) != 0 {
		t.Fatalf("collectBypassTargets не вернул %v", want)
	}
}

func TestWintunRunTunnelRejectsIncompleteConfig(t *testing.T) {
	cases := []string{
		"",
		"[Interface]\n",
		"[Interface]\nPrivateKey = broken\n[Peer]\nPublicKey = broken\nEndpoint = 127.0.0.1:9000\n",
		"[Interface]\nPrivateKey = " + testWGPrivateKey + "\n[Peer]\nPublicKey = " + testWGPrivateKey + "\nEndpoint = 127.0.0.1:9000\n",
	}
	for _, conf := range cases {
		err := runWintunTunnel(context.Background(), conf, wintunOptions{})
		if err == nil {
			t.Fatalf("runWintunTunnel(%q) вернул nil-ошибку для неполного конфига", conf)
		}
	}
}

func TestWintunDLLCandidates(t *testing.T) {
	candidates := wintunDLLCandidates()
	if len(candidates) == 0 {
		t.Fatal("wintunDLLCandidates пуст")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable: %v", err)
	}
	exeDir := filepath.Dir(exe)
	if candidates[0] != filepath.Join(exeDir, wintunDLLName) {
		t.Fatalf("первый кандидат = %q, want %q (рядом с exe)", candidates[0], filepath.Join(exeDir, wintunDLLName))
	}
	wantSecond := filepath.Join(exeDir, "resources", "engine", wintunDLLName)
	if len(candidates) < 2 || candidates[1] != wantSecond {
		t.Fatalf("второй кандидат = %v, want %q", candidates, wantSecond)
	}
}
