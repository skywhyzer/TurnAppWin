//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// Windows-режим системного туннеля (-mode wintun).
//
// Схема: сервер отдаёт обычный WG-конфиг с Endpoint=127.0.0.1:<localPort>,
// поэтому WG-устройство внутри процесса ходит в собственный UDP-листенер
// движка (как -mode socks). Отличие — реальный WinTUN-адаптер вместо netstack:
// системный трафик уходит в WG, а сам WG-endpoint остаётся loopback.
//
// Порядок поднятия: физический шлюз (route print -4) → WinTUN-адаптер →
// WG-устройство (IpcSet/Up) → статический адрес, метрика, DNS адаптера →
// bypass /32 через физический шлюз → 0.0.0.0/0 через адаптер.
// Teardown — обратный и идемпотентный.

const (
	wintunDefaultInterfaceName = "Turnplus Tunnel"
	wintunDLLName              = "wintun.dll"

	// wintunCmdTimeout — предел на одну netsh/route.exe команду.
	wintunCmdTimeout = 20 * time.Second
	// wintunAdapterReadyTimeout — сколько ждать появления адаптера после
	// CreateTUN (драйвер регистрирует интерфейс асинхронно).
	wintunAdapterReadyTimeout = 10 * time.Second
	wintunAdapterPollInterval = 250 * time.Millisecond
	// wintunBypassResolveTimeout — предел на резолв имени для bypass.
	wintunBypassResolveTimeout = 5 * time.Second

	// wintunInterfaceMetric ниже метрики физического интерфейса — иначе
	// default-маршрут через адаптер не выиграет у физического.
	wintunInterfaceMetric    = 5
	wintunDefaultRouteMetric = 1
	wintunBypassMetric       = 1

	wintunMaxCmdOutputLog = 400
)

// wintunElevated сообщает, есть ли у процесса права администратора.
func wintunElevated() (bool, error) {
	token := windows.GetCurrentProcessToken()
	return token.IsElevated(), nil
}

// wintunDLLCandidates — где искать wintun.dll: рядом с exe, в
// <exeDir>\resources\engine, в текущей папке и в <cwd>\resources\engine.
func wintunDLLCandidates() []string {
	var out []string
	seen := make(map[string]struct{}, 4)
	add := func(path string) {
		path = filepath.Clean(path)
		key := strings.ToLower(path)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, path)
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		add(filepath.Join(dir, wintunDLLName))
		add(filepath.Join(dir, "resources", "engine", wintunDLLName))
	}
	if wd, err := os.Getwd(); err == nil {
		add(filepath.Join(wd, wintunDLLName))
		add(filepath.Join(wd, "resources", "engine", wintunDLLName))
	}
	if len(out) == 0 {
		add(wintunDLLName)
	}
	return out
}

// resolveWintunDLL возвращает найденный путь к wintun.dll.
func resolveWintunDLL() (string, error) {
	candidates := wintunDLLCandidates()
	for _, path := range candidates {
		if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
			return path, nil
		}
	}
	return "", fmt.Errorf("не найден %s (ожидался %s)", wintunDLLName, candidates[0])
}

// wintunPreflightMessage проверяет готовность к системному туннелю и
// возвращает код выхода вместе с машинным маркером. Пустой маркер — всё готово.
//
// Порядок намеренно начинается с wintun.dll, а не с прав: проверка файла не
// требует администратора, поэтому ветка WINTUN_MISSING воспроизводима и в
// непривилегированном запуске, а UI узнаёт о недостающем драйвере сразу.
func wintunPreflightMessage() (int, string) {
	candidates := wintunDLLCandidates()
	found := ""
	for _, path := range candidates {
		if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
			found = path
			break
		}
	}
	if found == "" {
		return exitWintunMissing, "WINTUN_MISSING|" + candidates[0]
	}
	elevated, err := wintunElevated()
	if err != nil {
		return exitTunnelSetupFailed, "TUNNEL_SETUP_FAILED|" + sanitizeEngineMessage(err.Error())
	}
	if !elevated {
		return exitElevationRequired, "ELEVATION_REQUIRED|wintun"
	}
	return 0, ""
}

// ensureWintunDLLPlacement кладёт dll рядом с exe, если она нашлась только в
// текущей папке: загрузчик wintun (golang.zx2c4.com/wintun) ищет библиотеку
// только в каталоге приложения и System32.
func ensureWintunDLLPlacement(dllPath string) error {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	target := filepath.Join(filepath.Dir(exe), wintunDLLName)
	if strings.EqualFold(filepath.Clean(target), filepath.Clean(dllPath)) {
		return nil
	}
	if fi, statErr := os.Stat(target); statErr == nil && !fi.IsDir() {
		return nil
	}
	data, readErr := os.ReadFile(dllPath)
	if readErr != nil {
		return fmt.Errorf("чтение %s: %w", dllPath, readErr)
	}
	if writeErr := os.WriteFile(target, data, 0o644); writeErr != nil {
		return fmt.Errorf("%s найдена в %s, но её не удалось положить рядом с движком (%s): %w",
			wintunDLLName, dllPath, target, writeErr)
	}
	log.Printf("[WINTUN] %s скопирована рядом с движком: %s", wintunDLLName, target)
	return nil
}

// wintunExecutor — запуск netsh/route.exe; вынесен в поле туннеля, чтобы
// юнит-тесты проверяли teardown без реальных команд.
type wintunExecutor func(ctx context.Context, tool string, args ...string) (string, error)

// wintunExecCmd запускает утилиту с таймаутом и скрытым окном (движок живёт
// в GUI-процессе, мигающие консоли недопустимы).
func wintunExecCmd(ctx context.Context, tool string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, wintunCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, tool, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if cmdCtx.Err() == context.DeadlineExceeded {
			return text, fmt.Errorf("таймаут %s: %s", wintunCmdTimeout, commandLine(tool, args))
		}
		if text != "" {
			return text, fmt.Errorf("%s: %w (%s)", commandLine(tool, args), err, truncateWintunOutput(text))
		}
		return text, fmt.Errorf("%s: %w", commandLine(tool, args), err)
	}
	return text, nil
}

func truncateWintunOutput(text string) string {
	text = strings.ToValidUTF8(text, "")
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(text))
	if len(text) > wintunMaxCmdOutputLog {
		return text[:wintunMaxCmdOutputLog] + "..."
	}
	return text
}

// findAdapterIfIndex перебирает IPv4-адаптеры через GetAdaptersAddresses.
// Через GetAdaptersAddresses, а не парсинг netsh: имя адаптера может содержать
// пробелы, а IP-адрес интерфейса из route print однозначно ведёт к ifindex.
func findAdapterIfIndex(match func(*windows.IpAdapterAddresses) bool) uint32 {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	var size uint32
	// Первый вызов — только чтобы узнать размер: ERROR_BUFFER_OVERFLOW ожидаем.
	if err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, nil, &size); err != nil && err != windows.ERROR_BUFFER_OVERFLOW {
		return 0
	}
	if size == 0 {
		return 0
	}
	buf := make([]byte, size)
	head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	if err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, head, &size); err != nil {
		return 0
	}
	for adapter := head; adapter != nil; adapter = adapter.Next {
		if match(adapter) {
			return adapter.IfIndex
		}
	}
	return 0
}

// adapterIfIndexByName ищет ifindex по отображаемому имени адаптера.
func adapterIfIndexByName(name string) uint32 {
	return findAdapterIfIndex(func(adapter *windows.IpAdapterAddresses) bool {
		return strings.EqualFold(windows.UTF16PtrToString(adapter.FriendlyName), name)
	})
}

// adapterIfIndexByIPv4 ищет ifindex по unicast-адресу интерфейса.
func adapterIfIndexByIPv4(ip netip.Addr) uint32 {
	if !ip.IsValid() {
		return 0
	}
	want := ip.Unmap()
	return findAdapterIfIndex(func(adapter *windows.IpAdapterAddresses) bool {
		for unicast := adapter.FirstUnicastAddress; unicast != nil; unicast = unicast.Next {
			candidate, ok := netip.AddrFromSlice(unicast.Address.IP())
			if ok && candidate.Unmap() == want {
				return true
			}
		}
		return false
	})
}

// detectPhysicalDefaultRoute снимает физический маршрут по умолчанию ДО
// поднятия туннеля: позже таблица уже будет содержать 0.0.0.0/0 через WinTUN.
func detectPhysicalDefaultRoute(ctx context.Context) (gateway netip.Addr, ifIndex uint32, ifaceIP netip.Addr, err error) {
	out, runErr := wintunExecCmd(ctx, "route", "print", "-4")
	if runErr != nil {
		return netip.Addr{}, 0, netip.Addr{}, fmt.Errorf("route print -4: %w", runErr)
	}
	entries, parseErr := parseRoutePrintV4(out)
	if parseErr != nil {
		return netip.Addr{}, 0, netip.Addr{}, parseErr
	}
	best, selectErr := selectDefaultRoute(entries)
	if selectErr != nil {
		return netip.Addr{}, 0, netip.Addr{}, selectErr
	}
	return best.Gateway, adapterIfIndexByIPv4(best.Interface), best.Interface, nil
}

// wintunRouteKind — тип маршрута, добавленного режимом (нужен для teardown).
type wintunRouteKind string

const (
	wintunRouteBypass  wintunRouteKind = "bypass"
	wintunRouteDefault wintunRouteKind = "default"
)

// wintunRoute — запись о добавленном маршруте для идемпотентного снятия.
type wintunRoute struct {
	Kind    wintunRouteKind
	IP      netip.Addr
	Gateway netip.Addr
	IfIndex uint32
}

// wintunTunnel — состояние поднятого системного туннеля.
type wintunTunnel struct {
	opts   wintunOptions
	name   string
	mtu    int
	run    wintunExecutor
	dev    *device.Device
	tunDev tun.Device

	physGateway netip.Addr
	physIfIndex uint32
	selfIfIndex uint32
	dns         []netip.Addr

	mu     sync.Mutex
	closed bool
	bypass map[netip.Addr]struct{}
	routes []wintunRoute
	once   sync.Once
}

func newWintunTunnel(opts wintunOptions, name string, mtu int, dev *device.Device, tunDev tun.Device) *wintunTunnel {
	return &wintunTunnel{
		opts:   opts,
		name:   name,
		mtu:    mtu,
		run:    wintunExecCmd,
		dev:    dev,
		tunDev: tunDev,
		bypass: make(map[netip.Addr]struct{}),
	}
}

// runWintunTunnel поднимает системный туннель, настраивает маршруты/DNS и
// держит его до отмены ctx. При любой ошибке настройки возвращает её (main
// печатает TUNNEL_SETUP_FAILED| и завершается с кодом 7); teardown выполняется
// всегда через defer и идемпотентен.
func runWintunTunnel(ctx context.Context, conf string, opts wintunOptions) error {
	cfg, err := parseWgQuick(conf)
	if err != nil {
		return fmt.Errorf("разбор WireGuard-конфига: %w", err)
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = wintunDefaultInterfaceName
	}
	mtu := cfg.mtu
	if opts.MTU > 0 {
		mtu = opts.MTU
	}
	log.Printf("[WINTUN] Поднимаю системный туннель: адаптер %q, MTU %d, WG-endpoint %s", name, mtu, cfg.endpoint)

	dllPath, err := resolveWintunDLL()
	if err != nil {
		return err
	}
	if err := ensureWintunDLLPlacement(dllPath); err != nil {
		return err
	}

	physGateway, physIfIndex, physIface, err := detectPhysicalDefaultRoute(ctx)
	if err != nil {
		return fmt.Errorf("физический маршрут по умолчанию: %w", err)
	}
	log.Printf("[WINTUN] Физический шлюз %s (интерфейс %s, if=%d) — через него пойдут bypass-маршруты", physGateway, physIface, physIfIndex)

	dev, tunDev, err := createWintunDevice(name, mtu, cfg)
	if err != nil {
		return err
	}

	tunnel := newWintunTunnel(opts, name, mtu, dev, tunDev)
	tunnel.physGateway = physGateway
	tunnel.physIfIndex = physIfIndex
	defer tunnel.teardown()

	if err := tunnel.apply(ctx, cfg, conf); err != nil {
		return err
	}
	fmt.Printf("ROUTES_APPLIED|if=%s|mtu=%d\n", tunnel.name, tunnel.mtu)
	setTurnTargetsChangedHook(tunnel.onTurnTargetsChanged)
	log.Printf("[WINTUN] Системный туннель поднят: трафик по умолчанию идёт через WinTUN")

	<-ctx.Done()
	return nil
}

// createWintunDevice создаёт WinTUN-адаптер и поднимает userspace WireGuard.
func createWintunDevice(name string, mtu int, cfg *wgQuickConfig) (*device.Device, tun.Device, error) {
	tunDev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("WinTUN-адаптер %q: %w", name, err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "[WG-WINTUN] "))
	if err := dev.IpcSet(cfg.ipcRequest()); err != nil {
		dev.Close()
		_ = tunDev.Close()
		return nil, nil, fmt.Errorf("WireGuard IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = tunDev.Close()
		return nil, nil, fmt.Errorf("WireGuard Up: %w", err)
	}
	return dev, tunDev, nil
}

// apply настраивает адаптер: адрес, метрика, DNS, bypass-маршруты и маршрут по
// умолчанию через туннель.
func (t *wintunTunnel) apply(ctx context.Context, cfg *wgQuickConfig, conf string) error {
	prefixes := addressPrefixesFromWgConf(conf)
	if len(prefixes) == 0 {
		return fmt.Errorf("в WG-конфиге нет IPv4-адреса [Interface] Address")
	}
	address := prefixes[0]
	selfIfIndex, err := waitAdapterIfIndex(ctx, t.name)
	if err != nil {
		return err
	}
	t.selfIfIndex = selfIfIndex
	log.Printf("[WINTUN] Адаптер %q: if=%d, адрес %s/%d", t.name, selfIfIndex, address.Addr, address.Prefix)

	if err := t.runChecked(ctx, "netsh", buildNetshSetAddressArgs(t.name, address.Addr.String(), ipv4MaskString(address.Prefix))); err != nil {
		return fmt.Errorf("статический адрес адаптера: %w", err)
	}
	if err := t.runChecked(ctx, "netsh", buildNetshSetInterfaceMetricArgs(t.name, wintunInterfaceMetric)); err != nil {
		return fmt.Errorf("метрика интерфейса: %w", err)
	}
	if err := t.configureDNS(ctx, cfg.dns); err != nil {
		return err
	}
	if err := t.configureBypass(ctx); err != nil {
		return err
	}
	if err := t.addDefaultRoute(ctx); err != nil {
		return err
	}
	return nil
}

// waitAdapterIfIndex ждёт регистрации адаптера в системе.
func waitAdapterIfIndex(ctx context.Context, name string) (uint32, error) {
	deadline := time.Now().Add(wintunAdapterReadyTimeout)
	for {
		if index := adapterIfIndexByName(name); index != 0 {
			return index, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("адаптер %q не появился за %s", name, wintunAdapterReadyTimeout)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(wintunAdapterPollInterval):
		}
	}
}

// configureDNS ставит DNS из WG-конфига на адаптер (только IPv4: netsh
// interface ipv4 не умеет IPv6-серверы).
func (t *wintunTunnel) configureDNS(ctx context.Context, dns []netip.Addr) error {
	var servers []netip.Addr
	for _, addr := range dns {
		addr = addr.Unmap()
		if addr.Is4() {
			servers = append(servers, addr)
		}
	}
	if len(servers) == 0 {
		log.Printf("[WINTUN] В WG-конфиге нет IPv4 DNS — DNS адаптера оставляю как есть")
		return nil
	}
	if err := t.runChecked(ctx, "netsh", buildNetshSetPrimaryDNSArgs(t.name, servers[0].String())); err != nil {
		return fmt.Errorf("DNS адаптера: %w", err)
	}
	t.dns = servers[:1]
	for i, addr := range servers[1:] {
		if err := t.runChecked(ctx, "netsh", buildNetshAddDNSArgs(t.name, addr.String(), i+2)); err != nil {
			return fmt.Errorf("дополнительный DNS адаптера: %w", err)
		}
	}
	t.dns = servers
	return nil
}

// configureBypass добавляет /32 через физический шлюз для сервера, TURN-relay
// и DNS движка — иначе они уйдут в собственный туннель (петля).
func (t *wintunTunnel) configureBypass(ctx context.Context) error {
	targets := t.collectBypassTargets(ctx)
	if len(targets) == 0 {
		log.Printf("[WINTUN] Bypass-цели не найдены: маршруты к серверу/relay добавятся при смене кредов")
		return nil
	}
	for _, ip := range targets {
		if err := t.addBypassRoute(ctx, ip); err != nil {
			return fmt.Errorf("bypass-маршрут %s: %w", ip, err)
		}
	}
	log.Printf("[WINTUN] Bypass-маршруты добавлены: %d", len(targets))
	return nil
}

// collectBypassTargets собирает IPv4 сервера (-peer), TURN-relay текущих
// кредов, свои TURN-адреса (-turn) и DNS движка.
func (t *wintunTunnel) collectBypassTargets(ctx context.Context) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, 8)
	var out []netip.Addr
	add := func(addr netip.Addr) {
		addr = addr.Unmap()
		if !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() {
			return
		}
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	for _, addr := range resolveIPv4(ctx, hostFromTurnEntry(t.opts.PeerAddr)) {
		add(addr)
	}
	entries := append(snapshotActiveTurnURLs(), t.opts.TurnHosts...)
	for _, entry := range entries {
		for _, addr := range resolveIPv4(ctx, hostFromTurnEntry(entry)) {
			add(addr)
		}
	}
	for _, entry := range t.opts.DNS {
		for _, addr := range resolveIPv4(ctx, hostFromTurnEntry(entry)) {
			add(addr)
		}
	}
	return out
}

// onTurnTargetsChanged — хук group_creds.go: новые relay получают bypass до
// того, как воркеры начнут через них ходить. Работает в горутине, чтобы не
// тормозить replace в горячем пути воркеров.
func (t *wintunTunnel) onTurnTargetsChanged(urls []string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wintunCmdTimeout)
		defer cancel()
		for _, entry := range urls {
			for _, addr := range resolveIPv4(ctx, hostFromTurnEntry(entry)) {
				if err := t.addBypassRoute(ctx, addr); err != nil {
					log.Printf("[WINTUN] bypass для нового TURN-relay %s не добавлен: %v", addr, err)
				}
			}
		}
	}()
}

// addBypassRoute добавляет /32 через физический шлюз ровно один раз.
func (t *wintunTunnel) addBypassRoute(ctx context.Context, ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	if _, exists := t.bypass[ip]; exists {
		return nil
	}
	if err := t.runChecked(ctx, "route", buildRouteAddBypassArgs(ip, t.physGateway, t.physIfIndex, wintunBypassMetric)); err != nil {
		// Если маршрут остался от прошлого аварийного завершения, удаляем и добавляем заново.
		_ = t.runChecked(ctx, "route", buildRouteDeleteBypassArgs(ip, t.physIfIndex))
		if retryErr := t.runChecked(ctx, "route", buildRouteAddBypassArgs(ip, t.physGateway, t.physIfIndex, wintunBypassMetric)); retryErr != nil {
			return retryErr
		}
	}
	t.bypass[ip] = struct{}{}
	t.routes = append(t.routes, wintunRoute{
		Kind:    wintunRouteBypass,
		IP:      ip,
		Gateway: t.physGateway,
		IfIndex: t.physIfIndex,
	})
	return nil
}

// addDefaultRoute направляет 0.0.0.0/0 в WinTUN. netsh умеет on-link маршрут
// (nexthop 0.0.0.0), route.exe — резервный вариант.
func (t *wintunTunnel) addDefaultRoute(ctx context.Context) error {
	if t.selfIfIndex == 0 {
		return fmt.Errorf("неизвестен ifindex адаптера %q", t.name)
	}
	if err := t.runChecked(ctx, "netsh", buildNetshAddDefaultRouteArgs(t.selfIfIndex, wintunDefaultRouteMetric)); err != nil {
		log.Printf("[WINTUN] netsh не принял default-маршрут (%v) — пробую route.exe", err)
		if routeErr := t.runChecked(ctx, "route", buildRouteAddDefaultArgs(t.selfIfIndex, wintunDefaultRouteMetric)); routeErr != nil {
			return fmt.Errorf("маршрут по умолчанию через адаптер: %w", routeErr)
		}
	}
	t.mu.Lock()
	t.routes = append(t.routes, wintunRoute{Kind: wintunRouteDefault, IfIndex: t.selfIfIndex})
	t.mu.Unlock()
	return nil
}

// teardown снимает добавленные маршруты, возвращает DNS адаптера в
// автоматический режим и закрывает WG-устройство/WinTUN-сессию. Идемпотентен:
// повторный вызов (defer + явный STOP) ничего не делает.
func (t *wintunTunnel) teardown() {
	t.once.Do(func() {
		setTurnTargetsChangedHook(nil)

		t.mu.Lock()
		t.closed = true
		routes := make([]wintunRoute, len(t.routes))
		copy(routes, t.routes)
		t.routes = nil
		t.bypass = make(map[netip.Addr]struct{})
		dns := append([]netip.Addr(nil), t.dns...)
		t.mu.Unlock()

		ctx := context.Background()
		var failures []string
		for i := len(routes) - 1; i >= 0; i-- {
			if err := t.removeRoute(ctx, routes[i]); err != nil {
				failures = append(failures, err.Error())
			}
		}
		if len(dns) > 0 {
			if err := t.runChecked(ctx, "netsh", buildNetshResetDNSArgs(t.name)); err != nil {
				log.Printf("[WINTUN] DNS адаптера не вернулся в автоматический режим: %v", err)
			}
		}
		if t.dev != nil {
			t.dev.Close()
		}
		if t.tunDev != nil {
			_ = t.tunDev.Close()
		}
		if len(failures) > 0 {
			message := sanitizeEngineMessage(strings.Join(failures, "; "))
			log.Printf("[WINTUN] ROUTES_CLEANUP_FAILED|%s", message)
			fmt.Printf("ROUTES_CLEANUP_FAILED|%s\n", message)
			return
		}
		log.Printf("[WINTUN] Системный туннель снят")
	})
}

// removeRoute снимает один маршрут; для default есть резервный вариант.
func (t *wintunTunnel) removeRoute(ctx context.Context, route wintunRoute) error {
	switch route.Kind {
	case wintunRouteDefault:
		if err := t.runChecked(ctx, "netsh", buildNetshDeleteDefaultRouteArgs(route.IfIndex)); err != nil {
			if routeErr := t.runChecked(ctx, "route", buildRouteDeleteDefaultArgs(route.IfIndex)); routeErr != nil {
				return fmt.Errorf("маршрут по умолчанию: %w", err)
			}
		}
		return nil
	case wintunRouteBypass:
		if err := t.runChecked(ctx, "route", buildRouteDeleteBypassArgs(route.IP, route.IfIndex)); err != nil {
			return fmt.Errorf("bypass %s: %w", route.IP, err)
		}
		return nil
	default:
		return nil
	}
}

// runChecked выполняет команду с логом и проверкой кода возврата.
func (t *wintunTunnel) runChecked(ctx context.Context, tool string, args []string) error {
	log.Printf("[WINTUN] %s", commandLine(tool, args))
	out, err := t.run(ctx, tool, args...)
	if err != nil {
		return err
	}
	if text := truncateWintunOutput(out); text != "" {
		log.Printf("[WINTUN] ok: %s", text)
	}
	return nil
}

// resolveIPv4 приводит хост к списку IPv4-адресов (IP как есть, имя — через
// резолвер движка с таймаутом).
func resolveIPv4(ctx context.Context, host string) []netip.Addr {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			return []netip.Addr{addr}
		}
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, wintunBypassResolveTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		log.Printf("[WINTUN] Не удалось разрешить %q для bypass-маршрута: %v", host, err)
		return nil
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			out = append(out, addr)
		}
	}
	return out
}
