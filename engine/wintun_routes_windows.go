//go:build windows

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Вся «чистая» логика Windows-режима: построение аргументов netsh/route.exe и
// разбор вывода route print -4. Здесь нет ни одного вызова ОС, поэтому эти
// функции покрыты юнит-тестами без прав администратора и без реальных
// интерфейсов (в фикстурах — только адреса RFC 5737).

// wintunAddrPrefix — IPv4-адрес адаптера вместе с длиной префикса.
type wintunAddrPrefix struct {
	Addr   netip.Addr
	Prefix int
}

// addressPrefixesFromWgConf вытаскивает IPv4-адреса с префиксами из
// [Interface] Address WG-конфига. parseWgQuick (socks_wg.go) намеренно хранит
// только адрес без маски, а netsh для статического адреса нужна и маска.
func addressPrefixesFromWgConf(conf string) []wintunAddrPrefix {
	var out []wintunAddrPrefix
	section := ""
	for _, raw := range strings.Split(conf, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section != "interface" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "address") {
			continue
		}
		for _, part := range strings.Split(val, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if prefix, err := netip.ParsePrefix(part); err == nil {
				addr := prefix.Addr().Unmap()
				if addr.Is4() {
					out = append(out, wintunAddrPrefix{Addr: addr, Prefix: prefix.Bits()})
				}
				continue
			}
			addr, err := netip.ParseAddr(part)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if addr.Is4() {
				out = append(out, wintunAddrPrefix{Addr: addr, Prefix: 32})
			}
		}
	}
	return out
}

// ipv4MaskString превращает длину префикса в десятичную маску для netsh.
func ipv4MaskString(prefix int) string {
	if prefix < 0 {
		prefix = 0
	}
	if prefix > 32 {
		prefix = 32
	}
	return net.IP(net.CIDRMask(prefix, 32)).String()
}

// parseRoutePrintV4 разбирает вывод `route print -4`. Заголовки не ищем
// намеренно: route.exe локализован (русские «Активные маршруты:»), а формат
// строки с пятью полями одинаков в любой локали. Строки IPv6 и списки
// интерфейсов не подходят под «4 IP + метрика» и отбрасываются.
func parseRoutePrintV4(text string) ([]ipv4RouteEntry, error) {
	var entries []ipv4RouteEntry
	scanned := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 5 {
			continue
		}
		destination, ok := parseIPv4Field(fields[0])
		if !ok {
			continue
		}
		mask, ok := parseIPv4Field(fields[1])
		if !ok {
			continue
		}
		gateway, ok := parseIPv4Field(fields[2])
		if !ok {
			continue
		}
		iface, ok := parseIPv4Field(fields[3])
		if !ok {
			continue
		}
		metric, err := strconv.Atoi(fields[4])
		if err != nil || metric < 0 {
			continue
		}
		scanned++
		entries = append(entries, ipv4RouteEntry{
			Destination: destination,
			Mask:        mask,
			Gateway:     gateway,
			Interface:   iface,
			Metric:      metric,
		})
	}
	if scanned == 0 {
		return nil, fmt.Errorf("в выводе route print -4 не найдено ни одного IPv4-маршрута")
	}
	return entries, nil
}

func parseIPv4Field(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, false
	}
	return addr, true
}

// ipv4RouteEntry — одна строка таблицы маршрутов IPv4.
type ipv4RouteEntry struct {
	Destination netip.Addr
	Mask        netip.Addr
	Gateway     netip.Addr
	Interface   netip.Addr
	Metric      int
}

// selectDefaultRoute выбирает маршрут по умолчанию (0.0.0.0/0) с минимальной
// метрикой. Именно его шлюз и адрес интерфейса нужны для bypass-маршрутов:
// они снимаются ДО поднятия туннеля, пока таблица ещё физическая.
func selectDefaultRoute(entries []ipv4RouteEntry) (ipv4RouteEntry, error) {
	var best ipv4RouteEntry
	found := false
	for _, entry := range entries {
		if !entry.Destination.IsUnspecified() || !entry.Mask.IsUnspecified() {
			continue
		}
		if entry.Gateway.IsUnspecified() || entry.Gateway.IsLoopback() {
			continue
		}
		if !found || entry.Metric < best.Metric {
			best = entry
			found = true
		}
	}
	if !found {
		return ipv4RouteEntry{}, fmt.Errorf("не найден IPv4-маршрут по умолчанию")
	}
	return best, nil
}

// hostFromTurnEntry достаёт хост из TURN-записи любого вида: turn:IP:port,
// IP:port, IP, host?transport=tcp.
func hostFromTurnEntry(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	entry = strings.SplitN(entry, "?", 2)[0]
	entry = strings.TrimPrefix(strings.TrimPrefix(entry, "turn:"), "turns:")
	entry = strings.TrimSpace(entry)
	if host, _, err := net.SplitHostPort(entry); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(entry, "[]")
}

// --- Построители команд netsh/route.exe -------------------------------------

// buildNetshSetAddressArgs — статический IPv4-адрес и маска на адаптере.
func buildNetshSetAddressArgs(ifName, ip, mask string) []string {
	return []string{
		"interface", "ipv4", "set", "address",
		"name=" + ifName, "source=static", "address=" + ip, "mask=" + mask,
	}
}

// buildNetshSetInterfaceMetricArgs — метрика интерфейса (адаптер должен быть
// приоритетнее физического, иначе default-маршрут через него не выиграет).
func buildNetshSetInterfaceMetricArgs(ifName string, metric int) []string {
	return []string{
		"interface", "ipv4", "set", "interface",
		ifName, "metric=" + strconv.Itoa(metric),
	}
}

// buildNetshSetPrimaryDNSArgs — первый (основной) DNS-сервер адаптера.
func buildNetshSetPrimaryDNSArgs(ifName, dns string) []string {
	return []string{
		"interface", "ipv4", "set", "dnsservers",
		"name=" + ifName, "source=static", "address=" + dns,
		"register=primary", "validate=no",
	}
}

// buildNetshAddDNSArgs — дополнительные DNS-серверы адаптера (index >= 2).
func buildNetshAddDNSArgs(ifName, dns string, index int) []string {
	return []string{
		"interface", "ipv4", "add", "dnsservers",
		"name=" + ifName, "address=" + dns,
		"index=" + strconv.Itoa(index), "validate=no",
	}
}

// buildNetshResetDNSArgs — вернуть DNS адаптера в автоматический режим.
func buildNetshResetDNSArgs(ifName string) []string {
	return []string{
		"interface", "ipv4", "set", "dnsservers",
		"name=" + ifName, "source=dhcp",
	}
}

// buildNetshAddDefaultRouteArgs — маршрут 0.0.0.0/0 через WinTUN-адаптер
// (on-link, nexthop 0.0.0.0). Интерфейс задаём по ifindex: имя адаптера
// содержит пробел, а индексу netsh доверяет однозначно.
func buildNetshAddDefaultRouteArgs(ifIndex uint32, metric int) []string {
	return []string{
		"interface", "ipv4", "add", "route",
		"prefix=0.0.0.0/0", "interface=" + strconv.FormatUint(uint64(ifIndex), 10),
		"nexthop=0.0.0.0", "metric=" + strconv.Itoa(metric), "store=active",
	}
}

// buildNetshDeleteDefaultRouteArgs — снятие маршрута 0.0.0.0/0 с адаптера.
func buildNetshDeleteDefaultRouteArgs(ifIndex uint32) []string {
	return []string{
		"interface", "ipv4", "delete", "route",
		"prefix=0.0.0.0/0", "interface=" + strconv.FormatUint(uint64(ifIndex), 10),
		"store=active",
	}
}

// buildRouteAddDefaultArgs — резервный вариант default-маршрута через route.exe,
// если netsh не принял on-link маршрут.
func buildRouteAddDefaultArgs(ifIndex uint32, metric int) []string {
	return []string{
		"add", "0.0.0.0", "mask", "0.0.0.0", "0.0.0.0",
		"metric", strconv.Itoa(metric),
		"if", strconv.FormatUint(uint64(ifIndex), 10),
	}
}

// buildRouteDeleteDefaultArgs — снятие default-маршрута через route.exe.
func buildRouteDeleteDefaultArgs(ifIndex uint32) []string {
	return []string{
		"delete", "0.0.0.0", "mask", "0.0.0.0",
		"if", strconv.FormatUint(uint64(ifIndex), 10),
	}
}

// buildRouteAddBypassArgs — /32 через физический шлюз: сервер, TURN-relay и
// локальные DNS должны ходить мимо туннеля.
func buildRouteAddBypassArgs(ip, gateway netip.Addr, ifIndex uint32, metric int) []string {
	args := []string{
		"add", ip.String(), "mask", "255.255.255.255", gateway.String(),
		"metric", strconv.Itoa(metric),
	}
	if ifIndex > 0 {
		args = append(args, "if", strconv.FormatUint(uint64(ifIndex), 10))
	}
	return args
}

// buildRouteDeleteBypassArgs — снятие bypass-маршрута /32.
func buildRouteDeleteBypassArgs(ip netip.Addr, ifIndex uint32) []string {
	args := []string{"delete", ip.String(), "mask", "255.255.255.255"}
	if ifIndex > 0 {
		args = append(args, "if", strconv.FormatUint(uint64(ifIndex), 10))
	}
	return args
}

// commandLine собирает строку команды для логов и текстов ошибок.
func commandLine(tool string, args []string) string {
	if len(args) == 0 {
		return tool
	}
	return tool + " " + strings.Join(args, " ")
}
