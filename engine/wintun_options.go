package main

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// wintunOptions — параметры Windows-режима системного туннеля (-mode wintun).
//
// Платформенные реализации живут в wintun_windows.go (//go:build windows) и
// wintun_other.go (//go:build !windows); этот файл собирается везде, чтобы
// main.go мог передать параметры без windows-специфики.
type wintunOptions struct {
	// Name — имя WinTUN-адаптера (-wintun-name). Пустое — имя по умолчанию.
	Name string
	// MTU — переопределение MTU из WG-конфига (-wintun-mtu). 0 — из конфига.
	MTU int
	// PeerAddr — адрес сервера из -peer (host:port). Нужен для bypass-маршрута:
	// иначе трафик до сервера уйдёт в собственный туннель.
	PeerAddr string
	// TurnHosts — свои TURN-адреса из -turn: тоже получают bypass-маршрут.
	TurnHosts []string
	// DNS — явные IPv4 DNS движка (-go-dns/-dns-fallback), которые нельзя
	// заворачивать в туннель, иначе их резолв уйдёт в петлю.
	DNS []string
}

// engineDNSBypassTargets собирает явные IPv4-адреса DNS движка из -go-dns и
// -dns-fallback. После поднятия туннеля без bypass DNS локальной сети и
// оператора стали бы недоступны (их запросы ушли бы в туннель).
func engineDNSBypassTargets(goDNS, dnsFallback string) []string {
	seen := make(map[string]struct{}, 4)
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if host, _, err := net.SplitHostPort(raw); err == nil {
			raw = host
		}
		raw = strings.Trim(raw, "[]")
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return // имя хоста: резолвить его до туннеля здесь нечего
		}
		addr = addr.Unmap()
		if !addr.Is4() || addr.IsLoopback() || addr.IsUnspecified() {
			return
		}
		key := addr.String()
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}

	arg := strings.TrimSpace(goDNS)
	lower := strings.ToLower(arg)
	switch {
	case strings.HasPrefix(lower, "custom:"):
		add(arg[len("custom:"):])
	case strings.HasPrefix(lower, "doh:"):
		if parsed, err := url.Parse(strings.TrimSpace(arg[len("doh:"):])); err == nil {
			add(parsed.Hostname())
		}
	default:
		add(arg)
	}
	for _, entry := range parseDNSFallback(dnsFallback) {
		add(entry)
	}
	return out
}
