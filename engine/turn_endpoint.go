package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pion/turn/v5"
)

// Транспорт до TURN-relay VK. Сама TURN/RTP-obfs логика от него не зависит,
// меняется только то, как телефон доходит до сервера VK:
//   - udp: как раньше;
//   - tcp: STUN/ChannelData поверх обычного TCP (turn.NewSTUNConn).
//
// TURN по TLS проверяли: VK не выдаёт turns:-адресов и не принимает TLS на
// своих TURN-серверах, поэтому такого транспорта нет.
const (
	turnTransportUDP = "udp"
	turnTransportTCP = "tcp"

	defaultTURNPort = "3478"
	turnDialTimeout = 10 * time.Second
)

func normalizeTurnTransport(s string) string {
	if strings.EqualFold(strings.TrimSpace(s), turnTransportTCP) {
		return turnTransportTCP
	}
	return turnTransportUDP
}

// turnURLsToAddresses приводит turn_server.urls из ответа VK к виду host:port.
func turnURLsToAddresses(urls []string) []string {
	var addresses []string
	for _, urlStr := range urls {
		clean := strings.Split(strings.TrimSpace(urlStr), "?")[0]
		address := strings.TrimPrefix(strings.TrimPrefix(clean, "turn:"), "turns:")
		if address != "" {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// turnURLsToEntries нормализует TURN URL так же, как turnURLsToAddresses, но
// сохраняет явный ?transport=udp|tcp (нужно для провайдеров вроде DION, где
// UDP и TCP живут на разных портах: 3478/udp vs 443/tcp). URL без параметра
// transport остаются голым host:port для 100 % совместимости с VK/OK.
func turnURLsToEntries(urls []string) []string {
	var entries []string
	for _, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		addrPart, queryPart, hasQ := strings.Cut(raw, "?")
		address := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(addrPart, "turn:"), "turns:"))
		if address == "" {
			continue
		}
		if hasQ {
			if params, err := url.ParseQuery(queryPart); err == nil {
				if vals := params["transport"]; len(vals) == 1 {
					t := strings.ToLower(strings.TrimSpace(vals[0]))
					if t == turnTransportUDP || t == turnTransportTCP {
						entries = append(entries, address+"?transport="+t)
						continue
					}
				}
			}
		}
		entries = append(entries, address)
	}
	return entries
}

// parseTurnEntry разбирает элемент списка TURN-кандидатов на адрес (host[:port])
// и опциональный транспорт ("udp", "tcp" или "" для legacy-записей без метки).
func parseTurnEntry(entry string) (addr, transport string) {
	entry = strings.TrimSpace(entry)
	addrPart, queryPart, hasQ := strings.Cut(entry, "?")
	addr = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(addrPart, "turn:"), "turns:"))
	if hasQ {
		if params, err := url.ParseQuery(queryPart); err == nil {
			if vals := params["transport"]; len(vals) == 1 {
				t := strings.ToLower(strings.TrimSpace(vals[0]))
				if t == turnTransportUDP || t == turnTransportTCP {
					transport = t
				}
			}
		}
	}
	return addr, transport
}

// filterTurnEntriesForTransport отбирает TURN-кандидатов под нужный транспорт:
//   - для UDP: явные ?transport=udp и неразмеченные записи (никогда ?transport=tcp);
//   - для TCP: явные ?transport=tcp, если они есть; иначе неразмеченные (legacy VK/OK).
//
// Если после отбора список пуст (нештатный конфиг), возвращается исходный срез.
func filterTurnEntriesForTransport(entries []string, wantTransport string) []string {
	if len(entries) == 0 {
		return entries
	}
	wantTransport = normalizeTurnTransport(wantTransport)
	var matching, untagged []string
	for _, entry := range entries {
		_, tr := parseTurnEntry(entry)
		switch tr {
		case wantTransport:
			matching = append(matching, entry)
		case "":
			untagged = append(untagged, entry)
		}
	}
	if wantTransport == turnTransportTCP {
		if len(matching) > 0 {
			return matching
		}
		if len(untagged) > 0 {
			return untagged
		}
		return entries
	}
	// UDP: сохраняем порядок исходного списка для udp + untagged.
	if len(matching) > 0 || len(untagged) > 0 {
		out := make([]string, 0, len(matching)+len(untagged))
		for _, entry := range entries {
			_, tr := parseTurnEntry(entry)
			if tr == turnTransportUDP || tr == "" {
				out = append(out, entry)
			}
		}
		return out
	}
	return entries
}

// splitHostPortDefault — net.SplitHostPort, но допускает адрес без порта.
func splitHostPortDefault(s, defPort string) (string, string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", fmt.Errorf("пустой адрес")
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if host == "" {
			return "", "", fmt.Errorf("пустой хост в %q", s)
		}
		return host, port, nil
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	if strings.ContainsAny(host, "[]") {
		return "", "", fmt.Errorf("некорректный адрес %q", s)
	}
	return host, defPort, nil
}

// parseTurnHosts разбирает список своих TURN-адресов из -turn
// ("1.2.3.4, 5.6.7.8:3478, [2001:db8::1]:443").
func parseTurnHosts(s string) []string {
	var hosts []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t'
	}) {
		if part = strings.TrimSpace(part); part != "" {
			hosts = append(hosts, part)
		}
	}
	return hosts
}

// turnTarget — куда и как подключаться к TURN для одной сессии.
type turnTarget struct {
	Addr      string // host:port для dial и для turn.ClientConfig
	Transport string
}

// turnTargetSubnetKey возвращает ключ подсети для диверсификации TURN-кандидатов:
//   - IPv4 -> /24 ("a.b.c.0/24")
//   - IPv6 -> /48 ("2001:db8:1234::/48")
//   - доменное имя -> lower-case host
func turnTargetSubnetKey(addr string) string {
	host, _, err := splitHostPortDefault(addr, defaultTURNPort)
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
		}
		ip16 := ip.To16()
		return ip16.Mask(net.CIDRMask(48, 128)).String() + "/48"
	}
	return strings.ToLower(host)
}

// diversifyTargetsBySubnet переупорядочивает кандидатов жадным round-robin по
// уникальным подсетям (/24 для IPv4, /48 для IPv6, host для доменов), сохраняя
// относительный порядок внутри каждого прохода.
func diversifyTargetsBySubnet(targets []turnTarget) []turnTarget {
	if len(targets) <= 1 {
		return targets
	}
	out := make([]turnTarget, 0, len(targets))
	picked := make([]bool, len(targets))
	for len(out) < len(targets) {
		passSubnets := make(map[string]struct{}, len(targets)-len(out))
		for i, t := range targets {
			if picked[i] {
				continue
			}
			key := turnTargetSubnetKey(t.Addr)
			if _, seen := passSubnets[key]; seen {
				continue
			}
			passSubnets[key] = struct{}{}
			picked[i] = true
			out = append(out, t)
		}
	}
	return out
}

// buildTurnCandidates формирует упорядоченный список TURN-кандидатов для
// сессии idx с учётом номера попытки attempt: базовый кандидат —
// entries[(idx+attempt) % len(entries)], затем остальные в порядке ротации без
// дублей (Addr, Transport). Свои адреса (tp.Hosts) заменяют хост провайдера и
// ротируются тем же индексом; порт из своего адреса важнее -port, а -port важнее
// порта из URL.
//
// health (может быть nil) переставляет кандидатов с учётом pinned-хоста,
// живых адресов, alloc-cooldown и data-cooldown.
func buildTurnCandidates(tp *TurnParams, entries []string, idx, attempt int, health *turnHealth) ([]turnTarget, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("нет TURN URL в учетных данных")
	}
	if tp == nil {
		tp = &TurnParams{}
	}
	wantTransport := normalizeTurnTransport(tp.Transport)
	entries = filterTurnEntriesForTransport(entries, wantTransport)
	base := idx + attempt
	if base < 0 {
		base = -base
	}

	n := len(entries)
	if len(tp.Hosts) > n {
		n = len(tp.Hosts)
	}
	candidates := make([]turnTarget, 0, n)
	seen := make(map[turnTarget]struct{}, n)
	var lastErr error
	for k := 0; k < n; k++ {
		pos := base + k
		entryAddr, _ := parseTurnEntry(entries[pos%len(entries)])
		host, port, err := splitHostPortDefault(entryAddr, defaultTURNPort)
		if err != nil {
			lastErr = fmt.Errorf("разбор TURN URL %q: %w", entries[pos%len(entries)], err)
			continue
		}
		if tp.Port != "" {
			port = tp.Port
		}
		if len(tp.Hosts) > 0 {
			h, p, hostErr := splitHostPortDefault(tp.Hosts[pos%len(tp.Hosts)], "")
			if hostErr != nil {
				lastErr = fmt.Errorf("свой TURN-адрес: %w", hostErr)
				continue
			}
			host = h
			if p != "" {
				port = p
			}
		}
		cand := turnTarget{
			Addr:      net.JoinHostPort(host, port),
			Transport: wantTransport,
		}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		candidates = append(candidates, cand)
	}
	if len(candidates) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("нет валидных TURN-адресов")
	}
	candidates = diversifyTargetsBySubnet(candidates)
	if health != nil {
		candidates = health.orderTargets(candidates)
	}
	return candidates, nil
}

// selectTurnTarget выбирает первого TURN-кандидата из buildTurnCandidates.
func selectTurnTarget(tp *TurnParams, entries []string, idx, attempt int, health *turnHealth) (turnTarget, error) {
	candidates, err := buildTurnCandidates(tp, entries, idx, attempt, health)
	if err != nil {
		return turnTarget{}, err
	}
	return candidates[0], nil
}

// connectedUDPConn — обёртка для connected UDP socket → PacketConn
type connectedUDPConn struct{ *net.UDPConn }

func (c *connectedUDPConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }

// dialTURNConn открывает сокет до TURN-сервера и оборачивает его в
// net.PacketConn, которого ждёт turn.ClientConfig.Conn.
//
// TCP использует штатный turn.NewSTUNConn из pion/turn (см.
// examples/turn-client/tcp): он сам разбирает STUN/ChannelData framing поверх
// потока. Нужен на сетях (замечено на Ростелекоме), где UDP до TURN-relay
// душится, а TCP проходит — сравни github.com/anton48/vk-turn-proxy-ios,
// который к той же VK/OK TURN-инфре по умолчанию ходит через TCP.
func dialTURNConn(ctx context.Context, t turnTarget) (net.PacketConn, io.Closer, error) {
	if t.Transport == turnTransportTCP {
		d := net.Dialer{Timeout: turnDialTimeout}
		c, err := d.DialContext(ctx, "tcp", t.Addr)
		if err != nil {
			return nil, nil, fmt.Errorf("подключение TURN TCP: %w", err)
		}
		return turn.NewSTUNConn(c), c, nil
	}
	resolved, err := resolveUDPAddr(ctx, t.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("резолв TURN: %w", err)
	}
	c, err := net.DialUDP("udp", nil, resolved)
	if err != nil {
		return nil, nil, fmt.Errorf("подключение TURN UDP: %w", err)
	}
	_ = c.SetReadBuffer(socketBufSize)
	_ = c.SetWriteBuffer(socketBufSize)
	return &connectedUDPConn{c}, c, nil
}

// resolveUDPAddr резолвит host:port отменяемо (net.ResolveUDPAddr ходит в DNS
// без ctx и на плохой сети/STOP держит поток до таймаута резолвера).
func resolveUDPAddr(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("некорректный адрес %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("некорректный порт %q: %w", portStr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("пустой ответ DNS для %q", host)
	}
	return &net.UDPAddr{IP: ips[0].IP, Port: port}, nil
}
