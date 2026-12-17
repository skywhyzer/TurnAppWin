package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// Ожидание ответа GETCONF/GETCONF_RAW: живой релей отвечает за секунды,
	// 6 с = 3 ретрансмита; мёртвый релей охлаждается вдвое быстрее, чем при 12 с,
	// и клиент раньше уходит на следующий TURN (замер: ~20 с подключения,
	// из них ~12 с уходило на один мёртвый релей — см. чейнджлог 0.3.7).
	configReadTotalTimeout = 6 * time.Second
	configRetransmitEvery  = 2 * time.Second
)

func readWithControlRetransmit(conn net.Conn, payload []byte, totalTimeout, retryEvery time.Duration) (string, error) {
	if _, err := conn.Write(payload); err != nil {
		return "", fmt.Errorf("отправка: %w", err)
	}
	b := make([]byte, 4096)
	deadline := time.Now().Add(totalTimeout)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return "", fmt.Errorf("чтение ответа: i/o timeout")
		}
		step := retryEvery
		if rem < step {
			step = rem
		}
		if err := conn.SetReadDeadline(time.Now().Add(step)); err != nil {
			return "", fmt.Errorf("установка дедлайна: %w", err)
		}
		n, err := conn.Read(b)
		if err == nil {
			return string(b[:n]), nil
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Now().Before(deadline) {
			if _, werr := conn.Write(payload); werr != nil {
				return "", fmt.Errorf("повторная отправка: %w", werr)
			}
			continue
		}
		return "", fmt.Errorf("чтение ответа: %w", err)
	}
}

// RequestConfig запрашивает WireGuard конфиг через DTLS-соединение.
func RequestConfig(conn net.Conn, localPort, deviceID, password string) (string, error) {
	payload := fmt.Sprintf("GETCONF:%s|%s|%s", localPort, deviceID, password)
	resp, err := readWithControlRetransmit(conn, []byte(payload), configReadTotalTimeout, configRetransmitEvery)
	if err != nil {
		return "", fmt.Errorf("GETCONF: %w", err)
	}
	if resp == "NOCONF" {
		return "", nil
	}

	if strings.HasPrefix(resp, "DENIED:") {
		reason := strings.TrimPrefix(resp, "DENIED:")
		switch reason {
		case "wrong_password":
			return "", fmt.Errorf("FATAL_AUTH: неверный пароль подключения")
		case "expired":
			return "", fmt.Errorf("FATAL_AUTH: срок действия пароля истёк")
		case "device_mismatch":
			return "", fmt.Errorf("FATAL_AUTH: пароль привязан к другому устройству")
		default:
			return "", fmt.Errorf("FATAL_AUTH: доступ запрещён (%s)", reason)
		}
	}

	return resp, nil
}

// BuildAuth собирает кадр авторизации. Возвращённый payload хранится в
// RunSession для ретрансмита при тишине RX (см. authRetransmitPlan).
func BuildAuth(deviceID, password string) []byte {
	return []byte(fmt.Sprintf("AUTH:%s|%s", deviceID, password))
}

// SendAuth отправляет команду авторизации, чтобы сервер мог связать соединение с устройством
func SendAuth(conn net.Conn, deviceID, password string) error {
	payload := BuildAuth(deviceID, password)
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("отправка AUTH: %w", err)
	}

	return nil
}

// ─── AUTH-ретрансмит при полной тишине RX ───
//
// Сервер отвечает на AUTH: кадром READY (и дальше уже пошли данные туннеля).
// Если ответ потерялся, поток висит без трафика. Повторяем AUTH: только пока
// не пришёл НИ ОДИН входящий байт (ни READY, ни данные, ни 0xFF-понг):
// первый RX немедленно прекращает повторы, чтобы не сместить
// последовательность AUTH: → READY. Максимум authRetransmitMax повторов.

const (
	// authRetransmitInterval — сколько тишины ждать перед повтором.
	authRetransmitInterval = 4 * time.Second
	// authRetransmitMax — сколько ДОПОЛНИТЕЛЬНЫХ отправок (всего ≤ 3).
	authRetransmitMax = 2
	// authRetransmitPoll — шаг опроса часов/RX-флага в горутине.
	authRetransmitPoll = 500 * time.Millisecond
)

// authRetransmitPlan — чистая логика повторов, отделённая от сети, чтобы
// проверяться юнит-тестами (первый RX → стоп, лимит попыток).
type authRetransmitPlan struct {
	lastSent    time.Time
	retransmits int
}

func newAuthRetransmitPlan(now time.Time) *authRetransmitPlan {
	return &authRetransmitPlan{lastSent: now}
}

// step решает, слать ли очередной повтор сейчас. done=true — больше повторов
// не будет (пришёл RX или исчерпан лимит).
func (p *authRetransmitPlan) step(now time.Time, rxSeen bool) (send, done bool) {
	if rxSeen {
		return false, true
	}
	if p.retransmits >= authRetransmitMax {
		return false, true
	}
	if now.Sub(p.lastSent) < authRetransmitInterval {
		return false, false
	}
	p.lastSent = now
	p.retransmits++
	return true, false
}

// RequestRawConfig запрашивает у сервера конфигурацию для raw-IP режима
// (без WireGuard) — сервер отвечает "RAWCONF:ip|dns|mtu" (см. server/raw.go
// handleConnRaw). ip пусто на первый вызов, если сервер ещё не назначил его.
func RequestRawConfig(conn net.Conn, deviceID, password string) (ip, dnsCSV string, mtu int, err error) {
	payload := fmt.Sprintf("GETCONF_RAW:%s|%s", deviceID, password)
	resp, err := readWithControlRetransmit(conn, []byte(payload), configReadTotalTimeout, configRetransmitEvery)
	if err != nil {
		return "", "", 0, fmt.Errorf("GETCONF_RAW: %w", err)
	}
	if resp == "NOCONF" {
		return "", "", 0, nil
	}
	if strings.HasPrefix(resp, "DENIED:") {
		reason := strings.TrimPrefix(resp, "DENIED:")
		switch reason {
		case "wrong_password":
			return "", "", 0, fmt.Errorf("FATAL_AUTH: неверный пароль подключения")
		case "expired":
			return "", "", 0, fmt.Errorf("FATAL_AUTH: срок действия пароля истёк")
		case "device_mismatch":
			return "", "", 0, fmt.Errorf("FATAL_AUTH: пароль привязан к другому устройству")
		default:
			return "", "", 0, fmt.Errorf("FATAL_AUTH: доступ запрещён (%s)", reason)
		}
	}
	if !strings.HasPrefix(resp, "RAWCONF:") {
		return "", "", 0, fmt.Errorf("неожиданный ответ RAWCONF: %q", resp)
	}

	parts := strings.Split(strings.TrimPrefix(resp, "RAWCONF:"), "|")
	if len(parts) != 3 {
		return "", "", 0, fmt.Errorf("некорректный формат RAWCONF: %q", resp)
	}
	mtuVal, convErr := strconv.Atoi(strings.TrimSpace(parts[2]))
	if convErr != nil {
		return "", "", 0, fmt.Errorf("некорректный MTU в RAWCONF: %q", parts[2])
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), mtuVal, nil
}
