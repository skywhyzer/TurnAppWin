package main

import "strings"

// workerErrorHint возвращает короткую подсказку для пользователя по тексту ошибки воркера.
func workerErrorHint(err error) string {
	if err == nil {
		return ""
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "wrap_auth_timeout"):
		return "сервер не ответил на WRAP/DTLS — проверьте пароль, IP/порт и что turnplus-server запущен"
	case strings.Contains(text, "fatal_auth") || strings.Contains(text, "неверный пароль"):
		return "неверный пароль подключения или истёк срок действия"
	case isRelayDataPathErr(text):
		return "TURN relay принял подключение, но не пропускает данные — пробуем другой relay или транспорт"
	case strings.Contains(text, "getconf"):
		return "ошибка обмена конфигом через relay — пробуем другой relay или транспорт"
	case strings.Contains(text, "context canceled"):
		return "соединение прервано до handshake — часто сервер недоступен, UDP режет оператор или сменилась сеть"
	case strings.Contains(text, "turn квота") || strings.Contains(text, "quota") || strings.Contains(text, "486"):
		return "Исчерпаны TURN-слоты — уменьшите потоки или смените ссылку на звонок"
	case strings.Contains(text, "turn allocate"):
		return "ошибка TURN relay — возможно, режется UDP; попробуйте другую ссылку на звонок или режим капчи"
	case strings.Contains(text, "rate limit") || strings.Contains(text, "flood") || strings.Contains(text, "error 29"):
		return "Сервис временно ограничил запросы — подождите или смените IP/ссылку на звонок"
	case strings.Contains(text, "context deadline exceeded"):
		return "таймаут handshake — сервер не отвечает, проверьте VPS, файрвол и пароль WRAP"
	case strings.Contains(text, "deadline exceeded") || strings.Contains(text, "timeout") || strings.Contains(text, "i/o timeout"):
		return "таймаут — сервер не отвечает, проверьте доступность VPS и пароль"
	case strings.Contains(text, "connection refused"):
		return "сервер отклонил подключение — проверьте IP, порт DTLS и что turnplus-server запущен"
	case strings.Contains(text, "connection reset"):
		return "сервер сбросил соединение — возможен неверный пароль WRAP или перезапуск сервера"
	case strings.Contains(text, "no route") || strings.Contains(text, "network is unreachable"):
		return "нет маршрута до сервера — проверьте интернет; отключите другие VPN/прокси"
	case strings.Contains(text, "lookup") || strings.Contains(text, "no such host"):
		return "DNS не резолвит адрес — смените DNS в ⚙️ → Сеть"
	case strings.Contains(text, "rtp aead") || strings.Contains(text, "auth failed") || strings.Contains(text, "tag mismatch"):
		return "ошибка WRAP/RTP — неверный пароль или несовместимая версия сервера"
	case strings.Contains(text, "cannot create socket"):
		return "не удалось открыть UDP-сокет — ограничение прошивки или нет сети"
	default:
		return ""
	}
}

func isRelayDataPathErr(text string) bool {
	if strings.Contains(text, "поток не отвечает") || strings.Contains(text, "data-path") {
		return true
	}
	if !strings.Contains(text, "getconf") {
		return false
	}
	return strings.Contains(text, "timeout") ||
		strings.Contains(text, "deadline") ||
		strings.Contains(text, "eof") ||
		strings.Contains(text, "reset")
}
