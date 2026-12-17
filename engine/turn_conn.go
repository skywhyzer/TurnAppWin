package main

// Установление TURN-аллокации вынесено из RunSession отдельным шагом: так
// UDP→TCP fallback повторяет весь путь (dial → NewClient → Listen → Allocate)
// на локальной копии turnTarget, не трогая глобальный tp.Transport и не
// дёргая getCredsFunc.

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v5"
)

// turnAllocation — живая TURN-сессия: relay, закрыватор сокета и клиент
// (клиент нужен keepalive-горутине для SendBindingRequest).
type turnAllocation struct {
	relay  net.PacketConn
	closer io.Closer
	client *turn.Client
}

func (a *turnAllocation) close() {
	if a == nil {
		return
	}
	if a.relay != nil {
		_ = a.relay.Close()
	}
	if a.client != nil {
		a.client.Close()
	}
	if a.closer != nil {
		_ = a.closer.Close()
	}
}

// openTURNAllocationFunc — подменяется в тестах (fallback UDP→TCP).
var openTURNAllocationFunc = openTURNAllocation

// isQuotaError распознаёт ошибку исчерпания квоты TURN-слотов (486 / quota):
// это временное ограничение аккаунта/квоты, а не признак мёртвого эндпоинта.
func isQuotaError(err error) bool {
	if err == nil {
		return false
	}
	errStr := strings.ToLower(err.Error())
	return strings.Contains(errStr, "quota") || strings.Contains(errStr, "486")
}

// openTURNWithFallback открывает TURN-аллокацию и, если на этом адресе уже
// была серия отказов по текущему транспорту (turnHealth.shouldFallbackTransport),
// делает ОДНУ повторную попытку по альтернативному транспорту (UDP<->TCP)
// на локальной копии turnTarget. Глобальный tp.Transport и креды не трогаются.
//
// Успешный Allocate снимает только alloc-cooldown (markAllocOK), оставляя
// data-cooldown и серию отказов до подтверждения реального data-path.
// Возвращает фактически использованный target (после возможного fallback).
func openTURNWithFallback(
	ctx context.Context,
	target turnTarget,
	creds *Credentials,
	peer *net.UDPAddr,
	allocateGate <-chan time.Time,
	health *turnHealth,
) (*turnAllocation, turnTarget, error) {
	// Если текущий транспорт на адресе уже в data-cooldown после серии
	// data-отказов, а альтернативный (UDP<->TCP) ещё не охлаждается,
	// сразу пробуем альтернативный транспорт вместо лишнего Allocate.
	if health != nil && health.isDataCooling(target) {
		if altTransport, ok := health.shouldFallbackTransport(target); ok {
			alt := target
			alt.Transport = altTransport
			if !health.isCooling(alt) {
				target = alt
			}
		}
	}
	alloc, err := openTURNAllocationFunc(ctx, target, creds, peer, allocateGate)
	if err != nil {
		// Отмена ctx, ошибки авторизации и квота 486 — не признак мёртвого TURN-адреса.
		canMark := health != nil && ctx.Err() == nil && !isAuthError(err) && !isQuotaError(err)
		if canMark {
			health.markAllocFailed(target, err)
		}
		if canMark {
			if altTransport, ok := health.shouldFallbackTransport(target); ok {
				alt := target
				alt.Transport = altTransport
				log.Printf("[TURN] %s по %s не проходит, пробуем %s",
					alt.Addr, strings.ToUpper(target.Transport), strings.ToUpper(altTransport))
				altAlloc, altErr := openTURNAllocationFunc(ctx, alt, creds, peer, allocateGate)
				if altErr == nil {
					health.markAllocOK(alt)
					return altAlloc, alt, nil
				}
				if ctx.Err() == nil && !isAuthError(altErr) && !isQuotaError(altErr) {
					health.markAllocFailed(alt, altErr)
				}
				log.Printf("[TURN] %s тоже не прошёл: %v", strings.ToUpper(altTransport), altErr)
			}
		}
		return nil, target, err
	}
	if health != nil {
		health.markAllocOK(target)
	}
	return alloc, target, nil
}

// openTURNAllocation открывает сокет до TURN-сервера и получает relay.
// Возвращает ошибку с сохранёнными префиксами ("TURN клиент:", "TURN Listen:",
// "TURN Allocate:"), на которые опираются group.go и диагностика.
func openTURNAllocation(
	ctx context.Context,
	target turnTarget,
	creds *Credentials,
	peer *net.UDPAddr,
	allocateGate <-chan time.Time,
) (*turnAllocation, error) {
	turnConn, turnConnCloser, err := dialTURNConn(ctx, target)
	if err != nil {
		return nil, err
	}

	// RequestedAddressFamily
	var addrFamily turn.RequestedAddressFamily
	if peer.IP.To4() != nil {
		addrFamily = turn.RequestedAddressFamilyIPv4
	} else {
		addrFamily = turn.RequestedAddressFamilyIPv6
	}

	// Pion's default stdnet.NewNet enumerates network interfaces through
	// NETLINK_ROUTE. Some Huawei/Honor ROMs deny that operation to apps.
	// The zero-value stdnet.Net provides everything this UDP client uses
	// without performing the unnecessary interface enumeration.
	tc, err := turn.NewClient(&turn.ClientConfig{
		STUNServerAddr:         target.Addr,
		TURNServerAddr:         target.Addr,
		Conn:                   turnConn,
		Net:                    new(stdnet.Net),
		Username:               creds.User,
		Password:               creds.Pass,
		RequestedAddressFamily: addrFamily,
		LoggerFactory:          &NullLoggerFactory{},
	})
	if err != nil {
		_ = turnConnCloser.Close()
		return nil, fmt.Errorf("TURN клиент: %w", err)
	}
	if err = tc.Listen(); err != nil {
		tc.Close()
		_ = turnConnCloser.Close()
		return nil, fmt.Errorf("TURN Listen: %w", err)
	}

	// Глобальный rate-limit на сам момент TURN Allocate (не только на старт
	// горутины воркера, см. workerDelay в group.go) — не более одной новой
	// TURN-аллокации за тик по всей группе, независимо от того, сколько
	// воркеров сейчас готовы её сделать. Без этого стаггеринг старта не
	// спасает: на нестабильной сети (ретраи/задержки Allocate) несколько
	// воркеров всё равно накладываются друг на друга и вместе выжигают
	// VK-квоту (error 486) быстрее, чем должны. Тот же приём использует
	// free-turn-proxy (internal/proxy/udprelay/loop.go, общий 200ms-тикер).
	if allocateGate != nil {
		select {
		case <-allocateGate:
		case <-ctx.Done():
			tc.Close()
			_ = turnConnCloser.Close()
			return nil, ctx.Err()
		}
	}

	// Allocate прерываем по ctx: pion-овский tc.Allocate() блокируется до
	// таймаута ретрансмиссий (~9.5 с), а STOP/SIGTERM в это время должен
	// завершаться быстро. AfterFunc закрывает conn — Allocate выходит с ошибкой.
	stopAlloc := context.AfterFunc(ctx, func() {
		tc.Close()
		_ = turnConnCloser.Close()
	})
	relay, err := tc.Allocate()
	if !stopAlloc() {
		// ctx отменён прямо во время Allocate: полуживую аллокацию не отдаём.
		if relay != nil {
			_ = relay.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		tc.Close()
		_ = turnConnCloser.Close()
		return nil, fmt.Errorf("TURN Allocate: %w", err)
	}

	return &turnAllocation{relay: relay, closer: turnConnCloser, client: tc}, nil
}
