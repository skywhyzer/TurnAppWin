//go:build windows

package main

import (
	"context"
	"net"
)

// listenUDP binds a UDP socket. На Windows syscall.SetsockoptInt принимает
// syscall.Handle (а не int, как на unix), поэтому код вынесен в отдельный
// файл. Семантика SO_REUSEADDR на Windows иная (разрешает «перехват» адреса),
// для тестов и локального запуска достаточно штатного ListenPacket — Control
// не выставляем.
func listenUDP(addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{}
	return lc.ListenPacket(context.Background(), "udp", addr)
}
