package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"
)

type stubTimeoutErr struct{}

func (stubTimeoutErr) Error() string   { return "i/o timeout" }
func (stubTimeoutErr) Timeout() bool   { return true }
func (stubTimeoutErr) Temporary() bool { return true }

type dropOnceControlConn struct {
	writes [][]byte
	resp   []byte
	reads  int
}

func (c *dropOnceControlConn) Read(b []byte) (int, error) {
	c.reads++
	if c.reads == 1 {
		return 0, stubTimeoutErr{}
	}
	n := copy(b, c.resp)
	return n, nil
}

func (c *dropOnceControlConn) Write(b []byte) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	c.writes = append(c.writes, cp)
	return len(b), nil
}

func (c *dropOnceControlConn) Close() error                       { return nil }
func (c *dropOnceControlConn) LocalAddr() net.Addr                { return nil }
func (c *dropOnceControlConn) RemoteAddr() net.Addr               { return nil }
func (c *dropOnceControlConn) SetDeadline(t time.Time) error      { return nil }
func (c *dropOnceControlConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *dropOnceControlConn) SetWriteDeadline(t time.Time) error { return nil }

func TestReadWithControlRetransmitResendsAfterTimeout(t *testing.T) {
	conn := &dropOnceControlConn{resp: []byte("RAWCONF:10.77.0.2|1.1.1.1|1280")}
	resp, err := readWithControlRetransmit(conn, []byte("GETCONF_RAW:dev|pass"), time.Second, 20*time.Millisecond)
	if err != nil {
		t.Fatalf("readWithControlRetransmit: %v", err)
	}
	if resp != "RAWCONF:10.77.0.2|1.1.1.1|1280" {
		t.Fatalf("unexpected response: %q", resp)
	}
	if len(conn.writes) != 2 {
		t.Fatalf("expected 2 writes (initial + 1 retransmit), got %d", len(conn.writes))
	}
	if !bytes.Equal(conn.writes[0], []byte("GETCONF_RAW:dev|pass")) || !bytes.Equal(conn.writes[1], []byte("GETCONF_RAW:dev|pass")) {
		t.Fatalf("unexpected write payloads: %q", conn.writes)
	}
}

func TestRequestConfigDeniedReturnsFatalAuth(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		buf := make([]byte, 256)
		_, _ = server.Read(buf)
		_, _ = server.Write([]byte("DENIED:wrong_password"))
	}()

	_, err := RequestConfig(client, "9000", "dev-1", "bad")
	if err == nil || !strings.Contains(err.Error(), "FATAL_AUTH") {
		t.Fatalf("expected FATAL_AUTH error, got %v", err)
	}
}
