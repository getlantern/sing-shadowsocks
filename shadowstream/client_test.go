package shadowstream

import (
	"bytes"
	"net"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type writeLog struct {
	net.Conn
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(b))
	return len(b), nil
}

// Until the request is written the client needs a handshake write: a caller
// expecting the server to speak first must write before reading, or the
// server, still waiting for the request, never answers. And the salt, the
// destination and the first payload go out in one write, so the first segment
// isn't a fixed header length.
func TestStreamClientFirstWrite(t *testing.T) {
	for _, method := range List {
		t.Run(method, func(t *testing.T) {
			m, err := New(method, nil, "password")
			if err != nil {
				t.Fatal(err)
			}
			log := &writeLog{}
			conn := m.DialEarlyConn(log, M.ParseSocksaddr("example.com:443"))
			if !N.NeedHandshakeForWrite(conn) {
				t.Fatal("a client that hasn't written its request doesn't ask for a handshake")
			}
			payload := []byte("hello")
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			if len(log.writes) != 1 {
				t.Fatalf("first write went out as %d writes", len(log.writes))
			}
			if want := len("hello") + M.SocksaddrSerializer.AddrPortLen(M.ParseSocksaddr("example.com:443")); len(log.writes[0]) <= want {
				t.Fatalf("first write is %d bytes, too short for salt, address and payload", len(log.writes[0]))
			}
			if N.NeedHandshakeForWrite(conn) {
				t.Fatal("a client that has written its request still asks for a handshake")
			}
		})
	}
}

// A first write that fails after part of it reached the wire leaves the conn
// failed: a retry doesn't start another request mid-stream.
func TestClientRetryAfterAPartialFirstWrite(t *testing.T) {
	for _, method := range List {
		t.Run(method, func(t *testing.T) {
			m, err := New(method, nil, "password")
			if err != nil {
				t.Fatal(err)
			}
			wire := &partialConn{limit: 20}
			conn := m.DialEarlyConn(wire, M.ParseSocksaddr("example.com:443"))
			if _, err := conn.Write(bytes.Repeat([]byte("x"), 100)); err == nil {
				t.Fatal("a first write the conn cut short succeeded")
			}
			wire.limit = 1 << 20
			sent := wire.accepted
			if _, err := conn.Write([]byte("retry")); err == nil {
				t.Fatal("a write after a failed first write succeeded")
			}
			if wire.accepted != sent {
				t.Fatalf("the retry put %d more bytes on the wire", wire.accepted-sent)
			}
		})
	}
}

type partialConn struct {
	net.Conn
	limit    int
	accepted int
}

func (c *partialConn) Write(b []byte) (int, error) {
	if c.accepted+len(b) <= c.limit {
		c.accepted += len(b)
		return len(b), nil
	}
	n := c.limit - c.accepted
	c.accepted = c.limit
	return n, net.ErrClosed
}
