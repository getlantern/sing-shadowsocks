package shadowsocks

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// writeLog records each Write made to it.
type writeLog struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, bytes.Clone(b))
	w.mu.Unlock()
	return len(b), nil
}

// sing's packet copy sizes its buffers by the front headroom a conn reports,
// so the none packet conn must report the room WritePacket's address needs.
func TestNonePacketConnReportsItsHeadroom(t *testing.T) {
	conn := NewNone().DialPacketConn(&writeLog{})
	headroom := N.CalculateFrontHeadroom(conn)
	if headroom < M.MaxSocksaddrLength {
		t.Fatalf("front headroom %d, want at least %d", headroom, M.MaxSocksaddrLength)
	}
	buffer := buf.NewSize(headroom + 16)
	buffer.Resize(headroom, 0)
	buffer.Write([]byte("payload"))
	if err := conn.WritePacket(buffer, M.ParseSocksaddr("192.0.2.1:53")); err != nil {
		t.Fatal(err)
	}
}

// The address and the first payload go out in one write: a separate address
// write would make every connection's first segment the same size.
func TestNoneFirstWriteIsOneSegment(t *testing.T) {
	log := &writeLog{}
	conn := NewNone().DialEarlyConn(log, M.ParseSocksaddr("example.com:443"))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if len(log.writes) != 1 {
		t.Fatalf("first write went out as %d writes", len(log.writes))
	}
	if !bytes.HasSuffix(log.writes[0], []byte("hello")) {
		t.Fatalf("first write %q doesn't carry the payload", log.writes[0])
	}
}

// The client's remote address is the server's, not the destination.
func TestNoneClientRemoteAddrIsTheServer(t *testing.T) {
	server := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 8388}
	conn := NewNone().DialEarlyConn(&writeLog{Conn: addrConn{server}}, M.ParseSocksaddr("example.com:443"))
	if got := conn.RemoteAddr().String(); got != server.String() {
		t.Fatalf("RemoteAddr = %s, want the server's %s", got, server)
	}
}

// A write with no payload still sends the destination.
func TestNoneEmptyFirstWriteSendsTheAddress(t *testing.T) {
	log := &writeLog{}
	destination := M.ParseSocksaddr("example.com:443")
	conn := NewNone().DialEarlyConn(log, destination)
	if _, err := conn.Write(nil); err != nil {
		t.Fatal(err)
	}
	if len(log.writes) != 1 || len(log.writes[0]) != M.SocksaddrSerializer.AddrPortLen(destination) {
		t.Fatalf("writes %v, want one write of the address", log.writes)
	}
}

// addrConn reports a remote address and nothing else.
type addrConn struct{ remote net.Addr }

func (c addrConn) RemoteAddr() net.Addr             { return c.remote }
func (addrConn) Read([]byte) (int, error)           { return 0, net.ErrClosed }
func (addrConn) Write(b []byte) (int, error)        { return len(b), nil }
func (addrConn) Close() error                       { return nil }
func (addrConn) LocalAddr() net.Addr                { return nil }
func (addrConn) SetDeadline(t time.Time) error      { return nil }
func (addrConn) SetReadDeadline(t time.Time) error  { return nil }
func (addrConn) SetWriteDeadline(t time.Time) error { return nil }

// A first write that fails after part of the address reached the wire
// leaves the conn failed: a retry doesn't send another address.
func TestNoneRetryAfterAPartialFirstWrite(t *testing.T) {
	wire := &partialNoneConn{limit: 5}
	conn := NewNone().DialEarlyConn(wire, M.ParseSocksaddr("example.com:443"))
	if _, err := conn.Write([]byte("hello")); err == nil {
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
}

type partialNoneConn struct {
	net.Conn
	limit    int
	accepted int
}

func (c *partialNoneConn) Write(b []byte) (int, error) {
	if c.accepted+len(b) <= c.limit {
		c.accepted += len(b)
		return len(b), nil
	}
	n := c.limit - c.accepted
	c.accepted = c.limit
	return n, net.ErrClosed
}

// The buffered write path keeps the same failure: neither path's retry sends
// another address after the other's first write failed.
func TestNoneBufferedRetryAfterAPartialFirstWrite(t *testing.T) {
	for _, firstBuffered := range []bool{true, false} {
		wire := &partialNoneConn{limit: 5}
		conn := NewNone().DialEarlyConn(wire, M.ParseSocksaddr("example.com:443"))
		writer := conn.(interface{ WriteBuffer(*buf.Buffer) error })
		write := func(buffered bool) error {
			if !buffered {
				_, err := conn.Write([]byte("hello"))
				return err
			}
			buffer := buf.NewSize(M.MaxSocksaddrLength + 16)
			buffer.Resize(M.MaxSocksaddrLength, 0)
			buffer.Write([]byte("hello"))
			return writer.WriteBuffer(buffer)
		}
		if err := write(firstBuffered); err == nil {
			t.Fatalf("buffered=%v: a first write the conn cut short succeeded", firstBuffered)
		}
		wire.limit = 1 << 20
		sent := wire.accepted
		for _, buffered := range []bool{!firstBuffered, firstBuffered, !firstBuffered} {
			if err := write(buffered); err == nil {
				t.Fatalf("buffered=%v: a retry after a failed first write succeeded", buffered)
			}
		}
		if wire.accepted != sent {
			t.Fatalf("retries put %d more bytes on the wire", wire.accepted-sent)
		}
	}
}
