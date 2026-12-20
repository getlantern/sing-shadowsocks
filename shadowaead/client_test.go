package shadowaead

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type writeLog struct {
	net.Conn
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(b))
	return len(b), nil
}

// The first payload goes out as sing-shadowsocks2 sends it: the salt and its
// records in pooled-buffer-sized writes, each full but the last, and it
// decrypts to the destination and the payload.
func TestClientFirstWriteFillsPooledBuffers(t *testing.T) {
	for _, size := range []int{100, buf.BufferSize - 1024, 100000} {
		testClientFirstWrite(t, size)
	}
}

func testClientFirstWrite(t *testing.T, size int) {
	method, err := New("aes-256-gcm", nil, "password")
	if err != nil {
		t.Fatal(err)
	}
	log := &writeLog{}
	destination := M.ParseSocksaddr("example.com:443")
	conn := method.DialEarlyConn(log, destination)
	payload := bytes.Repeat([]byte("x"), size)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("%d bytes: Write = %d, %v", size, n, err)
	}
	for i, w := range log.writes[:len(log.writes)-1] {
		if len(w) != buf.BufferSize {
			t.Fatalf("%d bytes: write %d of %d is %d bytes, not a full pooled buffer", size, i, len(log.writes), len(w))
		}
	}
	// A later write continues the stream: same cipher, next nonces, straight
	// to the conn.
	more := bytes.Repeat([]byte("y"), 5000)
	if _, err := conn.Write(bytes.Clone(more)); err != nil {
		t.Fatal(err)
	}
	payload = append(payload, more...)

	wire := bytes.Join(log.writes, nil)
	key := buf.NewSize(method.keySaltLength)
	Kdf(method.key, wire[:method.keySaltLength], key)
	readCipher, err := method.constructor(key.Bytes())
	key.Release()
	if err != nil {
		t.Fatal(err)
	}
	reader := NewReader(bytes.NewReader(wire[method.keySaltLength:]), readCipher, MaxPacketSize)
	got, err := io.ReadAll(reader)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	header := buf.NewSize(M.SocksaddrSerializer.AddrPortLen(destination))
	defer header.Release()
	if err := M.SocksaddrSerializer.WriteAddrPort(header, destination); err != nil {
		t.Fatal(err)
	}
	if want := append(bytes.Clone(header.Bytes()), payload...); !bytes.Equal(got, want) {
		t.Fatalf("%d bytes: decrypted %d bytes, want the %d-byte destination and payload", size, len(got), len(want))
	}
}

type failingConn struct{ net.Conn }

func (failingConn) Write([]byte) (int, error) { return 0, net.ErrClosed }

// A first write the conn refuses fails cleanly, whether it fails before or
// after the content buffer falls through, and returns each pooled buffer once.
func TestClientFirstWriteFailure(t *testing.T) {
	method, err := New("aes-256-gcm", nil, "password")
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{100, 100000} {
		conn := method.DialEarlyConn(failingConn{}, M.ParseSocksaddr("example.com:443"))
		if _, err := conn.Write(bytes.Repeat([]byte("x"), size)); err == nil {
			t.Fatalf("%d bytes: a refused first write succeeded", size)
		}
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
