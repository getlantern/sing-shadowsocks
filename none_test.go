package shadowsocks

import (
	"bytes"
	"net"
	"sync"
	"testing"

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
