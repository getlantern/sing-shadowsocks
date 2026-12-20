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

// A first payload larger than one record still goes out, salt and records
// together, as one write, and decrypts to the destination and the payload.
func TestClientFirstWriteIsOneSegment(t *testing.T) {
	method, err := New("aes-256-gcm", nil, "password")
	if err != nil {
		t.Fatal(err)
	}
	log := &writeLog{}
	destination := M.ParseSocksaddr("example.com:443")
	conn := method.DialEarlyConn(log, destination)
	payload := bytes.Repeat([]byte("x"), 20000)
	if n, err := conn.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(log.writes) != 1 {
		t.Fatalf("first write went out as %d writes", len(log.writes))
	}

	wire := log.writes[0]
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
		t.Fatalf("decrypted %d bytes, want the %d-byte destination and payload", len(got), len(want))
	}
}
