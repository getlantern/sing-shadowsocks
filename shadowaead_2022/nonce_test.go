package shadowaead_2022

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"testing"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	nonceTestWriters = 8
	nonceTestPackets = 2000
)

// sealConcurrently runs seal from nonceTestWriters goroutines at once, each
// sealing nonceTestPackets packets, and returns every sealed packet.
func sealConcurrently(t *testing.T, seal func() []byte) [][]byte {
	t.Helper()
	var (
		start   = make(chan struct{})
		wg      sync.WaitGroup
		access  sync.Mutex
		packets = make([][]byte, 0, nonceTestWriters*nonceTestPackets)
	)
	for range nonceTestWriters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			sealed := make([][]byte, 0, nonceTestPackets)
			for range nonceTestPackets {
				sealed = append(sealed, seal())
			}
			access.Lock()
			packets = append(packets, sealed...)
			access.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	return packets
}

func requireUniqueNonces(t *testing.T, packets [][]byte) {
	t.Helper()
	seen := make(map[[PacketNonceSize]byte]struct{}, len(packets))
	for _, packet := range packets {
		nonce := [PacketNonceSize]byte(packet[:PacketNonceSize])
		if _, ok := seen[nonce]; ok {
			t.Fatalf("nonce %x used twice under the PSK", nonce)
		}
		seen[nonce] = struct{}{}
	}
}

// A ChaCha20 server session can be sealed from two writers at once when its
// NAT conn is replaced while the old conn is still writing; every packet must
// still get its own nonce and packet ID.
func TestServerChaChaSessionConcurrentSeal(t *testing.T) {
	psk := make([]byte, 32)
	common.Must1(rand.Read(psk))
	service, err := NewService("2022-blake3-chacha20-poly1305", psk, 60, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := service.(*Service)
	session := s.newUDPSession()
	writers := [nonceTestWriters]*serverPacketWriter{}
	for i := range writers {
		writers[i] = &serverPacketWriter{Service: s, session: session}
	}
	destination := M.ParseSocksaddr("192.0.2.1:443")
	payload := []byte("payload")

	var next sync.Mutex
	index := 0
	packets := sealConcurrently(t, func() []byte {
		next.Lock()
		w := writers[index%len(writers)]
		index++
		next.Unlock()
		front, rear := N.CalculateFrontHeadroom(w), N.CalculateRearHeadroom(w)
		buffer := buf.NewSize(front + len(payload) + rear)
		defer buffer.Release()
		buffer.Resize(front, 0)
		common.Must1(buffer.Write(payload))
		if err := w.seal(buffer, destination); err != nil {
			t.Error(err)
			return nil
		}
		return append([]byte(nil), buffer.Bytes()...)
	})
	if t.Failed() {
		return
	}

	requireUniqueNonces(t, packets)
	packetIDs := make(map[uint64]struct{}, len(packets))
	for _, packet := range packets {
		plaintext, err := s.udpCipher.Open(nil, packet[:PacketNonceSize], packet[PacketNonceSize:], nil)
		if err != nil {
			t.Fatal(err)
		}
		if sessionID := binary.BigEndian.Uint64(plaintext); sessionID != session.sessionId {
			t.Fatalf("session ID %d, want %d", sessionID, session.sessionId)
		}
		packetID := binary.BigEndian.Uint64(plaintext[8:])
		if _, ok := packetIDs[packetID]; ok {
			t.Fatalf("packet ID %d used twice", packetID)
		}
		packetIDs[packetID] = struct{}{}
	}
}

type recordingConn struct {
	net.Conn
	access  sync.Mutex
	packets [][]byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.access.Lock()
	c.packets = append(c.packets, append([]byte(nil), p...))
	c.access.Unlock()
	return len(p), nil
}

// A client packet conn, like any net.PacketConn, may be written from several
// goroutines at once.
func TestClientChaChaConnConcurrentWrite(t *testing.T) {
	psk := make([]byte, 32)
	common.Must1(rand.Read(psk))
	method, err := New("2022-blake3-chacha20-poly1305", [][]byte{psk}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := &recordingConn{}
	client := method.DialPacketConn(conn)
	destination := M.ParseSocksaddr("192.0.2.1:443").UDPAddr()
	payload := []byte("payload")

	sealConcurrently(t, func() []byte {
		if _, err := client.WriteTo(payload, destination); err != nil {
			t.Error(err)
		}
		return nil
	})
	if t.Failed() {
		return
	}
	requireUniqueNonces(t, conn.packets)
}
