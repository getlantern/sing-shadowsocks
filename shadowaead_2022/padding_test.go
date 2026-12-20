package shadowaead_2022

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"lukechampine.com/blake3"
)

type refusingHandler struct{ t *testing.T }

func (h refusingHandler) NewConnection(context.Context, net.Conn, M.Metadata) error { return nil }

func (h refusingHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	h.t.Error("a packet with an oversized padding length was relayed")
	return nil
}

func (h refusingHandler) NewError(context.Context, error) {}

// sealClientPacket builds an AES 2022 client UDP packet as a peer holding
// the keys would: a block-encrypted header, then a body sealed with the
// session key, carrying paddingLen with no padding behind it. identity, when
// set, is the user's 16-byte key hash, which this encrypts into the
// multi-user identity header.
func sealClientPacket(t *testing.T, psk []byte, sessionKeyPSK []byte, identity []byte, paddingLen uint16) *buf.Buffer {
	t.Helper()
	header := make([]byte, 16)
	common.Must1(rand.Read(header[:8]))
	binary.BigEndian.PutUint64(header[8:], 1)
	body := []byte{HeaderTypeClient}
	var fields [10]byte
	binary.BigEndian.PutUint64(fields[:8], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fields[8:], paddingLen)
	body = append(body, fields[:]...)
	body = append(body, 1, 1, 2, 3, 4, 0, 53) // an IPv4 address, too short for the padding
	aead := common.Must1(aeadCipher(aes.NewCipher, cipher.NewGCM)(SessionKey(sessionKeyPSK, header[:8], len(psk))))
	sealed := aead.Seal(nil, header[4:16], body, nil)
	block := common.Must1(aes.NewCipher(psk))
	plainHeader := append([]byte(nil), header...)
	block.Encrypt(header, header)
	packet := buf.NewPacket()
	common.Must1(packet.Write(header))
	if identity != nil {
		eih := make([]byte, 16)
		copy(eih, identity)
		xorWords(eih, eih, plainHeader)
		block.Encrypt(eih, eih)
		common.Must1(packet.Write(eih))
	}
	common.Must1(packet.Write(sealed))
	return packet
}

func expectRefused(t *testing.T, service shadowsocks.Service, packet *buf.Buffer) {
	t.Helper()
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("NewPacket panicked: %v", r)
			}
		}()
		err = service.NewPacket(context.Background(), nil, packet, M.Metadata{Source: M.ParseSocksaddr("127.0.0.1:1")})
	}()
	if !errors.Is(err, ErrPacketTooShort) {
		t.Fatalf("got %v, want ErrPacketTooShort", err)
	}
}

// An authenticated UDP packet whose padding length is past its end is
// refused, not relayed.
func TestServiceRefusesOversizedPadding(t *testing.T) {
	psk := make([]byte, 16)
	common.Must1(rand.Read(psk))
	service := common.Must1(NewService("2022-blake3-aes-128-gcm", psk, 60, refusingHandler{t}, nil))
	for _, paddingLen := range []uint16{8, 900, 65535} {
		expectRefused(t, service, sealClientPacket(t, psk, psk, nil, paddingLen))
	}
}

func TestMultiServiceRefusesOversizedPadding(t *testing.T) {
	iPSK := make([]byte, 16)
	uPSK := make([]byte, 16)
	common.Must1(rand.Read(iPSK))
	common.Must1(rand.Read(uPSK))
	service := common.Must1(NewMultiService[int]("2022-blake3-aes-128-gcm", iPSK, 60, refusingHandler{t}, nil))
	common.Must(service.UpdateUsers([]int{1}, [][]byte{uPSK}))
	for _, paddingLen := range []uint16{8, 900, 65535} {
		expectRefused(t, service, sealClientPacket(t, iPSK, uPSK, blake3Hash16(uPSK), paddingLen))
	}
}

func blake3Hash16(key []byte) []byte {
	hash := blake3.Sum512(key)
	return hash[:16]
}

type acceptingHandler struct{ relayed chan M.Metadata }

func (h acceptingHandler) NewConnection(context.Context, net.Conn, M.Metadata) error { return nil }

func (h acceptingHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	h.relayed <- metadata
	return nil
}

func (h acceptingHandler) NewError(context.Context, error) {}

// The packets the refusal tests build are otherwise valid: with no padding
// claimed, the same construction is relayed to its destination.
func TestSealedClientPacketAccepted(t *testing.T) {
	iPSK := make([]byte, 16)
	uPSK := make([]byte, 16)
	common.Must1(rand.Read(iPSK))
	common.Must1(rand.Read(uPSK))
	singleHandler := acceptingHandler{make(chan M.Metadata, 1)}
	multiHandler := acceptingHandler{make(chan M.Metadata, 1)}
	single := common.Must1(NewService("2022-blake3-aes-128-gcm", iPSK, 60, singleHandler, nil))
	multi := common.Must1(NewMultiService[int]("2022-blake3-aes-128-gcm", iPSK, 60, multiHandler, nil))
	common.Must(multi.UpdateUsers([]int{1}, [][]byte{uPSK}))
	for name, c := range map[string]struct {
		send    func() error
		relayed chan M.Metadata
	}{
		"single": {func() error {
			return single.NewPacket(context.Background(), nil, sealClientPacket(t, iPSK, iPSK, nil, 0), M.Metadata{})
		}, singleHandler.relayed},
		"multi": {func() error {
			return multi.NewPacket(context.Background(), nil, sealClientPacket(t, iPSK, uPSK, blake3Hash16(uPSK), 0), M.Metadata{})
		}, multiHandler.relayed},
	} {
		if err := c.send(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		select {
		case metadata := <-c.relayed:
			if metadata.Destination != M.ParseSocksaddr("1.2.3.4:53") {
				t.Fatalf("%s: destination %v", name, metadata.Destination)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: not relayed", name)
		}
	}
}

// A relay refuses a packet too short for its headers rather than decrypting
// what lies past its end.
func TestRelayServiceRefusesShortPacket(t *testing.T) {
	iPSK := make([]byte, 16)
	common.Must1(rand.Read(iPSK))
	service := common.Must1(NewRelayServiceWithPassword[int]("2022-blake3-aes-128-gcm", base64Key(iPSK), 60, refusingHandler{t}))
	expectShortRefused(t, service)
}

func TestMultiServiceRefusesShortPacket(t *testing.T) {
	iPSK := make([]byte, 16)
	common.Must1(rand.Read(iPSK))
	service := common.Must1(NewMultiService[int]("2022-blake3-aes-128-gcm", iPSK, 60, refusingHandler{t}, nil))
	expectShortRefused(t, service)
}

// Each packet is in a buffer of exactly its own size, so reading past its end
// panics instead of reading stale bytes from spare capacity.
func expectShortRefused(t *testing.T, service shadowsocks.Service) {
	t.Helper()
	for _, n := range []int{0, 16, PacketMinimalHeaderSize - 1, PacketMinimalHeaderSize, 2*aes.BlockSize - 1} {
		packet := buf.As(make([]byte, n))
		err := service.NewPacket(context.Background(), nil, packet, M.Metadata{Source: M.ParseSocksaddr("127.0.0.1:1")})
		if !errors.Is(err, ErrPacketTooShort) {
			t.Fatalf("%d bytes: got %v, want ErrPacketTooShort", n, err)
		}
	}
}

func base64Key(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

// A client writes records no larger than a pooled buffer, as
// sing-shadowsocks2's did, though a server accepts up to MaxPacketSize.
func TestClientRecordsFitAPooledBuffer(t *testing.T) {
	method, err := NewWithPassword("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==", nil)
	if err != nil {
		t.Fatal(err)
	}
	log := &clientWriteLog{}
	conn := method.DialEarlyConn(log, M.ParseSocksaddr("example.com:443"))
	for _, size := range []int{60000, 100000} {
		if _, err := conn.Write(bytes.Repeat([]byte("x"), size)); err != nil {
			t.Fatal(err)
		}
	}
	for i, w := range log.writes {
		if w > buf.BufferSize {
			t.Fatalf("write %d is %d bytes, more than a pooled buffer (%d)", i, w, buf.BufferSize)
		}
	}
}

type clientWriteLog struct {
	net.Conn
	writes []int
}

func (w *clientWriteLog) Write(b []byte) (int, error) {
	w.writes = append(w.writes, len(b))
	return len(b), nil
}

// A first write that fails after part of it reached the wire leaves the conn
// failed: a retry doesn't start another request mid-stream.
func TestClientRetryAfterAPartialFirstWrite(t *testing.T) {
	for _, method := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305"} {
		t.Run(method, func(t *testing.T) {
			m, err := NewWithPassword(method, map[string]string{"2022-blake3-aes-128-gcm": "AAAAAAAAAAAAAAAAAAAAAA==", "2022-blake3-chacha20-poly1305": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}[method], nil)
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
