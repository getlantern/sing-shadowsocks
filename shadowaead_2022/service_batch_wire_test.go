package shadowaead_2022_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/crypto/chacha20poly1305"
)

func newSession(t *testing.T, method string) (*udpServer, []byte, N.NetPacketConn, natSession) {
	t.Helper()
	return newSessionWithSink(t, method, func(conn *net.UDPConn) N.PacketConn { return &batchSink{conn: conn} })
}

func newSessionWithSink(t *testing.T, method string, newSink func(*net.UDPConn) N.PacketConn) (*udpServer, []byte, N.NetPacketConn, natSession) {
	t.Helper()
	psk := make([]byte, map[bool]int{true: 16, false: 32}[method == "2022-blake3-aes-128-gcm"])
	common.Must1(rand.Read(psk))
	handler := newPacketHandler()
	server := newUDPServerWithSink(t, func(h shadowsocks.Handler) shadowsocks.Service {
		return common.Must1(shadowaead_2022.NewService(method, psk, 60, h, nil))
	}, handler, newSink)
	client := server.dial(t, common.Must1(shadowaead_2022.New(method, [][]byte{psk}, nil)))
	common.Must1(client.WriteTo([]byte("hello"), M.ParseSocksaddr("1.2.3.4:443").UDPAddr()))
	return server, psk, client, handler.next(t)
}

// serverPacket is a server-to-client packet's header fields, decrypted as
// the client would.
type serverPacket struct {
	sessionID, packetID, clientSessionID uint64
	headerType                           byte
	paddingLen                           int
	destination                          M.Socksaddr
	payload                              string
}

func openServerPacket(t *testing.T, method string, psk, raw []byte) serverPacket {
	t.Helper()
	var plain []byte
	if method == "2022-blake3-chacha20-poly1305" {
		aead := common.Must1(chacha20poly1305.NewX(psk))
		var err error
		plain, err = aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		header := make([]byte, aes.BlockSize)
		common.Must1(aes.NewCipher(psk)).Decrypt(header, raw[:aes.BlockSize])
		key := shadowaead_2022.SessionKey(psk, header[:8], len(psk))
		aead := common.Must1(cipher.NewGCM(common.Must1(aes.NewCipher(key))))
		body, err := aead.Open(nil, header[4:16], raw[aes.BlockSize:], nil)
		if err != nil {
			t.Fatal(err)
		}
		plain = append(header, body...)
	}
	p := serverPacket{
		sessionID:       binary.BigEndian.Uint64(plain[0:8]),
		packetID:        binary.BigEndian.Uint64(plain[8:16]),
		headerType:      plain[16],
		clientSessionID: binary.BigEndian.Uint64(plain[25:33]),
		paddingLen:      int(binary.BigEndian.Uint16(plain[33:35])),
	}
	rest := buf.As(plain[35+p.paddingLen:])
	destination, err := M.SocksaddrSerializer.ReadAddrPort(rest)
	if err != nil {
		t.Fatal(err)
	}
	p.destination = destination
	p.payload = string(rest.Bytes())
	return p
}

// On the wire, interleaved batch and single writes carry one server
// session's contiguous packet IDs, the server header type, the client's
// session ID, and padding only to port 53, within the protocol's bound;
// and the client refuses a response it has already accepted.
func TestServiceBatchWriteWireInvariants(t *testing.T) {
	t.Parallel()
	for _, method := range shadowaead_2022.List {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			server, psk, client, session := newSession(t, method)
			writer, batch := batchWriter(t, session.conn)
			var want []datagram
			writeBatch := func(prefix string) {
				var buffers []*buf.Buffer
				for i, destination := range batchDestinations {
					payload := fmt.Sprint(prefix, i)
					buffers = append(buffers, headroomBuffer(writer, []byte(payload)))
					want = append(want, datagram{payload, destination})
				}
				common.Must(batch.WritePacketBatch(buffers, batchDestinations))
			}
			writeBatch("a")
			common.Must(writer.WritePacket(headroomBuffer(writer, []byte("single")), batchDestinations[3]))
			want = append(want, datagram{"single", batchDestinations[3]})
			writeBatch("b")
			readDatagrams(t, client, len(want))

			packets := server.sink.written()
			if len(packets) != len(want) {
				t.Fatalf("%d packets written, want %d", len(packets), len(want))
			}
			first := openServerPacket(t, method, psk, packets[0])
			for i, raw := range packets {
				p := openServerPacket(t, method, psk, raw)
				if p.sessionID != first.sessionID || p.clientSessionID != first.clientSessionID {
					t.Fatalf("packet %d: session IDs changed", i)
				}
				if p.packetID != first.packetID+uint64(i) {
					t.Fatalf("packet %d: ID %d, want %d", i, p.packetID, first.packetID+uint64(i))
				}
				if p.headerType != shadowaead_2022.HeaderTypeServer {
					t.Fatalf("packet %d: header type %d", i, p.headerType)
				}
				if p.payload != want[i].payload || p.destination != want[i].destination {
					t.Fatalf("packet %d: %q from %v", i, p.payload, p.destination)
				}
				if p.destination.Port == 53 {
					if p.paddingLen < 1 || p.paddingLen > shadowaead_2022.MaxPaddingLength-len(p.payload) {
						t.Fatalf("packet %d to port 53: padding %d", i, p.paddingLen)
					}
				} else if p.paddingLen != 0 {
					t.Fatalf("packet %d: padding %d to port %d", i, p.paddingLen, p.destination.Port)
				}
			}

			// A replay of an accepted response is refused; the session
			// carries on.
			if _, err := server.conn.WriteToUDP(packets[len(packets)-1], client.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if n, _, err := client.ReadFrom(make([]byte, 65535)); err == nil {
				t.Fatalf("the client accepted a replayed response (%d bytes)", n)
			}
			common.Must(batch.WritePacketBatch([]*buf.Buffer{headroomBuffer(writer, []byte("after"))}, batchDestinations[:1]))
			if got := readDatagrams(t, client, 1); got[0].payload != "after" {
				t.Fatalf("read %q after the replay", got[0].payload)
			}
		})
	}
}

// The batch writer's headroom is the packet writer's, counted once.
func TestServiceBatchWriterHeadroom(t *testing.T) {
	t.Parallel()
	_, _, _, session := newSession(t, "2022-blake3-chacha20-poly1305")
	writer, batch := batchWriter(t, session.conn)
	if front, want := N.CalculateFrontHeadroom(batch), N.CalculateFrontHeadroom(writer); front != want {
		t.Errorf("front headroom %d, want %d", front, want)
	}
	if rear, want := N.CalculateRearHeadroom(batch), N.CalculateRearHeadroom(writer); rear != want {
		t.Errorf("rear headroom %d, want %d", rear, want)
	}
}

// keepingSink keeps the batches it is given, unreleased, and calls progress
// after each packet, failing every batch with err.
type keepingSink struct {
	batchSink
	kept []*buf.Buffer
	err  error
}

func (s *keepingSink) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) { return s, true }

func (s *keepingSink) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	return s.WritePacketBatchProgress(buffers, destinations, nil)
}

func (s *keepingSink) WritePacketBatchProgress(buffers []*buf.Buffer, _ []M.Socksaddr, progress func()) error {
	s.kept = append(s.kept, buffers...)
	for range buffers {
		if progress != nil {
			progress()
		}
	}
	return s.err
}

func released(buffer *buf.Buffer) bool { return buffer.Cap() == 0 }

// sinkBatchWriter is a session's batch writer over sink: the session's
// packet writer writes back through it.
func sinkBatchWriter(t *testing.T, sink *keepingSink) (N.PacketWriter, N.PacketBatchWriter) {
	t.Helper()
	_, _, _, session := newSessionWithSink(t, "2022-blake3-chacha20-poly1305", func(conn *net.UDPConn) N.PacketConn {
		sink.conn = conn
		return sink
	})
	return batchWriter(t, session.conn)
}

// The batch writer owns what it is given: it releases a malformed batch,
// the packet that fails to seal and the ones after it, and hands the rest
// on, whose writer then owns them, failing or not.
func TestServiceBatchWriterBufferOwnership(t *testing.T) {
	t.Parallel()
	destination := M.ParseSocksaddr("1.2.3.4:443")
	sink := &keepingSink{}
	writer, batch := sinkBatchWriter(t, sink)
	newBuffers := func(n int) []*buf.Buffer {
		out := make([]*buf.Buffer, n)
		for i := range out {
			out[i] = headroomBuffer(writer, []byte("x"))
		}
		return out
	}

	malformed := newBuffers(2)
	if err := batch.WritePacketBatch(malformed, []M.Socksaddr{destination}); err == nil {
		t.Fatal("a batch with too few destinations was accepted")
	}
	for i, b := range malformed {
		if !released(b) {
			t.Errorf("malformed batch: buffer %d not released", i)
		}
	}

	partial := newBuffers(4)
	if err := batch.WritePacketBatch(partial, []M.Socksaddr{destination, destination, {}, destination}); err == nil {
		t.Fatal("no error for the packet that failed to seal")
	}
	if len(sink.kept) != 2 || sink.kept[0] != partial[0] || sink.kept[1] != partial[1] {
		t.Fatalf("handed on %d buffers, want the 2 before the failure", len(sink.kept))
	}
	for i, b := range partial {
		if want := i >= 2; released(b) != want {
			t.Errorf("partial seal failure: buffer %d released = %v, want %v", i, released(b), want)
		}
	}

	buf.ReleaseMulti(sink.kept)
	sink.kept = nil
	sink.err = errors.New("write failed")
	failed := newBuffers(3)
	if err := batch.WritePacketBatch(failed, []M.Socksaddr{destination, destination, destination}); !errors.Is(err, sink.err) {
		t.Fatalf("error %v, want the sink's", err)
	}
	if len(sink.kept) != 3 {
		t.Fatalf("handed on %d buffers, want 3", len(sink.kept))
	}
	for i, b := range failed {
		if released(b) {
			t.Errorf("downstream failure: buffer %d released by the batch writer, which handed it on", i)
		}
	}
	buf.ReleaseMulti(sink.kept)
}

// The batch writer forwards progress to a writer that reports it: once per
// packet of a batch, and once per packet of the prefix it writes before a
// packet that fails to seal.
func TestServiceBatchWriterForwardsProgress(t *testing.T) {
	t.Parallel()
	destination := M.ParseSocksaddr("1.2.3.4:443")
	sink := &keepingSink{}
	writer, batch := sinkBatchWriter(t, sink)
	progressWriter, ok := batch.(interface {
		WritePacketBatchProgress([]*buf.Buffer, []M.Socksaddr, func()) error
	})
	if !ok {
		t.Fatal("batch writer doesn't take progress")
	}
	buffers := func(n int) []*buf.Buffer {
		out := make([]*buf.Buffer, n)
		for i := range out {
			out[i] = headroomBuffer(writer, []byte("x"))
		}
		return out
	}
	var calls int
	count := func() { calls++ }
	if err := progressWriter.WritePacketBatchProgress(buffers(3), []M.Socksaddr{destination, destination, destination}, count); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("%d progress calls for 3 packets", calls)
	}
	calls = 0
	if err := progressWriter.WritePacketBatchProgress(buffers(4), []M.Socksaddr{destination, destination, {}, destination}, count); err == nil {
		t.Fatal("no error for the packet that failed to seal")
	}
	if calls != 2 {
		t.Fatalf("%d progress calls for the 2 packets before the failure", calls)
	}
	buf.ReleaseMulti(sink.kept)
}
