package shadowaead_2022_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// udpServer serves a shadowsocks service on a loopback UDP socket, handing
// it packets one at a time as the listener does, and writing back through a
// sink that records the batches it is given.
type udpServer struct {
	t       *testing.T
	conn    *net.UDPConn
	sink    *batchSink
	service shadowsocks.Service
	errors  chan error
}

func newUDPServer(t *testing.T, service func(shadowsocks.Handler) shadowsocks.Service, handler *packetHandler) *udpServer {
	t.Helper()
	return newUDPServerWithSink(t, service, handler, func(conn *net.UDPConn) N.PacketConn { return &batchSink{conn: conn} })
}

// newUDPServerWithSink serves the service with the sink newSink makes as
// the conn it writes back through.
func newUDPServerWithSink(t *testing.T, service func(shadowsocks.Handler) shadowsocks.Service, handler *packetHandler, newSink func(*net.UDPConn) N.PacketConn) *udpServer {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sink := newSink(conn)
	s := &udpServer{t: t, conn: conn, errors: make(chan error, 64)}
	s.sink, _ = sink.(*batchSink)
	s.service = service(handler)
	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		for {
			buffer := buf.NewPacket()
			n, addr, err := conn.ReadFromUDPAddrPort(buffer.FreeBytes())
			if err != nil {
				buffer.Release()
				return
			}
			buffer.Truncate(n)
			err = s.service.NewPacket(ctx, sink, buffer, M.Metadata{Source: M.SocksaddrFromNetIP(addr)})
			if err != nil {
				select {
				case s.errors <- err:
				default:
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
		<-loopDone
		handlersDone := make(chan struct{})
		go func() {
			handler.running.Wait()
			close(handlersDone)
		}()
		select {
		case <-handlersDone:
		case <-time.After(5 * time.Second):
			t.Error("NAT session handlers didn't exit")
		}
	})
	return s
}

func (s *udpServer) dial(t *testing.T, method shadowsocks.Method) N.NetPacketConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, s.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return method.DialPacketConn(conn)
}

type batchSink struct {
	conn    *net.UDPConn
	access  sync.Mutex
	batches []int
	sources []M.Socksaddr
	raw     []byte
	packets [][]byte
}

// written is every packet written to the client so far, as sent.
func (s *batchSink) written() [][]byte {
	s.access.Lock()
	defer s.access.Unlock()
	return append([][]byte(nil), s.packets...)
}

func (s *batchSink) last() []byte {
	s.access.Lock()
	defer s.access.Unlock()
	return s.raw
}

func (s *batchSink) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	s.access.Lock()
	s.packets = append(s.packets, append([]byte(nil), buffer.Bytes()...))
	s.access.Unlock()
	_, err := s.conn.WriteToUDPAddrPort(buffer.Bytes(), destination.AddrPort())
	return err
}

func (s *batchSink) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	return s, true
}

func (s *batchSink) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	defer buf.ReleaseMulti(buffers)
	s.access.Lock()
	s.batches = append(s.batches, len(buffers))
	s.sources = append(s.sources, destinations...)
	s.access.Unlock()
	for i, buffer := range buffers {
		s.access.Lock()
		s.raw = append([]byte(nil), buffer.Bytes()...)
		s.packets = append(s.packets, s.raw)
		s.access.Unlock()
		if _, err := s.conn.WriteToUDPAddrPort(buffer.Bytes(), destinations[i].AddrPort()); err != nil {
			return err
		}
	}
	return nil
}

func (s *batchSink) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) { panic("unused") }
func (s *batchSink) Close() error                                       { return nil }
func (s *batchSink) LocalAddr() net.Addr                                { return s.conn.LocalAddr() }
func (s *batchSink) SetDeadline(time.Time) error                        { return nil }
func (s *batchSink) SetReadDeadline(time.Time) error                    { return nil }
func (s *batchSink) SetWriteDeadline(time.Time) error                   { return nil }

type natSession struct {
	ctx      context.Context
	conn     N.PacketConn
	metadata M.Metadata
}

type packetHandler struct {
	sessions chan natSession
	running  sync.WaitGroup
}

func newPacketHandler() *packetHandler {
	return &packetHandler{sessions: make(chan natSession, 16)}
}

func (h *packetHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	return conn.Close()
}

func (h *packetHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	h.running.Add(1)
	defer h.running.Done()
	select {
	case h.sessions <- natSession{ctx, conn, metadata}:
	case <-ctx.Done():
		return nil
	}
	<-ctx.Done()
	return nil
}

func (h *packetHandler) NewError(ctx context.Context, err error) {}

func (h *packetHandler) next(t *testing.T) natSession {
	t.Helper()
	select {
	case s := <-h.sessions:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no NAT session")
		return natSession{}
	}
}

// batchWriter is the batch writer the packet copy loop gets when writing
// to the NAT conn: the session's packet writer, under the NAT conn.
func batchWriter(t *testing.T, conn N.PacketConn) (N.PacketWriter, N.PacketBatchWriter) {
	t.Helper()
	writer := conn.(interface{ Upstream() any }).Upstream().(N.PacketWriter)
	batchWriter, created := bufio.CreatePacketBatchWriter(writer)
	if !created {
		t.Fatal("no batch writer from the session's packet writer")
	}
	return writer, batchWriter
}

// clientWrite writes payload to destination through the client's packet
// writer, so the destination, a domain included, goes as an M.Socksaddr.
func clientWrite(client N.NetPacketConn, payload string, destination M.Socksaddr) {
	writer := client.(N.PacketWriter)
	common.Must(writer.WritePacket(headroomBuffer(writer, []byte(payload)), destination))
}

func headroomBuffer(writer N.PacketWriter, payload []byte) *buf.Buffer {
	front, rear := N.CalculateFrontHeadroom(writer), N.CalculateRearHeadroom(writer)
	buffer := buf.NewSize(front + len(payload) + rear)
	buffer.Resize(front, 0)
	common.Must1(buffer.Write(payload))
	return buffer
}

type datagram struct {
	payload     string
	destination M.Socksaddr
}

func readDatagrams(t *testing.T, conn N.NetPacketConn, n int) []datagram {
	t.Helper()
	var got []datagram
	b := make([]byte, 65535)
	for len(got) < n {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		nr, addr, err := conn.ReadFrom(b)
		if err != nil {
			t.Fatalf("read %d of %d datagrams: %v", len(got), n, err)
		}
		got = append(got, datagram{string(b[:nr]), M.SocksaddrFromNet(addr).Unwrap()})
	}
	return got
}

var batchDestinations = []M.Socksaddr{
	M.ParseSocksaddr("1.2.3.4:443"),
	M.ParseSocksaddr("[2001:db8::1]:8443"),
	M.ParseSocksaddr("example.com:443"),
	M.ParseSocksaddr("9.9.9.9:53"), // padded
}

func TestServiceBatchWriteDecryptsAsWritePacket(t *testing.T) {
	t.Parallel()
	for _, method := range shadowaead_2022.List {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			psk := make([]byte, map[bool]int{true: 16, false: 32}[method == "2022-blake3-aes-128-gcm"])
			common.Must1(rand.Read(psk))
			handler := newPacketHandler()
			server := newUDPServer(t, func(h shadowsocks.Handler) shadowsocks.Service {
				return common.Must1(shadowaead_2022.NewService(method, psk, 60, h, nil))
			}, handler)
			client := server.dial(t, common.Must1(shadowaead_2022.New(method, [][]byte{psk}, nil)))

			// Upload: one packet per destination, each reaching the NAT
			// conn with its own destination, in order.
			for i, destination := range batchDestinations {
				clientWrite(client, fmt.Sprint("up", i), destination)
			}
			session := handler.next(t)
			if session.metadata.Destination != batchDestinations[0] {
				t.Fatalf("session destination %v", session.metadata.Destination)
			}
			for i, destination := range batchDestinations {
				buffer := buf.NewPacket()
				_ = session.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				got, err := session.conn.ReadPacket(buffer)
				if err != nil {
					t.Fatal(err)
				}
				if string(buffer.Bytes()) != fmt.Sprint("up", i) || got != destination {
					t.Fatalf("upload %d: %q to %v", i, buffer.Bytes(), got)
				}
				buffer.Release()
			}

			// Download: a batch, a single packet, and another batch, the
			// client reading each as written, from its destination.
			writer, batch := batchWriter(t, session.conn)
			var want []datagram
			writeBatch := func(prefix string) {
				var buffers []*buf.Buffer
				for i, destination := range batchDestinations {
					payload := fmt.Sprint(prefix, i)
					buffers = append(buffers, headroomBuffer(writer, []byte(payload)))
					want = append(want, datagram{payload, destination})
				}
				if err := batch.WritePacketBatch(buffers, batchDestinations); err != nil {
					t.Fatal(err)
				}
			}
			writeBatch("batch-a-")
			if err := writer.WritePacket(headroomBuffer(writer, []byte("single")), batchDestinations[1]); err != nil {
				t.Fatal(err)
			}
			want = append(want, datagram{"single", batchDestinations[1]})
			writeBatch("batch-b-")

			got := readDatagrams(t, client, len(want))
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("datagram %d: %q from %v, want %q from %v", i, got[i].payload, got[i].destination, want[i].payload, want[i].destination)
				}
			}
			server.sink.access.Lock()
			defer server.sink.access.Unlock()
			if fmt.Sprint(server.sink.batches) != fmt.Sprint([]int{len(batchDestinations), len(batchDestinations)}) {
				t.Fatalf("sink batches %v", server.sink.batches)
			}
			clientAddr := M.SocksaddrFromNet(client.LocalAddr()).Unwrap()
			for _, source := range server.sink.sources {
				if source.Unwrap() != clientAddr {
					t.Fatalf("batch written to %v, not the client at %v", source, clientAddr)
				}
			}
		})
	}
}

// TestServiceBatchWriteFQDN checks a batch from a domain destination
// carries the domain, read through the client's typed ReadPacket, which
// returns the M.Socksaddr itself.
func TestServiceBatchWriteFQDN(t *testing.T) {
	t.Parallel()
	method := "2022-blake3-aes-128-gcm"
	psk := make([]byte, 16)
	common.Must1(rand.Read(psk))
	handler := newPacketHandler()
	server := newUDPServer(t, func(h shadowsocks.Handler) shadowsocks.Service {
		return common.Must1(shadowaead_2022.NewService(method, psk, 60, h, nil))
	}, handler)
	client := server.dial(t, common.Must1(shadowaead_2022.New(method, [][]byte{psk}, nil)))
	fqdn := M.ParseSocksaddr("example.com:443")
	clientWrite(client, "up", fqdn)
	session := handler.next(t)
	if session.metadata.Destination != fqdn {
		t.Fatalf("session destination %v", session.metadata.Destination)
	}
	writer, batch := batchWriter(t, session.conn)
	common.Must(batch.WritePacketBatch([]*buf.Buffer{headroomBuffer(writer, []byte("a")), headroomBuffer(writer, []byte("b"))}, []M.Socksaddr{fqdn, fqdn}))
	reader := client.(N.PacketConn)
	for _, want := range []string{"a", "b"} {
		buffer := buf.NewPacket()
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		from, err := reader.ReadPacket(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if string(buffer.Bytes()) != want || from != fqdn {
			t.Fatalf("%q from %v, want %q from %v", buffer.Bytes(), from, want, fqdn)
		}
		buffer.Release()
	}
}

// TestServiceBatchWriteSessionIsolation checks a batch for one session is
// sealed with that session's keys: its client reads it, and the clients of
// another user, and of another session of the same user, refuse it.
func TestServiceBatchWriteSessionIsolation(t *testing.T) {
	t.Parallel()
	method := "2022-blake3-aes-128-gcm"
	iPSK := make([]byte, 16)
	common.Must1(rand.Read(iPSK))
	uPSKs := [][]byte{make([]byte, 16), make([]byte, 16)}
	for _, k := range uPSKs {
		common.Must1(rand.Read(k))
	}
	handler := newPacketHandler()
	server := newUDPServer(t, func(h shadowsocks.Handler) shadowsocks.Service {
		s := common.Must1(shadowaead_2022.NewMultiService[int](method, iPSK, 60, h, nil))
		common.Must(s.UpdateUsers([]int{0, 1}, uPSKs))
		return s
	}, handler)
	destination := M.ParseSocksaddr("1.2.3.4:443")
	clients := make([]N.NetPacketConn, 3)
	sessions := make([]natSession, 3)
	for i, user := range []int{0, 1, 0} {
		clients[i] = server.dial(t, common.Must1(shadowaead_2022.New(method, [][]byte{iPSK, uPSKs[user]}, nil)))
		common.Must1(clients[i].WriteTo([]byte("hello"), destination.UDPAddr()))
		sessions[i] = handler.next(t)
		if sessions[i].metadata.Source.Unwrap() != M.SocksaddrFromNet(clients[i].LocalAddr()).Unwrap() {
			t.Fatalf("session %d from %v, client at %v", i, sessions[i].metadata.Source, clients[i].LocalAddr())
		}
	}
	for i, session := range sessions {
		writer, batch := batchWriter(t, session.conn)
		payload := fmt.Sprint("for-", i)
		common.Must(batch.WritePacketBatch([]*buf.Buffer{headroomBuffer(writer, []byte(payload))}, []M.Socksaddr{destination}))
		if got := readDatagrams(t, clients[i], 1); got[0].payload != payload {
			t.Fatalf("session %d read %q", i, got[0].payload)
		}
	}
	// Session 0's next packet, as sealed for its client, sent from the
	// server to the other two clients.
	writer, batch := batchWriter(t, sessions[0].conn)
	common.Must(batch.WritePacketBatch([]*buf.Buffer{headroomBuffer(writer, []byte("secret"))}, []M.Socksaddr{destination}))
	if got := readDatagrams(t, clients[0], 1); got[0].payload != "secret" {
		t.Fatalf("session 0 read %q", got[0].payload)
	}
	raw := server.sink.last()
	for _, i := range []int{1, 2} {
		if _, err := server.conn.WriteToUDP(raw, clients[i].LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		_ = clients[i].SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b := make([]byte, 65535)
		if n, _, err := clients[i].ReadFrom(b); err == nil {
			t.Fatalf("client %d read another session's packet: %q", i, b[:n])
		}
	}
}

// TestServiceBatchWriteSealFailure checks a packet that can't be sealed
// ends the batch as it would end writes one by one: the packets before it
// are written, and its error returned.
func TestServiceBatchWriteSealFailure(t *testing.T) {
	t.Parallel()
	method := "2022-blake3-aes-128-gcm"
	psk := make([]byte, 16)
	common.Must1(rand.Read(psk))
	handler := newPacketHandler()
	server := newUDPServer(t, func(h shadowsocks.Handler) shadowsocks.Service {
		return common.Must1(shadowaead_2022.NewService(method, psk, 60, h, nil))
	}, handler)
	client := server.dial(t, common.Must1(shadowaead_2022.New(method, [][]byte{psk}, nil)))
	destination := M.ParseSocksaddr("1.2.3.4:443")
	common.Must1(client.WriteTo([]byte("hello"), destination.UDPAddr()))
	session := handler.next(t)
	writer, batch := batchWriter(t, session.conn)
	if err := writer.WritePacket(headroomBuffer(writer, []byte("x")), M.Socksaddr{}); err == nil {
		t.Fatal("a packet to an invalid address sealed")
	}
	err := batch.WritePacketBatch([]*buf.Buffer{
		headroomBuffer(writer, []byte("first")),
		headroomBuffer(writer, []byte("bad")),
		headroomBuffer(writer, []byte("after")),
	}, []M.Socksaddr{destination, {}, destination})
	if err == nil {
		t.Fatal("no error for the packet that failed to seal")
	}
	if got := readDatagrams(t, client, 1); got[0].payload != "first" {
		t.Fatalf("read %q", got[0].payload)
	}
	_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := client.ReadFrom(make([]byte, 65535)); err == nil {
		t.Fatal("a packet after the failed one was written")
	}
}
