package shadowaead

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

// sealChunk seals a chunk as a peer holding the key would: a 2-byte length,
// then a payload of that length, each with the next nonce.
func sealChunk(t *testing.T, length int) []byte {
	t.Helper()
	aead := newTestAEAD(t)
	nonce := make([]byte, aead.NonceSize())
	var lengthBytes [2]byte
	binary.BigEndian.PutUint16(lengthBytes[:], uint16(length))
	wire := aead.Seal(nil, nonce, lengthBytes[:], nil)
	increaseNonce(nonce)
	return aead.Seal(wire, nonce, make([]byte, length), nil)
}

// Each read path refuses an authenticated chunk longer than the reader's
// maximum, as upstream's input validation does, instead of reading past
// the buffer; and still reads a chunk of exactly the maximum.
func TestReaderRefusesOversizedChunk(t *testing.T) {
	const lengthChunk = PacketLengthBufferSize + Overhead
	reads := map[string]func(r *Reader, wire []byte, length int) error{
		"Read": func(r *Reader, _ []byte, _ int) error {
			_, err := r.Read(make([]byte, 16))
			return err
		},
		"Read into a large buffer": func(r *Reader, _ []byte, _ int) error {
			_, err := r.Read(make([]byte, 1<<17))
			return err
		},
		"ReadByte": func(r *Reader, _ []byte, _ int) error {
			_, err := r.ReadByte()
			return err
		},
		"WriteTo": func(r *Reader, _ []byte, _ int) error {
			_, err := r.WriteTo(io.Discard)
			if err == io.EOF {
				err = nil
			}
			return err
		},
		"ReadWithLengthChunk": func(r *Reader, wire []byte, length int) error {
			r.upstream = bytes.NewReader(wire[lengthChunk:])
			return r.ReadWithLengthChunk(wire[:lengthChunk])
		},
		"ReadWithLength": func(r *Reader, wire []byte, length int) error {
			// The caller has read and opened the length chunk.
			r.upstream = bytes.NewReader(wire[lengthChunk:])
			increaseNonce(r.nonce)
			return r.ReadWithLength(uint16(length))
		},
	}
	readers := map[string]func(t *testing.T, wire []byte) *Reader{
		"pooled": func(t *testing.T, wire []byte) *Reader {
			return NewReader(bytes.NewReader(wire), newTestAEAD(t), MaxPacketSize)
		},
		"raw": func(t *testing.T, wire []byte) *Reader {
			aead := newTestAEAD(t)
			return NewRawReader(bytes.NewReader(wire), aead, make([]byte, MaxPacketSize+Overhead), make([]byte, aead.NonceSize()))
		},
	}
	for readerName, newReader := range readers {
		for name, read := range reads {
			t.Run(readerName+"/"+name, func(t *testing.T) {
				for _, c := range []struct {
					length int
					want   error
				}{{MaxPacketSize + 1, ErrPacketTooLarge}, {65535, ErrPacketTooLarge}, {MaxPacketSize, nil}} {
					wire := sealChunk(t, c.length)
					err := read(newReader(t, wire), wire, c.length)
					if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
						t.Fatalf("length %d: got %v, want %v", c.length, err, c.want)
					}
				}
			})
		}
	}
}
