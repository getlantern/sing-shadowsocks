package shadowaead_2022

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"

	"lukechampine.com/blake3"
)

// deriveKey must agree with blake3.DeriveKey: both ends of a session derive
// its keys, and a peer may run either.
func TestDeriveKeyMatchesBlake3(t *testing.T) {
	contexts := []string{
		"shadowsocks 2022 session subkey",
		"shadowsocks 2022 identity subkey",
		"",
		strings.Repeat("c", 64),
		strings.Repeat("c", 65),
		strings.Repeat("c", 1024),
		strings.Repeat("c", 1025),
	}
	// Around the block and chunk boundaries, and past the sizes deriveKey
	// computes itself.
	materialSizes := []int{0, 1, 16, 32, 63, 64, 65, 128, 1023, 1024, 1025, 4096}
	subKeySizes := []int{0, 1, 16, 32, 63, 64, 65, 200}
	for _, ctx := range contexts {
		for _, materialSize := range materialSizes {
			material := make([]byte, materialSize)
			_, _ = rand.Read(material)
			for _, subKeySize := range subKeySizes {
				want := make([]byte, subKeySize)
				blake3.DeriveKey(want, ctx, material)
				got := make([]byte, subKeySize)
				deriveKey(got, ctx, material)
				if !bytes.Equal(want, got) {
					t.Fatalf("context of %d bytes, material of %d, subkey of %d: got %x, want %x", len(ctx), materialSize, subKeySize, got, want)
				}
			}
		}
	}
}
