package shadowaead_2022

import (
	"lukechampine.com/blake3"
	"lukechampine.com/blake3/guts"
)

// deriveKey is blake3.DeriveKey without its stack frame. blake3.DeriveKey
// keeps two Hashers on the stack, each with a buffer of sixteen chunks: a
// frame of about 36 KB, for which the runtime grows the calling goroutine's
// stack to 64 KiB. Every session derives a key twice, on the goroutine that
// accepts the connection and on the one that writes its first response, and
// the grown stack is given back only a half per GC cycle.
//
// A context and key material of at most one chunk each and a subkey of at
// most one block, as all of this package's are, take three compressions and
// no buffer. Anything larger goes to blake3.DeriveKey.
func deriveKey(subKey []byte, ctx string, srcKey []byte) {
	if len(ctx) > guts.ChunkSize || len(srcKey) > guts.ChunkSize || len(subKey) > guts.BlockSize {
		blake3.DeriveKey(subKey, ctx, srcKey)
		return
	}
	contextKey := rootChainingValue([]byte(ctx), &guts.IV, guts.FlagDeriveKeyContext)
	root := guts.CompressChunk(srcKey, &contextKey, 0, guts.FlagDeriveKeyMaterial)
	root.Flags |= guts.FlagRoot
	output := guts.WordsToBytes(guts.CompressNode(root))
	copy(subKey, output[:])
}

// rootChainingValue is the first 32 bytes of the hash of a single chunk.
func rootChainingValue(chunk []byte, key *[8]uint32, flags uint32) [8]uint32 {
	root := guts.CompressChunk(chunk, key, 0, flags)
	root.Flags |= guts.FlagRoot
	return guts.ChainingValue(root)
}
