// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/sha256"

	"github.com/awnumar/memguard"
)

// idKey is the HMAC key behind [Secret.ID]. Like the encryption key it is
// generated at random on first use unless [SetIDKey] is called first.
var idKey = &keyEnclave{}

// SetIDKey sets the HMAC-SHA256 key used by ID on every secret type. Without
// it a random per-process key is used, so IDs are only comparable within one
// process; give every process the same key to correlate IDs across them.
// It must be called before the first ID call and panics if the key is
// already initialized or is not exactly 32 bytes. The caller's slice is
// wiped, also when SetIDKey panics.
func SetIDKey(key []byte) {
	idKey.set(key)
}

// secretID returns the first 8 bytes of HMAC-SHA256(idKey, plaintext),
// Base58 encoded. Unlike an unsalted hash, it cannot be used to test
// guesses of the plaintext offline without the key.
func secretID(s interface{ MarshalSecret() ([]byte, error) }) (string, error) {
	data, err := s.MarshalSecret()
	if err != nil {
		return "", err
	}
	defer memguard.WipeBytes(data)

	keyBuf, err := idKey.open()
	if err != nil {
		return "", err
	}
	defer keyBuf.Destroy()

	mac := hmacSHA256(keyBuf.Bytes(), data)
	defer memguard.WipeBytes(mac[:])

	return Base58Encode(mac[:8]), nil
}

// hmacSHA256 computes HMAC-SHA256 (RFC 2104). It is written out instead of
// using crypto/hmac so that every buffer holding key-derived state, the
// padded key and both digests, can be wiped afterwards. key must not be
// longer than the SHA-256 block size.
func hmacSHA256(key, msg []byte) [sha256.Size]byte {
	const ipad, opad = 0x36, 0x5c

	if len(key) > sha256.BlockSize {
		// RFC 2104 would hash such a key first; keyEnclave only produces
		// 32-byte keys, so refuse rather than silently truncate.
		panic("hmacSHA256: key longer than the block size")
	}

	var pad [sha256.BlockSize]byte
	defer memguard.WipeBytes(pad[:])

	copy(pad[:], key)

	for i := range pad {
		pad[i] ^= ipad
	}

	inner := sha256.New()
	defer wipeStruct(inner)

	_, _ = inner.Write(pad[:])
	_, _ = inner.Write(msg)

	var innerSum [sha256.Size]byte
	defer memguard.WipeBytes(innerSum[:])

	inner.Sum(innerSum[:0])

	for i := range pad {
		pad[i] ^= ipad ^ opad
	}

	outer := sha256.New()
	defer wipeStruct(outer)

	_, _ = outer.Write(pad[:])
	_, _ = outer.Write(innerSum[:])

	var out [sha256.Size]byte
	outer.Sum(out[:0])

	return out
}
