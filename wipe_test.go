// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"reflect"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireWipeSupported skips on platforms where the standard library keeps
// key material in structs with pointers, which wipeStruct leaves alone.
func requireWipeSupported(t *testing.T) {
	t.Helper()

	if runtime.GOARCH == "s390x" {
		t.Skip("s390x AES keeps the raw key behind a slice")
	}
}

// stateIsZero reports whether the state behind v, a pointer to a struct or
// a struct wrapping pointers (like the random-nonce GCM), is all zero.
func stateIsZero(t *testing.T, v any) bool {
	t.Helper()

	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		return rv.Elem().IsZero()
	}

	require.Equal(t, reflect.Struct, rv.Kind(), "%T", v)

	for _, f := range rv.Fields() {
		if f.Kind() == reflect.Pointer && !f.Elem().IsZero() {
			return false
		}
	}

	return true
}

func TestWipeStruct_AESAndGCM(t *testing.T) {
	requireWipeSupported(t)

	constructors := map[string]func(cipher.Block) (cipher.AEAD, error){
		"NewGCM":                cipher.NewGCM,
		"NewGCMWithRandomNonce": cipher.NewGCMWithRandomNonce,
	}

	for name, newAEAD := range constructors {
		t.Run(name, func(t *testing.T) {
			block, err := aes.NewCipher(bytes.Repeat([]byte{0x42}, 32))
			require.NoError(t, err)

			aead, err := newAEAD(block)
			require.NoError(t, err)

			require.False(t, stateIsZero(t, block))
			require.False(t, stateIsZero(t, aead))

			// A layout change in a future Go release that adds pointers would
			// make wipeStruct silently stop wiping; fail loudly instead.
			assert.True(t, wipeStruct(block), "AES key schedule not wiped: %T", block)
			assert.True(t, wipeStruct(aead), "GCM state not wiped: %T", aead)

			assert.True(t, stateIsZero(t, block))
			assert.True(t, stateIsZero(t, aead))
		})
	}
}

func TestWipeStruct_StructWrappingPointers(t *testing.T) {
	type state struct{ k [8]uint32 }

	type withPtr struct{ p *int }

	type wrapper struct {
		s *state
		w *withPtr
		n int
	}

	x := 7
	w := wrapper{s: &state{k: [8]uint32{1}}, w: &withPtr{p: &x}, n: 1}

	assert.True(t, wipeStruct(w))
	assert.Equal(t, state{}, *w.s, "pointer-free pointee wiped")
	assert.Same(t, &x, w.w.p, "pointee with pointers left alone")

	assert.False(t, wipeStruct(wrapper{}), "nil pointer fields")
	assert.False(t, wipeStruct(struct{ w *withPtr }{&withPtr{p: &x}}))
}

func TestWipeStruct_SHA256(t *testing.T) {
	requireWipeSupported(t)

	h := sha256.New()
	_, _ = h.Write([]byte("key material"))

	assert.True(t, wipeStruct(h), "digest not wiped: %T", h)
	assert.True(t, reflect.ValueOf(h).Elem().IsZero())
}

func TestWipeStruct_RefusesUnsafeTargets(t *testing.T) {
	type withPointer struct {
		n int
		p *int
	}

	type withSlice struct{ b []byte }

	type plain struct {
		a [4]uint32
		n int
	}

	x := 1
	wp := &withPointer{n: 1, p: &x}
	ws := &withSlice{b: []byte{1}}

	assert.False(t, wipeStruct(wp))
	assert.Equal(t, 1, wp.n, "struct with pointers must be left alone")
	assert.False(t, wipeStruct(ws))
	assert.Equal(t, []byte{1}, ws.b)
	assert.False(t, wipeStruct(plain{n: 1}), "non-pointer")
	assert.False(t, wipeStruct((*plain)(nil)), "nil pointer")
	assert.False(t, wipeStruct(new(int)), "pointer to non-struct")
	assert.False(t, wipeStruct(nil))

	p := &plain{a: [4]uint32{1, 2, 3, 4}, n: 5}
	assert.True(t, wipeStruct(p))
	assert.Equal(t, plain{}, *p)
}

func TestHMACSHA256_MatchesStdlib(t *testing.T) {
	key := bytes.Repeat([]byte{0x0b}, 32)

	for _, msg := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("abc"), 100)} {
		want := hmac.New(sha256.New, key)
		_, _ = want.Write(msg)

		got := hmacSHA256(key, msg)
		assert.Equal(t, want.Sum(nil), got[:])
	}
}

func TestID_IsKeyed(t *testing.T) {
	s := NewSecret("password")

	id, err := s.ID()
	require.NoError(t, err)

	unsalted := sha256.Sum256([]byte("password"))
	assert.NotEqual(t, Base58Encode(unsalted[:8]), id)

	keyBuf, err := idKey.open()
	require.NoError(t, err)

	mac := hmac.New(sha256.New, keyBuf.Bytes())
	keyBuf.Destroy()

	_, _ = mac.Write([]byte("password"))
	assert.Equal(t, Base58Encode(mac.Sum(nil)[:8]), id)
}

func TestID_SameAcrossTypes(t *testing.T) {
	ids := map[string]Secret[[]byte]{
		"plain":     NewSecret([]byte("tok")),
		"encrypted": newEncrypted([]byte("tok")),
		"guarded":   NewGuardedSecret([]byte("tok")),
		"string":    NewStringSecret("tok"),
	}

	want, err := ids["plain"].ID()
	require.NoError(t, err)

	for name, s := range ids {
		id, err := s.ID()
		require.NoError(t, err)
		assert.Equal(t, want, id, name)
	}
}

func TestSetIDKey_AfterUsePanicsAndWipes(t *testing.T) {
	_, err := NewSecret("x").ID() // initializes the ID key
	require.NoError(t, err)

	key := bytes.Repeat([]byte{0x42}, 32)

	assert.Panics(t, func() { SetIDKey(key) })
	assert.Equal(t, make([]byte, 32), key, "caller's key must be wiped")
}

func TestKeyEnclave_Set(t *testing.T) {
	k := &keyEnclave{}

	short := bytes.Repeat([]byte{0x01}, 16)

	assert.Panics(t, func() { k.set(short) })
	assert.Equal(t, make([]byte, 16), short)

	key := bytes.Repeat([]byte{0x42}, 32)
	k.set(key)
	assert.Equal(t, make([]byte, 32), key, "caller's key must be wiped")

	buf, err := k.open()
	require.NoError(t, err)
	assert.Equal(t, bytes.Repeat([]byte{0x42}, 32), buf.Bytes())
	buf.Destroy()

	again := bytes.Repeat([]byte{0x43}, 32)

	assert.Panics(t, func() { k.set(again) })
}

func TestWithAEAD_WipesCipherState(t *testing.T) {
	requireWipeSupported(t)

	var captured cipher.AEAD

	out, err := withAEAD(func(aead cipher.AEAD) ([]byte, error) {
		captured = aead
		assert.False(t, stateIsZero(t, aead), "usable during fn")

		return []byte("ok"), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []byte("ok"), out)
	assert.True(t, stateIsZero(t, captured), "GCM state (incl. key schedule) wiped after use")
}

func TestHMACSHA256_RejectsLongKey(t *testing.T) {
	assert.Panics(t, func() { hmacSHA256(make([]byte, sha256.BlockSize+1), nil) })
}
