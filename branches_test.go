// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/awnumar/memguard"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncryptBytes_EmptyInput(t *testing.T) {
	data, err := encryptBytes(nil, []byte("aad"))
	require.NoError(t, err)
	assert.Nil(t, data)

	data, err = decryptBytes(nil, []byte("aad"))
	require.NoError(t, err)
	assert.Nil(t, data)
}

func TestDecryptBytes_TamperedCiphertext(t *testing.T) {
	aad := []byte("aad")

	data, err := encryptBytes([]byte("hello"), aad)
	require.NoError(t, err)

	data[len(data)-1] ^= 0xff

	_, err = decryptBytes(data, aad)
	require.Error(t, err)
}

func TestEncryptedSecret_SecretPanicsOnTamperedCiphertext(t *testing.T) {
	s := newEncrypted([]byte("hello"))
	ct := s.ciphertext()
	ct[len(ct)-1] ^= 0xff

	assert.Panics(t, func() { _ = s.Secret() })
}

func TestSet_NilReceiver(t *testing.T) {
	var e *EncryptedSecret[int]
	require.ErrorIs(t, e.set(1), ErrNilSecret)

	var g *GuardedSecret[int]
	require.ErrorIs(t, g.set(1), ErrNilSecret)

	var s *StringSecret

	val := "value"
	require.ErrorIs(t, s.set(&val), ErrNilSecret)
}

func TestGuardedSecret_GetRejectsUnparsableContent(t *testing.T) {
	g := &GuardedSecret[int]{}
	g.enclave.Store(memguard.NewEnclave([]byte("not-a-number")))

	_, err := g.get()
	require.Error(t, err)
}

func TestSanitizeFlagError_WithoutFlag(t *testing.T) {
	err := &pflag.InvalidValueError{}
	assert.Same(t, err, SanitizeFlagError(err))
}

// *ecdh.PrivateKey is not a crypto.Signer, so it takes MarshalSecret's
// tagged PKCS#8 branch and the matching tagged parse on the way back.
func TestPlainSecret_ECDHKeyRoundTrip(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	src := PlainSecret[*ecdh.PrivateKey]{val: new(key)}
	data, err := src.MarshalSecret()
	require.NoError(t, err)
	assert.Equal(t, pkcs8Header, data[:len(pkcs8Header)])

	var dst PlainSecret[*ecdh.PrivateKey]
	require.NoError(t, dst.UnmarshalText(data))
	assert.True(t, key.Equal(dst.Secret()))
}

// Untagged PKIX DER, as produced by other tools, is still accepted.
func TestPlainSecret_UntaggedPKIXPublicKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pub := &key.PublicKey

	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)

	var s PlainSecret[*rsa.PublicKey]
	require.NoError(t, s.UnmarshalText(der))
	assert.True(t, pub.Equal(s.Secret()))
}

func TestPlainSecret_TaggedKeyErrors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"invalid payload", slices.Concat(pkixHeader, []byte{0x00, 0x01})},
		{"unknown tag", slices.Concat(headerTag, []byte{0x7f, 0x00, 0x01})},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s PlainSecret[*rsa.PublicKey]
			require.Error(t, s.UnmarshalText(tt.data))
			assert.True(t, s.Empty())
		})
	}
}

func TestPlainSecret_JSONFallbackPointerError(t *testing.T) {
	type config struct {
		A int `json:"a"`
	}

	var s PlainSecret[*config]
	require.Error(t, s.UnmarshalText([]byte("{bad")))

	require.NoError(t, s.UnmarshalText([]byte(`{"a":1}`)))
	assert.Equal(t, 1, s.Secret().A)
}
