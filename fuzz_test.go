// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// FuzzUnmarshalText feeds untrusted input (flags, config files) through
// every parsing path. It must never panic, and errors must not quote the
// input.
func FuzzUnmarshalText(f *testing.F) {
	for _, seed := range []string{
		"", "secret", "42", `{"a":1}`, "{bad", "eyJhbGciOiJIUzI1NiJ9.e30.x",
		string(pkcs8Header) + "\x30\x00", string(pkixHeader) + "\x30\x03\x02\x01\x00",
		string(headerTag) + "\x7f", "\x30\x82\x01\x00",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Errors must be exactly the fixed message for the type, so no part of
		// the input can leak through them.
		check := func(name string, err, want error) {
			if err != nil && err.Error() != want.Error() {
				t.Fatalf("%s: error %q, want %q", name, err, want)
			}
		}

		check("string", new(PlainSecret[string]).UnmarshalText(data), invalidValue[string]())
		check("bytes", new(PlainSecret[[]byte]).UnmarshalText(data), invalidValue[[]byte]())
		check("int", new(PlainSecret[int]).UnmarshalText(data), invalidValue[int]())
		check("map", new(PlainSecret[map[string]any]).UnmarshalText(data), invalidValue[map[string]any]())
		check("struct ptr", new(PlainSecret[*struct{ A int }]).UnmarshalText(data), invalidValue[*struct{ A int }]())
		check("jwt", new(PlainSecret[*jwt.Token]).UnmarshalText(data), invalidValue[*jwt.Token]())
		check("signer", new(PlainSecret[crypto.Signer]).UnmarshalText(data), invalidValue[crypto.Signer]())
		check("rsa pub", new(PlainSecret[*rsa.PublicKey]).UnmarshalText(data), invalidValue[*rsa.PublicKey]())
		check("ecdh", new(PlainSecret[*ecdh.PrivateKey]).UnmarshalText(data), invalidValue[*ecdh.PrivateKey]())
		check("guarded", new(GuardedSecret[map[string]any]).UnmarshalText(data), invalidValue[map[string]any]())
		check("encrypted", new(EncryptedSecret[int]).UnmarshalText(data), invalidValue[int]())
		check("encrypted json", new(EncryptedSecret[[]byte]).UnmarshalJSON(data), invalidValue[[]byte]())
	})
}

func FuzzBase58RoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 1})
	f.Add([]byte("hello"))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Base58Decode(Base58Encode(data))
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, data) {
			t.Fatalf("round trip: %x != %x", got, data)
		}
	})
}

func FuzzBase58Decode(f *testing.F) {
	f.Add("1112")
	f.Add("0OIl")

	f.Fuzz(func(_ *testing.T, s string) {
		_, _ = Base58Decode(s) // must not panic
	})
}

func FuzzHMACSHA256(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, 32), []byte("msg"))
	f.Add([]byte{}, []byte{})

	f.Fuzz(func(t *testing.T, key, msg []byte) {
		if len(key) > sha256.BlockSize {
			key = key[:sha256.BlockSize]
		}

		want := hmac.New(sha256.New, key)
		_, _ = want.Write(msg)

		got := hmacSHA256(key, msg)
		if !bytes.Equal(want.Sum(nil), got[:]) {
			t.Fatalf("mismatch for key %x msg %x", key, msg)
		}
	})
}
