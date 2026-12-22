// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/awnumar/memguard"
)

// StringSecret is a string value encrypted with AES-256-GCM, using the same
// package key (and [SetKey]) as [EncryptedSecret]. Unlike EncryptedSecret it
// is not generic: it always holds a string and satisfies Secret[[]byte].
//
// The ciphertext is kept behind a pointer so that fmt prints only an address
// when it reaches a StringSecret through an unexported struct field, instead
// of the ciphertext bytes, which reveal the plaintext length.
//
// See [EncryptedSecret] for the key-management, memory-exposure and
// concurrency caveats that apply here too.
type StringSecret struct {
	data *[]byte
}

// ciphertext returns the stored ciphertext, or nil when empty.
func (s *StringSecret) ciphertext() []byte {
	if s == nil || s.data == nil {
		return nil
	}

	return *s.data
}

var secretStringFlagAAD = []byte("secrets.SecretStringFlag")

// NewStringSecret returns a secret holding an encrypted copy of val.
func NewStringSecret(val string) Secret[[]byte] {
	var s StringSecret

	if len(val) == 0 {
		return &s
	}

	if err := s.set(new(val)); err != nil {
		panic(err)
	}

	return &s
}

// NewStringFlag encrypts val into a new SecretStringFlag. Panics if the
// value cannot be encrypted.
func NewStringFlag(val *string) Secret[[]byte] {
	var s StringSecret
	if err := s.set(val); err != nil {
		panic(err)
	}

	return &s
}

func (s *StringSecret) set(val *string) error {
	if s == nil {
		return ErrNilSecret
	}

	if val == nil || len(*val) == 0 {
		s.data = nil
		return nil
	}

	plaintext := []byte(*val)
	defer memguard.WipeBytes(plaintext)

	return s.setBytes(plaintext)
}

// setBytes encrypts plaintext without copying it into a string, which could
// never be wiped. plaintext stays owned by the caller.
func (s *StringSecret) setBytes(plaintext []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	if len(plaintext) == 0 {
		s.data = nil
		return nil
	}

	data, err := encryptBytes(plaintext, secretStringFlagAAD)
	if err != nil {
		return err
	}

	s.data = &data

	return nil
}

// Destroy implements [Secret].
func (s *StringSecret) Destroy() {
	if s == nil {
		return
	}

	memguard.WipeBytes(s.ciphertext())
	s.data = nil
}

// Empty implements [Secret].
func (s *StringSecret) Empty() bool {
	return len(s.ciphertext()) == 0
}

// Hash returns an unsalted SHA-256 hash of the plaintext. For low-entropy
// secrets (e.g. human-chosen passwords) it allows offline dictionary
// attacks and must not be exposed to untrusted parties.
func (s *StringSecret) Hash() ([32]byte, error) {
	if s == nil {
		return [32]byte{}, nil
	}

	data, err := s.MarshalSecret()
	if err != nil {
		return [32]byte{}, err
	}

	hash := sha256.Sum256(data)
	memguard.WipeBytes(data)

	return hash, nil
}

// ID returns a short identifier for logging and correlation: the first
// 8 bytes of HMAC-SHA256 of the plaintext under the ID key (see
// [SetIDKey]), Base58 encoded. Without the key it cannot be used to test
// guesses of the plaintext offline.
func (s *StringSecret) ID() (string, error) {
	if s == nil {
		return "", nil
	}

	return secretID(s)
}

// MarshalJSON returns the masked form of the secret as a JSON string.
func (s StringSecret) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// MarshalSecret returns the decrypted plaintext. The caller owns the
// returned slice and should wipe it after use.
func (s *StringSecret) MarshalSecret() (text []byte, err error) {
	if s.Empty() {
		return []byte{}, nil
	}

	return decryptBytes(s.ciphertext(), secretStringFlagAAD)
}

// MarshalText returns the masked form of the secret, never the plaintext.
func (s StringSecret) MarshalText() (text []byte, err error) {
	return []byte(s.String()), nil
}

// Secret returns the decrypted plaintext. It panics if decryption fails.
// The caller should wipe the returned slice after use.
func (s *StringSecret) Secret() []byte {
	plaintext, err := s.MarshalSecret()
	if err != nil {
		panic(err)
	}

	return plaintext
}

// Set encrypts val; it implements [pflag.Value].
func (s *StringSecret) Set(val string) error {
	return s.set(&val)
}

func (s StringSecret) String() string {
	if s.Empty() {
		return ""
	}

	return strings.Repeat("*", 5)
}

// GoString masks the value for %#v, which bypasses String.
func (s StringSecret) GoString() string {
	return goString(reflect.TypeOf(s), s.String())
}

// Format masks the value for every fmt verb; see [formatSecret].
func (s StringSecret) Format(f fmt.State, verb rune) {
	formatSecret(f, verb, s.String(), s.GoString())
}

// Type returns "string"; it implements [pflag.Value].
func (s *StringSecret) Type() string {
	return "string"
}

// UnmarshalJSON decodes a JSON string and encrypts it.
func (s *StringSecret) UnmarshalJSON(data []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	var val string
	if err := json.Unmarshal(data, &val); err != nil {
		return invalidValue[string]()
	}

	return s.set(&val)
}

// UnmarshalText implements [Secret].
func (s *StringSecret) UnmarshalText(text []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	return s.setBytes(text)
}

// Equal reports whether s and sec hold the same plaintext; see [Equal].
func (s *StringSecret) Equal(sec Secret[[]byte]) bool {
	return equalHash(s, sec)
}
