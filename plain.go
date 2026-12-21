// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/awnumar/memguard"
	"github.com/golang-jwt/jwt/v5"
	"github.com/zauberhaus/reflect_utils"
)

// Serializable is implemented by types that round-trip through text.
type Serializable interface {
	encoding.TextMarshaler
	encoding.TextUnmarshaler
}

const (
	pkixTag  byte = 0x02
	pkcs8Tag byte = 0x03
)

var headerTag = []byte{0xa1, 0x5f, 0x13}

var (
	pkixHeader  = slices.Concat(headerTag, []byte{pkixTag})
	pkcs8Header = slices.Concat(headerTag, []byte{pkcs8Tag})
)

// PlainSecret holds the value unencrypted in ordinary heap memory; it only
// masks the value in fmt, text and JSON output.
//
// The value is kept behind a pointer so that fmt prints only an address when
// it reaches a PlainSecret through an unexported struct field, where it cannot
// call Format or String (e.g. slog's text handler logging a config struct).
// The pointer is replaced on every write and never written through, so copies
// of a PlainSecret keep value semantics.
//
// A *jwt.Token is parsed with jwt.Parser.ParseUnverified: its signature is
// not checked, so verify it before trusting its claims.
//
// PlainSecret is not safe for concurrent use while it is being mutated
// (Set, UnmarshalText, UnmarshalJSON, Destroy).
type PlainSecret[T any] struct {
	val *T
}

// get returns the value, or the zero value of T when none is set.
func (s *PlainSecret[T]) get() T {
	if s == nil || s.val == nil {
		return *new(T)
	}

	return *s.val
}

// put stores v behind a fresh pointer.
func (s *PlainSecret[T]) put(v T) {
	s.val = &v
}

var _ Secret[string] = (*PlainSecret[string])(nil)

// NewSecret wraps val. A []byte val is not copied: Destroy wipes the
// caller's slice.
func NewSecret[T any](val T) Secret[T] {
	return &PlainSecret[T]{val: &val}
}

// UnmarshalText parses text into the secret; empty text clears it. Parse
// errors are replaced by an [ErrInvalidValue] error that does not quote
// the input.
func (s *PlainSecret[T]) UnmarshalText(text []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	if err := s.unmarshalText(text); err != nil {
		return invalidValue[T]()
	}

	return nil
}

func (s *PlainSecret[T]) unmarshalText(text []byte) error {
	if len(text) == 0 {
		s.Destroy()
		return nil
	}

	// The stages work on a copy that is stored only on success, so a failed
	// parse leaves the previous value untouched. Each stage reports whether
	// it recognized T; the first match wins.
	val := s.get()

	stages := []func(*T, []byte) (bool, error){
		unmarshalBuiltin[T],
		unmarshalKey[T],
		unmarshalPointerUnmarshaler[T],
		unmarshalValueUnmarshaler[T],
	}

	for _, stage := range stages {
		ok, err := stage(&val, text)
		if err != nil {
			return err
		}

		if ok {
			s.put(val)
			return nil
		}
	}

	if err := unmarshalJSONFallback(&val, text); err != nil {
		return err
	}

	s.put(val)

	return nil
}

// unmarshalBuiltin handles the types with a dedicated text representation.
func unmarshalBuiltin[T any](val *T, text []byte) (bool, error) {
	switch any(*val).(type) {
	case string:
		*val = any(string(text)).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch
		return true, nil
	case []byte:
		// Copy so the caller may wipe the input buffer afterwards.
		*val = any(append([]byte(nil), text...)).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch
		return true, nil
	case *jwt.Token:
		tok, _, err := jwt.NewParser().ParseUnverified(string(text), jwt.MapClaims{})
		if err != nil {
			return true, err
		}

		*val = any(tok).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch

		return true, nil
	}

	return false, nil
}

// unmarshalKey handles DER-encoded private and public keys.
func unmarshalKey[T any](val *T, text []byte) (bool, error) {
	// asn1/x509 parsing may return values that alias the input DER bytes
	// (e.g. ed25519 keys), so parse a copy: the caller wipes text after
	// UnmarshalText returns. The copy is kept only when it became a key;
	// otherwise (most T are not keys) it is a stray plaintext copy and is
	// wiped.
	der := append([]byte(nil), text...)
	keep := false

	defer func() {
		if !keep {
			memguard.WipeBytes(der)
		}
	}()

	// A concrete crypto.Signer type (*ecdsa.PrivateKey, …) — or an
	// interface requiring its methods, such as T = crypto.Signer itself —
	// is detected from T alone, even though the value is still its zero value
	// here (e.g. a nil interface) and can't be type-switched on.
	if reflect.TypeFor[T]().Implements(reflect.TypeFor[crypto.Signer]()) {
		key, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return true, err
		}

		err = setKey(val, key)
		keep = err == nil

		return true, err
	}

	// A tagged header (written by MarshalSecret's default branch) resolves
	// the encoding in a single parse.
	if len(der) > len(headerTag) && bytes.HasPrefix(der, headerTag) {
		key, err := parseTaggedKey(der[len(headerTag)], der[len(headerTag)+1:])
		if err != nil {
			return true, err
		}

		err = setKey(val, key)
		keep = err == nil

		return true, err
	}

	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if v, ok := key.(T); ok {
			*val, keep = v, true
			return true, nil
		}
	}

	if key, err := x509.ParsePKIXPublicKey(der); err == nil {
		if v, ok := key.(T); ok {
			*val, keep = v, true
			return true, nil
		}
	}

	return false, nil
}

func parseTaggedKey(tag byte, payload []byte) (any, error) {
	switch tag {
	case pkcs8Tag:
		return x509.ParsePKCS8PrivateKey(payload)
	case pkixTag:
		return x509.ParsePKIXPublicKey(payload)
	default:
		return nil, fmt.Errorf("unknown key tag %#x", tag)
	}
}

func setKey[T any](val *T, key any) error {
	v, ok := key.(T)
	if !ok {
		return fmt.Errorf("unexpected key type %T", key)
	}

	*val = v

	return nil
}

// unmarshalPointerUnmarshaler handles a pointer T whose pointee implements
// json.Unmarshaler or encoding.TextUnmarshaler, allocating it when nil.
func unmarshalPointerUnmarshaler[T any](val *T, text []byte) (bool, error) {
	if reflect.TypeFor[T]().Kind() != reflect.Pointer {
		return false, nil
	}

	switch o := any(*val).(type) {
	case json.Unmarshaler:
		if reflect_utils.IsNil(o) {
			v, err := reflect_utils.New[T]()
			if err != nil {
				return true, err
			}

			o = any(v).(json.Unmarshaler) //nolint:forcetypeassert // type fixed by the enclosing type switch
		}

		if err := o.UnmarshalJSON(text); err != nil {
			return true, err
		}

		*val = any(o).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch

		return true, nil
	case encoding.TextUnmarshaler:
		if reflect_utils.IsNil(o) {
			v, err := reflect_utils.New[T]()
			if err != nil {
				return true, err
			}

			o = any(v).(encoding.TextUnmarshaler) //nolint:forcetypeassert // type fixed by the enclosing type switch
		}

		if err := o.UnmarshalText(text); err != nil {
			return true, err
		}

		*val = any(o).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch

		return true, nil
	}

	return false, nil
}

// unmarshalValueUnmarshaler handles a non-pointer T whose pointer
// implements json.Unmarshaler or encoding.TextUnmarshaler.
func unmarshalValueUnmarshaler[T any](val *T, text []byte) (bool, error) {
	if reflect.TypeFor[T]().Kind() == reflect.Pointer {
		return false, nil
	}

	switch o := any(val).(type) {
	case json.Unmarshaler:
		if reflect_utils.IsNil(o) {
			v, err := reflect_utils.New[T]()
			if err != nil {
				return true, err
			}

			o = any(&v).(json.Unmarshaler) //nolint:forcetypeassert // type fixed by the enclosing type switch
		}

		if err := o.UnmarshalJSON(text); err != nil {
			return true, err
		}

		*val = reflect_utils.FromPointer(o).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch

		return true, nil
	case encoding.TextUnmarshaler:
		if reflect_utils.IsNil(*val) {
			v, err := reflect_utils.New[T]()
			if err != nil {
				return true, err
			}

			o = any(&v).(encoding.TextUnmarshaler) //nolint:forcetypeassert // type fixed by the enclosing type switch
		}

		if err := o.UnmarshalText(text); err != nil {
			return true, err
		}

		*val = reflect_utils.FromPointer(o).(T) //nolint:forcetypeassert // type fixed by the enclosing type switch

		return true, nil
	}

	return false, nil
}

// unmarshalJSONFallback decodes text as JSON into the value.
func unmarshalJSONFallback[T any](val *T, text []byte) error {
	if !reflect_utils.IsPointer(*val) {
		return json.Unmarshal(text, val)
	}

	if reflect_utils.IsNil(*val) {
		v, err := reflect_utils.New[T]()
		if err != nil {
			return err
		}

		*val = v
	}

	return json.Unmarshal(text, *val)
}

// UnmarshalJSON decodes data into the secret's value.
func (s *PlainSecret[T]) UnmarshalJSON(data []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	var val T

	err := json.Unmarshal(data, &val)
	if err != nil {
		return invalidValue[T]()
	}

	s.put(val)

	return nil
}

// MarshalSecret returns the plaintext bytes. The returned buffer is a
// copy owned by the caller, who may wipe it after use. Intermediate
// string conversions are avoided because immutable string copies can
// never be wiped.
func (s *PlainSecret[T]) MarshalSecret() ([]byte, error) {
	if s == nil {
		return nil, nil
	}

	var data []byte

	switch o := any(s.get()).(type) {
	case string:
		data = []byte(o)
	case []byte:
		data = append([]byte(nil), o...)
	case *jwt.Token:
		data = []byte(o.Raw)
	case encoding.TextMarshaler:
		d, err := o.MarshalText()
		if err != nil {
			return nil, err
		}

		data = d
	case crypto.Signer:
		if d, err := x509.MarshalPKCS8PrivateKey(o); err == nil {
			data = d
		} else {
			return nil, err
		}

	default:
		if d, err := x509.MarshalPKCS8PrivateKey(o); err == nil {
			data = slices.Concat(pkcs8Header, d)
			break
		}

		if d, err := x509.MarshalPKIXPublicKey(o); err == nil {
			data = slices.Concat(pkixHeader, d)
			break
		}

		d, err := json.Marshal(o)
		if err != nil {
			return nil, err
		}

		data = d
	}

	if len(data) == 0 {
		return nil, nil
	}

	return data, nil
}

// MarshalText returns the masked form of the secret, never the plaintext.
func (s PlainSecret[T]) MarshalText() (text []byte, err error) {
	return []byte(s.String()), nil
}

// MarshalJSON returns the masked form of the secret as a JSON string.
func (s PlainSecret[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

func (s PlainSecret[T]) String() string {
	if s.Empty() {
		return ""
	}

	return strings.Repeat("*", 5)
}

// GoString masks the value for %#v, which bypasses String.
func (s PlainSecret[T]) GoString() string {
	return goString(reflect.TypeOf(s), s.String())
}

// Format masks the value for every fmt verb; see [formatSecret].
func (s PlainSecret[T]) Format(f fmt.State, verb rune) {
	formatSecret(f, verb, s.String(), s.GoString())
}

// Secret returns the value, or the zero value of T if s is nil.
func (s *PlainSecret[T]) Secret() T {
	return s.get()
}

// Empty reports whether the secret is nil or holds the zero value.
func (s *PlainSecret[T]) Empty() bool {
	if s == nil {
		return true
	}

	return reflect_utils.IsEmpty(s.get())
}

// Set parses txt into the secret; it implements [pflag.Value].
func (s *PlainSecret[T]) Set(txt string) error {
	return s.UnmarshalText([]byte(txt))
}

// Type returns the name of T; it implements [pflag.Value].
func (s *PlainSecret[T]) Type() string {
	t := reflect.TypeFor[T]()
	return fmt.Sprintf("%v", t)
}

// ID returns a short identifier for logging and correlation: the first
// 8 bytes of HMAC-SHA256 of the plaintext under the ID key (see
// [SetIDKey]), Base58 encoded. Without the key it cannot be used to test
// guesses of the plaintext offline.
func (s *PlainSecret[T]) ID() (string, error) {
	if s == nil {
		return "", nil
	}

	return secretID(s)
}

// Hash returns an unsalted SHA-256 hash of the plaintext. For low-entropy
// secrets (e.g. human-chosen passwords) it allows offline dictionary
// attacks and must not be exposed to untrusted parties.
func (s *PlainSecret[T]) Hash() ([32]byte, error) {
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

// Destroy clears the value. A []byte value is wiped in place first; other
// types (notably strings, which are immutable) are only dropped.
func (s *PlainSecret[T]) Destroy() {
	if s == nil {
		return
	}

	if b, ok := any(s.get()).([]byte); ok {
		memguard.WipeBytes(b)
	}

	s.val = nil
}

// Equal reports whether s and sec hold the same plaintext; see [Equal].
func (s *PlainSecret[T]) Equal(sec Secret[T]) bool {
	return equalHash(s, sec)
}
