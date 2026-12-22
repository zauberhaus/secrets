// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/subtle"
	"encoding"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"github.com/awnumar/memguard"
	"github.com/spf13/pflag"
)

// Secret is a value of type T that masks itself when printed, logged or
// marshaled. Use Secret or MarshalSecret to get at the plaintext.
type Secret[T any] interface {
	encoding.TextMarshaler
	encoding.TextUnmarshaler
	json.Unmarshaler
	json.Marshaler
	pflag.Value

	Secret() T
	Empty() bool
	String() string
	Hash() ([32]byte, error)
	ID() (string, error)

	Equal(s Secret[T]) bool

	MarshalSecret() (text []byte, err error)
	Destroy()

	pflag.Value
}

// Wipe overwrites data with zeros.
func Wipe(data []byte) {
	memguard.WipeBytes(data)
}

// goString renders the %#v form of a secret without its fields, e.g.
// secrets.PlainSecret[string]("*****").
func goString(t reflect.Type, masked string) string {
	return fmt.Sprintf("%v(%q)", t, masked)
}

// formatSecret implements [fmt.Formatter] for the secret types. fmt only
// consults String for %v, %s, %q, %x and %X; any other verb (%d, %t, %f, …)
// would otherwise print the struct fields, including the plaintext.
func formatSecret(f fmt.State, verb rune, masked, goSyntax string) {
	switch verb {
	case 'v':
		if f.Flag('#') {
			_, _ = io.WriteString(f, goSyntax)
			return
		}

		_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), masked)
	case 's', 'q', 'x', 'X':
		_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), masked)
	default:
		_, _ = fmt.Fprintf(f, fmt.FormatString(f, 's'), masked)
	}
}

// Equal reports whether both secrets hold the same plaintext bytes,
// comparing their hashes in constant time. Empty secrets are never equal.
func Equal[X, Y any](s1 Secret[X], s2 Secret[Y]) bool {
	return equalHash(s1, s2)
}

type hasher interface {
	Hash() ([32]byte, error)
	Empty() bool
}

func equalHash(s1, s2 hasher) bool {
	// An empty secret hashes to sha256(""), so without this check two unset
	// secrets would compare equal (e.g. an unset token matching empty input).
	if s1 == nil || s2 == nil || s1.Empty() || s2.Empty() {
		return false
	}

	h1, err := s1.Hash()
	if err != nil {
		return false
	}

	h2, err := s2.Hash()
	if err != nil {
		return false
	}

	var zero [32]byte
	if h1 == zero || h2 == zero {
		return false
	}

	return subtle.ConstantTimeCompare(h1[:], h2[:]) == 1
}
