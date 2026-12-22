// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"reflect"
	"unsafe"

	"github.com/awnumar/memguard"
)

// wipeStruct zeroes the struct that v points to and reports whether it did.
// It is used on standard-library objects that hold key material in fields
// we cannot reach otherwise: the expanded AES key schedule (*aes.Block),
// the GCM state (*gcm.GCM, which embeds a copy of the schedule and the
// GHASH key table) and SHA-256 digests seeded with an HMAC key.
//
// v may also be a struct value wrapping such pointers, as the AEAD from
// [cipher.NewGCMWithRandomNonce] does; the structs its pointer fields refer
// to are wiped.
//
// Only structs without any pointer fields are wiped: zeroing pointer fields
// behind the garbage collector's back would be unsafe. On builds where those
// objects carry pointers (s390x, BoringCrypto) the call is a no-op, so wiping
// is best effort.
func wipeStruct(v any) bool {
	rv := reflect.ValueOf(v)

	if rv.Kind() == reflect.Pointer {
		return wipePointee(rv)
	}

	if rv.Kind() != reflect.Struct {
		return false
	}

	wiped := false

	for _, f := range rv.Fields() {
		if f.Kind() == reflect.Pointer && wipePointee(f) {
			wiped = true
		}
	}

	return wiped
}

// wipePointee zeroes the struct rv points to if it holds no pointers.
func wipePointee(rv reflect.Value) bool {
	if rv.IsNil() {
		return false
	}

	t := rv.Type().Elem()
	if t.Kind() != reflect.Struct || hasPointers(t) {
		return false
	}

	// #nosec G103 -- t is verified pointer-free above, so overwriting its
	// memory cannot corrupt the heap or confuse the garbage collector.
	memguard.WipeBytes(unsafe.Slice((*byte)(rv.UnsafePointer()), t.Size()))

	return true
}

// hasPointers reports whether values of type t contain anything the garbage
// collector traces.
func hasPointers(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return false
	case reflect.Array:
		return t.Len() > 0 && hasPointers(t.Elem())
	case reflect.Struct:
		for field := range t.Fields() {
			if hasPointers(field.Type) {
				return true
			}
		}

		return false
	case reflect.Invalid, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map,
		reflect.Pointer, reflect.Slice, reflect.String, reflect.UnsafePointer:
		return true
	default:
		return true
	}
}
