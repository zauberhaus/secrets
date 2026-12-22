// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
)

// fmt consults String only for %v, %s, %q, %x and %X; every other verb
// must still be masked rather than printing the struct fields.
func TestFormat_NoVerbLeaksPlaintext(t *testing.T) {
	const plaintext = "hunter2"

	type config struct {
		Password PlainSecret[string]
	}

	values := map[string]any{
		"plain":         PlainSecret[string]{val: new(plaintext)},
		"plain pointer": &PlainSecret[string]{val: new(plaintext)},
		"plain int":     PlainSecret[int]{val: new(4242)},
		"encrypted":     newEncrypted(plaintext),
		"guarded":       NewGuardedSecret(plaintext),
		"string":        NewStringSecret(plaintext),
		"nested":        config{Password: PlainSecret[string]{val: new(plaintext)}},
	}

	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%t", "%f", "%08.3f", "%U", "%c", "%b", "%o", "%e", "%g", "%p", "%w"}

	for name, v := range values {
		for _, verb := range verbs {
			out := fmt.Sprintf(verb, v)
			assert.NotContains(t, out, plaintext, "%s with %s: %s", name, verb, out)
			assert.NotContains(t, out, "hun", "%s with %s: %s", name, verb, out)
			assert.NotContains(t, out, "4242", "%s with %s: %s", name, verb, out)
			assert.NotContains(t, out, "1092", "%s with %s: %s", name, verb, out) // 4242 as %U/%x
		}
	}
}

func TestFormat_KeepsMaskedForms(t *testing.T) {
	s := PlainSecret[string]{val: new("hunter2")}

	assert.Equal(t, "*****", fmt.Sprintf("%v", s))
	assert.Equal(t, "*****", fmt.Sprintf("%d", s))
	assert.Equal(t, `"*****"`, fmt.Sprintf("%q", s))
	assert.Equal(t, "   *****", fmt.Sprintf("%8s", s))
	assert.Equal(t, `secrets.PlainSecret[string]("*****")`, fmt.Sprintf("%#v", s))
	assert.Equal(t, `*secrets.GuardedSecret[string]("*****")`, fmt.Sprintf("%#v", NewGuardedSecret("x")))
	assert.Empty(t, fmt.Sprintf("%d", PlainSecret[string]{}))
}

// fmt cannot call Format or String on a value reached through an unexported
// struct field and prints its fields instead; the plaintext must not be
// among them.
func TestFormat_UnexportedFields(t *testing.T) {
	type config struct {
		password  PlainSecret[string]
		pin       PlainSecret[int]
		token     *PlainSecret[string]
		encrypted EncryptedSecret[[]byte]
		guarded   *GuardedSecret[string]
		str       StringSecret
	}

	cfg := config{
		password:  PlainSecret[string]{val: new("hunter2")},
		pin:       PlainSecret[int]{val: new(4242)},
		token:     &PlainSecret[string]{val: new("tok-plain")},
		encrypted: *newEncrypted([]byte("enc-plain")),
		guarded:   NewGuardedSecret("guard-plain"),
		str:       *NewStringSecret("str-plain").(*StringSecret),
	}

	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("config", "cfg", cfg, "ptr", &cfg)

	outputs := []string{logged.String()}
	for _, verb := range []string{"%v", "%+v", "%s", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, cfg), fmt.Sprintf(verb, &cfg))
	}

	for _, out := range outputs {
		for _, plaintext := range []string{"hunter2", "4242", "tok-plain", "enc-plain", "guard-plain", "str-plain"} {
			assert.NotContains(t, out, plaintext, out)
		}

		// Ciphertext bytes reveal the plaintext length; only an address may show.
		assert.NotContains(t, out, "data:[", out)
	}
}
