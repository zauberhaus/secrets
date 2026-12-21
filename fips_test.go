// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const fipsChildEnv = "SECRETS_FIPS140_ONLY_CHILD"

// TestEncryption_FIPS140Only re-runs itself with GODEBUG=fips140=only, which
// can only be set at process start, and checks that every type still
// encrypts, decrypts, compares and derives IDs in that mode.
func TestEncryption_FIPS140Only(t *testing.T) {
	if os.Getenv(fipsChildEnv) == "" {
		// #nosec G204 G702 -- re-executes this test binary with fixed arguments.
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEncryption_FIPS140Only$", "-test.count=1")

		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsChildEnv+"=1")

		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "child test failed:\n%s", out)

		return
	}

	require.True(t, fips140.Enabled(), "child must run in FIPS 140 mode")

	enc := NewEncryptedSecret([]byte("fips-bytes"))
	assert.Equal(t, []byte("fips-bytes"), enc.Secret())

	str := NewStringSecret("fips-string")
	assert.Equal(t, []byte("fips-string"), str.Secret())
	assert.True(t, str.Equal(NewSecret([]byte("fips-string"))))

	_, err := str.ID()
	require.NoError(t, err)

	var parsed EncryptedSecret[int]
	require.NoError(t, parsed.Set("42"))
	assert.Equal(t, 42, parsed.Secret())
}
