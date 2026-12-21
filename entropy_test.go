// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCalculateEntropy_Empty(t *testing.T) {
	assert.InDelta(t, 0.0, CalculateEntropy(nil), 1e-9)
	assert.InDelta(t, 0.0, CalculateEntropy([]byte{}), 1e-9)
}

func TestCalculateEntropy_SingleValueIsZero(t *testing.T) {
	// One distinct byte value carries no information.
	assert.InDelta(t, 0.0, CalculateEntropy([]byte{0x41}), 1e-9)
	assert.InDelta(t, 0.0, CalculateEntropy([]byte("aaaaaaaa")), 1e-9)
}

func TestCalculateEntropy_TwoEqualValuesIsOneBit(t *testing.T) {
	assert.InDelta(t, 1.0, CalculateEntropy([]byte("ab")), 1e-9)
	assert.InDelta(t, 1.0, CalculateEntropy([]byte("aabb")), 1e-9)
}

func TestCalculateEntropy_UniformDistributionIsMaximal(t *testing.T) {
	// All 256 byte values once each: log2(256) = 8 bits, the maximum.
	data := make([]byte, 256)
	for i := range data {
		data[i] = byte(i)
	}

	assert.InDelta(t, 8.0, CalculateEntropy(data), 1e-9)
}

func TestCalculateEntropy_SkewedIsBelowUniform(t *testing.T) {
	uniform := CalculateEntropy([]byte("abcd"))
	skewed := CalculateEntropy([]byte("aaab"))

	assert.InDelta(t, 2.0, uniform, 1e-9)
	assert.Less(t, skewed, uniform)
	assert.Greater(t, skewed, 0.0)
}
