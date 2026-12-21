// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"sync"

	"github.com/zauberhaus/reflect_utils"
)

// Singleton lazily creates a value on first use and caches it.
type Singleton[T any] struct {
	value T
	init  func() T

	lock sync.Mutex
}

// NewSingleton returns a Singleton that calls init to create its value.
func NewSingleton[T any](init func() T) Singleton[T] {
	return Singleton[T]{init: init}
}

// Get returns the cached value, calling init while it is still empty.
// It is safe for concurrent use.
func (s *Singleton[T]) Get() T {
	s.lock.Lock()
	defer s.lock.Unlock()

	if reflect_utils.IsEmpty(s.value) {
		s.value = s.init()
	}

	return s.value
}
