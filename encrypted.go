// Copyright 2026 Zauberhaus
// Licensed to Zauberhaus under one or more agreements.
// Zauberhaus licenses this file to you under the Apache 2.0 License.
// See the LICENSE file in the project root for more information.

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"

	"github.com/awnumar/memguard"
	"github.com/zauberhaus/reflect_utils"
)

// secKey holds the AES-256 key sealed in an mlocked memguard enclave, so
// the key is excluded from swap and core dumps while not in use. Each
// encryption opens it briefly; the expanded AES key schedule and the GCM
// state built from it are wiped right after use (see [wipeStruct]).
// Short-lived copies the Go runtime makes on the stack or in registers
// cannot be wiped, so protection during use is best effort.
var secKey = &keyEnclave{}

type keyEnclave struct {
	enclave *memguard.Enclave
	lock    sync.Mutex
}

// open returns the key in a locked buffer. The caller must Destroy the
// buffer as soon as the cipher has been created.
func (k *keyEnclave) open() (*memguard.LockedBuffer, error) {
	k.lock.Lock()
	if k.enclave == nil {
		key := make([]byte, 256/8)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			k.lock.Unlock()
			return nil, err
		}

		k.enclave = memguard.NewEnclave(key) // NewEnclave wipes the source slice
	}

	enclave := k.enclave
	k.lock.Unlock()

	return enclave.Open()
}

// SetKey sets the AES-256 key used by all EncryptedSecret values. It must
// be called before any EncryptedSecret is created and panics if the key is
// already initialized or is not exactly 32 bytes. The key is moved into a
// locked enclave and the caller's slice is wiped, also when SetKey panics.
func SetKey(key []byte) {
	secKey.set(key)
}

// set seals key into the enclave; see [SetKey] for the panics.
func (k *keyEnclave) set(key []byte) {
	k.lock.Lock()
	defer k.lock.Unlock()

	if k.enclave != nil {
		memguard.WipeBytes(key)
		panic("key is already initialized")
	}

	if len(key) != 256/8 {
		size := len(key)
		memguard.WipeBytes(key)
		panic(fmt.Sprintf("invalid key size %d, key must be 32 bytes", size))
	}

	k.enclave = memguard.NewEnclave(key)
}

// gcmNonceSize is the random nonce that [cipher.NewGCMWithRandomNonce]
// prefixes to every ciphertext.
const gcmNonceSize = 12

// withAEAD runs fn with AES-256-GCM keyed by the package key. The key is
// held in a locked buffer only while the cipher is created, and the cipher
// state derived from it is wiped when fn returns.
//
// The AEAD comes from [cipher.NewGCMWithRandomNonce], which generates the
// nonce itself: unlike [cipher.NewGCM] with caller-supplied nonces it is
// permitted in FIPS 140-only mode (GODEBUG=fips140=only). Its output,
// nonce || ciphertext || tag, matches what earlier versions produced.
func withAEAD(fn func(aead cipher.AEAD) ([]byte, error)) ([]byte, error) {
	keyBuf, err := secKey.open()
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(keyBuf.Bytes())
	keyBuf.Destroy()

	if err != nil {
		return nil, err
	}

	defer wipeStruct(block)

	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	defer wipeStruct(aead)

	return fn(aead)
}

// encryptBytes seals plaintext with AES-256-GCM using the package key; the
// AEAD prefixes the ciphertext with a freshly generated nonce. aad binds the
// ciphertext to its owning type so it cannot be decrypted as another one.
// It returns (nil, nil) for empty input.
func encryptBytes(plaintext, aad []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}

	return withAEAD(func(aead cipher.AEAD) ([]byte, error) {
		// #nosec G407 -- the nonce must be nil: NewGCMWithRandomNonce generates
		// a random nonce per call and prefixes it to the output.
		return aead.Seal(nil, nil, plaintext, aad), nil
	})
}

// decryptBytes reverses [encryptBytes]; aad must match the value used to
// encrypt. It returns (nil, nil) for empty input.
func decryptBytes(ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}

	if len(ciphertext) < gcmNonceSize {
		return nil, errors.New("ciphertext too short")
	}

	return withAEAD(func(aead cipher.AEAD) ([]byte, error) {
		return aead.Open(nil, nil, ciphertext, aad)
	})
}

// EncryptedSecret holds the value AES-256-GCM encrypted with the package
// key (see [SetKey]); it is decrypted on every read.
//
// EncryptedSecret is not safe for concurrent use while it is being mutated
// (Set, UnmarshalText, UnmarshalJSON, Destroy): Destroy wipes the
// ciphertext in place, so a concurrent read fails or panics. Use
// [GuardedSecret] when concurrent mutation is needed.
//
// The ciphertext is kept behind a pointer so that fmt prints only an address
// when it reaches an EncryptedSecret through an unexported struct field,
// instead of the ciphertext bytes, which reveal the plaintext length.
type EncryptedSecret[T any] struct {
	data *[]byte
}

// ciphertext returns the stored ciphertext, or nil when empty.
func (s *EncryptedSecret[T]) ciphertext() []byte {
	if s == nil || s.data == nil {
		return nil
	}

	return *s.data
}

func (s *EncryptedSecret[T]) aad() []byte {
	return []byte(reflect.TypeFor[EncryptedSecret[T]]().String())
}

// NewEncryptedSecret returns a secret holding an encrypted copy of secret.
// It panics if T is a string (use [NewStringSecret]) or if encryption fails.
func NewEncryptedSecret[T any](secret T) Secret[T] {
	if reflect.TypeFor[T]().Kind() == reflect.String {
		panic(errors.New("NewEncryptedSecret is unsafe for strings, use NewStringSecret instead"))
	}

	s := EncryptedSecret[T]{}
	if err := s.set(secret); err != nil {
		panic(err)
	}

	return &s
}

func (s EncryptedSecret[T]) String() string {
	if len(s.ciphertext()) == 0 {
		return ""
	}

	return strings.Repeat("*", 5)
}

// GoString masks the value for %#v, which bypasses String.
func (s EncryptedSecret[T]) GoString() string {
	return goString(reflect.TypeOf(s), s.String())
}

// Format masks the value for every fmt verb; see [formatSecret].
func (s EncryptedSecret[T]) Format(f fmt.State, verb rune) {
	formatSecret(f, verb, s.String(), s.GoString())
}

// MarshalSecret returns the decrypted plaintext bytes, in the same
// serialization as [PlainSecret.MarshalSecret]. The caller owns the
// returned slice and should wipe it after use.
func (s *EncryptedSecret[T]) MarshalSecret() (text []byte, err error) {
	if s.Empty() {
		return []byte{}, nil
	}

	return decryptBytes(s.ciphertext(), s.aad())
}

// MarshalText returns the masked form of the secret, never the plaintext.
func (s EncryptedSecret[T]) MarshalText() ([]byte, error) {
	return []byte(s.String()), nil
}

// UnmarshalText parses and encrypts text; empty text clears the secret.
// Parse errors are replaced by an [ErrInvalidValue] error that does not
// quote the input.
func (s *EncryptedSecret[T]) UnmarshalText(text []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	secret := PlainSecret[T]{}
	if err := secret.UnmarshalText(text); err != nil {
		return err
	}
	defer secret.Destroy()

	return s.set(secret.Secret())
}

// Secret decrypts and returns the value. It panics if decryption fails.
func (s *EncryptedSecret[T]) Secret() T {
	secret, err := s.get()
	if err != nil {
		panic(err)
	}

	return secret
}

// Empty reports whether the secret is nil or holds no value.
func (s *EncryptedSecret[T]) Empty() bool {
	return len(s.ciphertext()) == 0
}

// Set parses and encrypts txt; it implements [pflag.Value].
func (s *EncryptedSecret[T]) Set(txt string) error {
	// The value is re-encoded before it is stored, so the temporary
	// byte copy of txt can be wiped (txt itself is immutable).
	text := []byte(txt)
	defer memguard.WipeBytes(text)

	return s.UnmarshalText(text)
}

// Type returns the name of T; it implements [pflag.Value].
func (s *EncryptedSecret[T]) Type() string {
	t := reflect.TypeFor[T]()
	return fmt.Sprintf("%v", t)
}

func (s *EncryptedSecret[T]) set(val T) error {
	if s == nil {
		return ErrNilSecret
	}

	secret := PlainSecret[T]{val: &val}

	plaintext, err := secret.MarshalSecret()
	if err != nil {
		return err
	}

	if len(plaintext) == 0 {
		s.data = nil
		return nil
	}
	defer memguard.WipeBytes(plaintext)

	data, err := encryptBytes(plaintext, s.aad())
	if err != nil {
		return err
	}

	s.data = &data

	return nil
}

func (s *EncryptedSecret[T]) get() (T, error) {
	if s.Empty() {
		return *new(T), nil
	}

	plaintext, err := decryptBytes(s.ciphertext(), s.aad())
	if err != nil {
		return *new(T), err
	}
	defer memguard.WipeBytes(plaintext)

	secret, err := reflect_utils.New[*PlainSecret[T]]()
	if err != nil {
		return *new(T), err
	}

	err = secret.UnmarshalText(plaintext)
	if err != nil {
		return *new(T), err
	}

	return secret.Secret(), nil
}

// UnmarshalJSON decodes data into a T and encrypts it. Decode errors are
// replaced by an [ErrInvalidValue] error that does not quote the input.
func (s *EncryptedSecret[T]) UnmarshalJSON(data []byte) error {
	if s == nil {
		return ErrNilSecret
	}

	var val T

	// Wipe the decoded copy (also a partial one from a failed decode)
	// once it is encrypted.
	defer func() {
		if b, ok := any(val).([]byte); ok {
			memguard.WipeBytes(b)
		}
	}()

	if err := json.Unmarshal(data, &val); err != nil {
		return invalidValue[T]()
	}

	return s.set(val)
}

// MarshalJSON returns the masked value; the ciphertext is not decrypted.
func (s EncryptedSecret[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// ID returns a short identifier for logging and correlation: the first
// 8 bytes of HMAC-SHA256 of the plaintext under the ID key (see
// [SetIDKey]), Base58 encoded. Without the key it cannot be used to test
// guesses of the plaintext offline.
func (s *EncryptedSecret[T]) ID() (string, error) {
	if s == nil {
		return "", nil
	}

	return secretID(s)
}

// Hash returns an unsalted SHA-256 hash of the plaintext. For low-entropy
// secrets (e.g. human-chosen passwords) it allows offline dictionary
// attacks and must not be exposed to untrusted parties.
func (s *EncryptedSecret[T]) Hash() ([32]byte, error) {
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

// Destroy wipes the ciphertext and leaves the secret empty.
func (s *EncryptedSecret[T]) Destroy() {
	if s == nil {
		return
	}

	memguard.WipeBytes(s.ciphertext())
	s.data = nil
}

// Equal reports whether s and sec hold the same plaintext; see [Equal].
func (s *EncryptedSecret[T]) Equal(sec Secret[T]) bool {
	return equalHash(s, sec)
}
