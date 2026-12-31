// Package login holds what web logins share:
// password hashes, a limit on guessing, and session tokens.
package login

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	MaxFailures  = 5
	LockoutAfter = time.Minute // per name, after MaxFailures wrong passwords
)

var b64 = base64.RawStdEncoding

// argon2id, 64 MiB: the parameters are stored in the hash string.
const argonTime, argonMemory, argonThreads = 3, 64 * 1024, 2

// hashing limits how many password hashes run at once (64 MiB each).
var hashing = make(chan struct{}, 2)

func derive(password string, salt []byte) []byte {
	hashing <- struct{}{}
	defer func() { <-hashing }()
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, 32)
}

// HashPassword returns a salted argon2id hash of a password with at least min characters.
func HashPassword(password string, min int) (string, error) {
	if len(password) < min {
		return "", fmt.Errorf("the password needs at least %d characters", min)
	}
	if len(password) > 1024 {
		return "", errors.New("the password is too long")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return "argon2id$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(derive(password, salt)), nil
}

// CheckPassword compares a password with a hash.
func CheckPassword(hash, password string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 3 || p[0] != "argon2id" || len(password) > 1024 {
		return false
	}
	salt, err1 := b64.DecodeString(p[1])
	want, err2 := b64.DecodeString(p[2])
	return err1 == nil && err2 == nil && subtle.ConstantTimeCompare(derive(password, salt), want) == 1
}

// ValidName is what a login may be called.
var ValidName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// Failures slows down password guessing.
type Failures struct {
	mu sync.Mutex
	m  map[string]*failure
}

type failure struct {
	n     int
	until time.Time
}

// Blocked says whether a name must wait.
func (f *Failures) Blocked(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	x := f.m[name]
	return x != nil && time.Now().Before(x.until)
}

// Add counts a wrong password.
func (f *Failures) Add(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil || len(f.m) > 1000 {
		f.m = map[string]*failure{}
	}
	x := f.m[name]
	if x == nil {
		x = &failure{}
		f.m[name] = x
	}
	if x.n++; x.n >= MaxFailures {
		x.until = time.Now().Add(LockoutAfter)
	}
}

// Clear forgets them after a right one.
func (f *Failures) Clear(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, name)
}

// NewToken returns a random token and the hash to remember it by.
func NewToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = hex.EncodeToString(raw)
	return token, TokenHash(token), nil
}

// TokenHash is what is stored of a token.
func TokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// DummyHash makes an unknown name take as long as a wrong password.
var DummyHash = sync.OnceValue(func() string { h, _ := HashPassword("no such login exists", 0); return h })
