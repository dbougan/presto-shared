package wire

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// NewULID returns a sortable unique ID: 12 hex digits of milliseconds since
// the epoch, followed by 20 random hex digits. (ULID-like; not Crockford
// base32, which nothing here needs.)
func NewULID() string {
	var r [10]byte
	if _, err := rand.Read(r[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%012x%s", time.Now().UnixMilli(), hex.EncodeToString(r[:]))
}

// NewHexID returns a random 128-bit lowercase hex ID.
func NewHexID() string {
	var r [16]byte
	if _, err := rand.Read(r[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(r[:])
}
