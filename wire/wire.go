// Package wire holds what the Presto server and its phones agree on:
// identities, enrollment, the control channel's envelope and updates.
// The server's own messages are in its repo.
package wire

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Version is the protocol version sent in hello.
const Version = 1

// KindDevice is a phone's identity kind.
const KindDevice = "device"

// IdentityID returns the identity ID of a public key: the first 16 bytes of
// SHA-256 over its SubjectPublicKeyInfo, as lowercase hex.
func IdentityID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:16]), nil
}

// IdentityURI is the URI SAN that carries an identity's role and ID.
func IdentityURI(kind, id string) *url.URL {
	return &url.URL{Scheme: "presto", Opaque: kind + ":" + id}
}

// ParseIdentityURI extracts kind and ID from a certificate's URI SANs. Only
// the given kinds count.
func ParseIdentityURI(cert *x509.Certificate, kinds ...string) (kind, id string, err error) {
	for _, u := range cert.URIs {
		if u.Scheme != "presto" {
			continue
		}
		parts := strings.SplitN(u.Opaque, ":", 2)
		if len(parts) == 2 && slices.Contains(kinds, parts[0]) && len(parts[1]) == 32 {
			return parts[0], parts[1], nil
		}
	}
	return "", "", fmt.Errorf("certificate has no presto identity URI")
}

// FormatID groups an identity ID for display: 3f2a-9c01-...
func FormatID(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + 4
		if end > len(id) {
			end = len(id)
		}
		b.WriteString(id[i:end])
	}
	return b.String()
}

// ---------------------------------------------------------------- errors

// Error codes.
const (
	ErrBadRequest   = "bad_request"
	ErrUnauthorized = "unauthorized"
	ErrRevoked      = "revoked"
	ErrNotFound     = "not_found"
	ErrConflict     = "conflict"
	ErrInternal     = "internal"
)

// ErrorBody is the body of every non-2xx response.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail describes an error.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ---------------------------------------------------------------- enrollment

// EnrollRequest is POST /v1/enroll.
type EnrollRequest struct {
	Kind  string            `json:"kind"`
	CSR   string            `json:"csr"`
	Token string            `json:"token,omitempty"`
	Info  map[string]string `json:"info,omitempty"`
}

// EnrollAccepted is the 202 answer to an enrollment.
type EnrollAccepted struct {
	RequestID string `json:"request_id"`
	ID        string `json:"id"`
}

// Enrollment states.
const (
	EnrollPending  = "pending"
	EnrollApproved = "approved"
	EnrollRejected = "rejected"
)

// EnrollState is GET /v1/enroll/{request_id}.
type EnrollState struct {
	State string `json:"state"`
	Chain string `json:"chain,omitempty"`
}

// RenewRequest is POST /v1/renew.
type RenewRequest struct {
	CSR string `json:"csr"`
}

// RenewResponse carries the new chain.
type RenewResponse struct {
	Chain string `json:"chain"`
}

// ---------------------------------------------------------------- control channel

// Message types.
const (
	TypeHello       = "hello"
	TypeWelcome     = "welcome"
	TypeStatus      = "status"
	TypeEvent       = "event"
	TypeAck         = "ack"
	TypeSettingsSet = "settings.set"
	TypeCommand     = "command"
)

// Envelope wraps every control-channel message.
type Envelope struct {
	Type string          `json:"type"`
	ID   string          `json:"id"`
	TS   time.Time       `json:"ts"`
	Body json.RawMessage `json:"body,omitempty"`
}

// NewEnvelope builds an envelope with a fresh ID and the current time.
func NewEnvelope(typ string, body any) (Envelope, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Type: typ, ID: NewULID(), TS: time.Now().UTC(), Body: raw}, nil
}

// Ack answers a request message.
type Ack struct {
	Ref   string       `json:"ref"`
	OK    bool         `json:"ok"`
	Error *ErrorDetail `json:"error,omitempty"`
}

// Command is a one-off action.
type Command struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Event severities.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Event reports something that happened on the device.
type Event struct {
	Kind     string          `json:"kind"`
	Severity string          `json:"severity"`
	Detail   json.RawMessage `json:"detail,omitempty"`
}

// SettingsSet carries the whole settings document.
type SettingsSet struct {
	Version  int64           `json:"version"`
	Settings json.RawMessage `json:"settings"`
}

// ---------------------------------------------------------------- updates

// UpdateOS is a system update package.
const UpdateOS = "os"

// CmdInstallUpdate is the command whose args are an UpdateInfo.
const CmdInstallUpdate = "install_update"

// UpdateInfo describes a package to install.
type UpdateInfo struct {
	UpdateID string `json:"update_id"`
	Kind     string `json:"kind"`
	Version  string `json:"version"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// UpdateStatus is how far the device's latest update is. Phase is
// downloading, waiting, installing, reboot, done or failed.
type UpdateStatus struct {
	UpdateInfo
	Phase    string `json:"phase"`
	Progress int    `json:"progress"`
	Error    string `json:"error,omitempty"`
}

// ValidHexID reports whether s is a 32-character lowercase hex ID.
func ValidHexID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
