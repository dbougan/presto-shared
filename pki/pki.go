// Package pki implements the Presto certificate
// hierarchy: an offline root CA, the server certificate,
// and the enrollment CA that issues client certificates.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"regexp"
	"time"

	"presto-shared/wire"
)

var validKind = regexp.MustCompile(`^[a-z]{1,16}$`)

// Validity periods.
const (
	RootValidity       = 20 * 365 * 24 * time.Hour
	EnrollCAValidity   = 5 * 365 * 24 * time.Hour
	ServerValidity     = 2 * 365 * 24 * time.Hour
	ClientValidity     = 2 * 365 * 24 * time.Hour
	RenewWindow        = 60 * 24 * time.Hour
	clockSkewAllowance = 5 * time.Minute
)

// GenerateKey creates an ECDSA P-256 key.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func create(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// NewRoot creates the self-signed root CA.
func NewRoot(cn string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Presto"}},
		NotBefore:             now.Add(-clockSkewAllowance),
		NotAfter:              now.Add(RootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	cert, err := create(tmpl, tmpl, &key.PublicKey, key)
	return cert, key, err
}

// NewEnrollmentCA creates the intermediate that issues client certificates.
func NewEnrollmentCA(root *x509.Certificate, rootKey crypto.Signer) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "Presto Enrollment CA", Organization: []string{"Presto"}},
		NotBefore:             now.Add(-clockSkewAllowance),
		NotAfter:              now.Add(EnrollCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	cert, err := create(tmpl, root, &key.PublicKey, rootKey)
	return cert, key, err
}

// NewServerCert issues the server's TLS certificate, signed by the root.
func NewServerCert(root *x509.Certificate, rootKey crypto.Signer, ips []net.IP, dnsNames []string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	if len(ips) == 0 && len(dnsNames) == 0 {
		return nil, nil, errors.New("server certificate needs at least one IP or DNS name")
	}
	key, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	cn := "presto-server"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Presto"}},
		NotBefore:    now.Add(-clockSkewAllowance),
		NotAfter:     now.Add(ServerValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     dnsNames,
	}
	cert, err := create(tmpl, root, &key.PublicKey, rootKey)
	return cert, key, err
}

// SignCSR checks a CSR and issues a client certificate for kind,
// carrying the identity URI SAN. The caller decides which kinds it accepts.
// It returns the certificate and the identity ID.
func SignCSR(ca *x509.Certificate, caKey crypto.Signer, csr *x509.CertificateRequest, kind string) (*x509.Certificate, string, error) {
	if !validKind.MatchString(kind) {
		return nil, "", fmt.Errorf("unknown kind %q", kind)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", fmt.Errorf("CSR signature: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, "", errors.New("CSR key must be ECDSA P-256")
	}
	id, err := wire.IdentityID(pub)
	if err != nil {
		return nil, "", err
	}
	sn, err := serial()
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	notAfter := now.Add(ClientValidity)
	if notAfter.After(ca.NotAfter) {
		notAfter = ca.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: kind + " " + wire.FormatID(id), Organization: []string{"Presto"}},
		NotBefore:    now.Add(-clockSkewAllowance),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{wire.IdentityURI(kind, id)},
	}
	cert, err := create(tmpl, ca, pub, caKey)
	return cert, id, err
}

// NewCSR creates a CSR for key.
func NewCSR(key crypto.Signer, cn string) (*x509.CertificateRequest, []byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	if err != nil {
		return nil, nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, nil, err
	}
	return csr, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// ---------------------------------------------------------------- PEM files

// EncodeCerts returns certificates as PEM.
func EncodeCerts(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// EncodeKey returns a private key as PKCS#8 PEM.
func EncodeKey(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseCerts parses all CERTIFICATE blocks in PEM data.
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found")
	}
	return certs, nil
}

// ParseCSR parses a PEM CSR.
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("no CERTIFICATE REQUEST block")
	}
	return x509.ParseCertificateRequest(b.Bytes)
}

// ParseKey parses a PKCS#8 PEM private key.
func ParseKey(data []byte) (crypto.Signer, error) {
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("no PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("key is not a signer")
	}
	return s, nil
}

// LoadCerts reads certificates from a PEM file.
func LoadCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCerts(data)
}

// LoadKey reads a private key from a PEM file.
func LoadKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(data)
}

// WriteSecret writes data with mode 0600, refusing to overwrite.
func WriteSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WritePublic writes data with mode 0644, refusing to overwrite.
func WritePublic(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
