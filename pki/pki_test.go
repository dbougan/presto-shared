package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"presto-shared/wire"
)

func TestClientCertificate(t *testing.T) {
	root, rootKey, err := NewRoot("test")
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey, err := NewEnrollmentCA(root, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "a:b", "Device"} {
		if _, _, err := SignCSR(ca, caKey, csr, bad); err == nil {
			t.Fatalf("kind %q was accepted", bad)
		}
	}
	cert, id, err := SignCSR(ca, caKey, csr, wire.KindDevice)
	if err != nil {
		t.Fatal(err)
	}
	if kind, got, err := wire.ParseIdentityURI(cert, wire.KindDevice); err != nil || kind != wire.KindDevice || got != id {
		t.Fatal(kind, got, err)
	}
	roots, mid := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	mid.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: mid,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	// The key files read back.
	if p, _ := pem.Decode(EncodeCerts(cert)); p == nil {
		t.Fatal("no PEM")
	}
}
