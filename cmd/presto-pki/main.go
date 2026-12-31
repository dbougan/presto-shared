// presto-pki creates the Presto certificates. Run it on
// an offline machine; keep the root key only in a password manager.
//
//	presto-pki init-root   -out DIR
//	presto-pki enroll-ca   -root DIR -out DIR
//	presto-pki server-cert -root DIR -out DIR -ip 192.0.2.21 -dns controls.presto.internal
//
// Keys are written 0600 and never overwritten.
package main

import (
	"crypto"
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"presto-shared/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init-root":
		err = initRoot(os.Args[2:])
	case "enroll-ca":
		err = enrollCA(os.Args[2:])
	case "server-cert":
		err = serverCert(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: presto-pki init-root|enroll-ca|server-cert [flags]")
	os.Exit(2)
}

func writePair(dir, name string, certPEM []byte, key any) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return err
	}
	if err := pki.WriteSecret(filepath.Join(dir, name+".key"), keyPEM); err != nil {
		return err
	}
	if err := pki.WritePublic(filepath.Join(dir, name+".crt"), certPEM); err != nil {
		return err
	}
	fmt.Printf("wrote %s.crt and %s.key in %s\n", name, name, dir)
	return nil
}

func initRoot(args []string) error {
	fs := flag.NewFlagSet("init-root", flag.ExitOnError)
	out := fs.String("out", "", "output directory")
	cn := fs.String("cn", "Presto Root CA", "common name")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	cert, key, err := pki.NewRoot(*cn)
	if err != nil {
		return err
	}
	return writePair(*out, "root", pki.EncodeCerts(cert), key)
}

func loadRoot(dir string) (*rootPair, error) {
	certs, err := pki.LoadCerts(filepath.Join(dir, "root.crt"))
	if err != nil {
		return nil, err
	}
	key, err := pki.LoadKey(filepath.Join(dir, "root.key"))
	if err != nil {
		return nil, err
	}
	return &rootPair{certs[0], key}, nil
}

func enrollCA(args []string) error {
	fs := flag.NewFlagSet("enroll-ca", flag.ExitOnError)
	rootDir := fs.String("root", "", "directory with root.crt and root.key")
	out := fs.String("out", "", "output directory")
	_ = fs.Parse(args)
	if *rootDir == "" || *out == "" {
		return fmt.Errorf("-root and -out are required")
	}
	r, err := loadRoot(*rootDir)
	if err != nil {
		return err
	}
	cert, key, err := pki.NewEnrollmentCA(r.cert, r.key)
	if err != nil {
		return err
	}
	return writePair(*out, "enroll-ca", pki.EncodeCerts(cert), key)
}

func serverCert(args []string) error {
	fs := flag.NewFlagSet("server-cert", flag.ExitOnError)
	rootDir := fs.String("root", "", "directory with root.crt and root.key")
	out := fs.String("out", "", "output directory")
	ipList := fs.String("ip", "", "comma-separated IP addresses")
	dnsList := fs.String("dns", "", "comma-separated DNS names")
	_ = fs.Parse(args)
	if *rootDir == "" || *out == "" || (*ipList == "" && *dnsList == "") {
		return fmt.Errorf("-root, -out and -ip or -dns are required")
	}
	var ips []net.IP
	for _, s := range splitList(*ipList) {
		ip := net.ParseIP(s)
		if ip == nil {
			return fmt.Errorf("bad IP %q", s)
		}
		ips = append(ips, ip)
	}
	r, err := loadRoot(*rootDir)
	if err != nil {
		return err
	}
	cert, key, err := pki.NewServerCert(r.cert, r.key, ips, splitList(*dnsList))
	if err != nil {
		return err
	}
	return writePair(*out, "server", pki.EncodeCerts(cert), key)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type rootPair struct {
	cert *x509.Certificate
	key  crypto.Signer
}
