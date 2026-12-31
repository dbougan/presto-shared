package wire

import (
	"crypto/x509"
	"net/url"
	"testing"
)

func TestIdentityKinds(t *testing.T) {
	id := NewHexID()
	c := &x509.Certificate{URIs: []*url.URL{IdentityURI("other", id)}}
	if _, _, err := ParseIdentityURI(c, KindDevice); err == nil {
		t.Fatal("a kind the server doesn't know was accepted")
	}
	kind, got, err := ParseIdentityURI(c, KindDevice, "other")
	if err != nil || kind != "other" || got != id {
		t.Fatal(kind, got, err)
	}
	if !ValidHexID(id) || ValidHexID(id[1:]) || ValidHexID("G"+id[1:]) {
		t.Fatal("ValidHexID")
	}
}

func TestEnvelope(t *testing.T) {
	e, err := NewEnvelope(TypeAck, Ack{Ref: "1", OK: true})
	if err != nil || e.Type != "ack" || e.ID == "" || string(e.Body) != `{"ref":"1","ok":true}` {
		t.Fatalf("%+v %s %v", e, e.Body, err)
	}
}
