package pki

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

type cluster struct {
	ca, key []byte
	pool    *x509.CertPool
}

func newCluster(t *testing.T) cluster {
	t.Helper()
	ca, key, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return cluster{ca, key, pool}
}

// presents is the connection state after a node of this cluster shows its certificate.
func (c cluster) presents(t *testing.T, id string) (tls.ConnectionState, string) {
	t.Helper()
	pub, _, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := Issue(c.ca, c.key, id, pub)
	if err != nil {
		t.Fatal(err)
	}
	var cs tls.ConnectionState
	for _, p := range [][]byte{cert, c.ca} {
		b, _ := pem.Decode(p)
		parsed, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		cs.PeerCertificates = append(cs.PeerCertificates, parsed)
	}
	return cs, Pin(pub)
}

func TestNodeCertificates(t *testing.T) {
	ours, theirs := newCluster(t), newCluster(t)
	cs, want := ours.presents(t, "n2")
	if id, pin, err := PeerPin(cs, ours.pool); err != nil || id != "n2" || pin != want {
		t.Errorf("%s %s %v", id, pin, err)
	}
	foreign, _ := theirs.presents(t, "n2")
	if _, _, err := PeerPin(foreign, ours.pool); err == nil {
		t.Error("accepted a certificate from another cluster")
	}
	cs.PeerCertificates = cs.PeerCertificates[1:]
	if _, _, err := PeerPin(cs, ours.pool); err == nil {
		t.Error("accepted the authority itself as a node")
	}
}

func TestTokens(t *testing.T) {
	ours, theirs := newCluster(t), newCluster(t)
	s, hash, err := NewToken(ours.ca)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := ParseToken(" " + s + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if HashSecret(tok.Secret()) != hash {
		t.Error("the secret does not match its stored hash")
	}
	real, _ := ours.presents(t, "n1")
	fake, _ := theirs.presents(t, "n1")
	if err := tok.VerifyServer(real); err != nil {
		t.Error(err)
	}
	if tok.VerifyServer(fake) == nil {
		t.Error("accepted a fake master")
	}
	// The fake master also shows our authority's certificate, which is public.
	fake.PeerCertificates = append(fake.PeerCertificates, real.PeerCertificates[1])
	if tok.VerifyServer(fake) == nil {
		t.Error("accepted a fake master that shows the real authority")
	}
	if tok.VerifyServer(tls.ConnectionState{}) == nil {
		t.Error("accepted a server without a certificate")
	}
	for _, bad := range []string{"", "join-", s[:len(s)-4], "x" + s} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("accepted token %q", bad)
		}
	}
}

func TestSeal(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	sealed, err := Seal(key, []byte("secret"))
	if err != nil || bytes.Contains(sealed, []byte("secret")) {
		t.Fatal("not encrypted", err)
	}
	if b, err := Unseal(key, sealed); err != nil || string(b) != "secret" {
		t.Error(string(b), err)
	}
	sealed[len(sealed)-1]++
	if _, err := Unseal(key, sealed); err == nil {
		t.Error("changed data was accepted")
	}
}
