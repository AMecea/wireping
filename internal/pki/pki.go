// Package pki holds the cluster's own certificate authority, join tokens and
// the encryption of data on disk.
package pki

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"time"
)

// Certificates live long because a node is trusted by its entry in the member
// list, which can be removed at any moment, not by its certificate alone.
const lifetime = 20 * 365 * 24 * time.Hour

func NewCA() (certPEM, keyPEM []byte, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := template("cluster authority")
	tpl.IsCA, tpl.BasicConstraintsValid, tpl.KeyUsage = true, true, x509.KeyUsageCertSign
	return create(tpl, tpl, pub, key, key)
}

func template(name string) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	return &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(lifetime)} // a day for wrong clocks
}

func create(tpl, parent *x509.Certificate, pub ed25519.PublicKey, signer, key ed25519.PrivateKey) (certPEM, keyPEM []byte, err error) {
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
	if err != nil {
		return nil, nil, err
	}
	if key != nil {
		b, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

// NewKey makes a node's private key and the public part to be signed.
func NewKey() (pub ed25519.PublicKey, keyPEM []byte, err error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(key)
	return pub, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), err
}

// Issue signs a node's certificate. The node's ID is its name.
func Issue(caCert, caKey []byte, id string, pub ed25519.PublicKey) ([]byte, error) {
	pair, err := tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return nil, err
	}
	tpl := template(id)
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.DNSNames = []string{id}
	cert, _, err := create(tpl, pair.Leaf, pub, pair.PrivateKey.(ed25519.PrivateKey), nil)
	return cert, err
}

// Pin identifies a public key.
func Pin(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// PeerPin checks that the certificate comes from the cluster's authority and
// returns the node ID and pin it proves.
func PeerPin(cs tls.ConnectionState, ca *x509.CertPool) (id, pin string, err error) {
	if len(cs.PeerCertificates) == 0 {
		return "", "", errors.New("no certificate")
	}
	leaf := cs.PeerCertificates[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return "", "", err
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || leaf.IsCA {
		return "", "", errors.New("not a node certificate")
	}
	return leaf.Subject.CommonName, Pin(pub), nil
}

func fingerprint(caCertPEM []byte) ([]byte, error) {
	b, _ := pem.Decode(caCertPEM)
	if b == nil {
		return nil, errors.New("invalid authority certificate")
	}
	sum := sha256.Sum256(b.Bytes)
	return sum[:], nil
}

const tokenPrefix = "join-"

// NewToken returns a token to hand out and the hash to store. The token also
// carries the authority's fingerprint, so that a new node can recognize the
// real cluster.
func NewToken(caCertPEM []byte) (token, hash string, err error) {
	fp, err := fingerprint(caCertPEM)
	if err != nil {
		return "", "", err
	}
	secret := make([]byte, 24)
	rand.Read(secret)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(append(secret, fp...)), hashSecret(secret), nil
}

func hashSecret(secret []byte) string {
	sum := sha256.Sum256(secret)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Token is a parsed join token.
type Token struct{ secret, fingerprint []byte }

func ParseToken(s string) (Token, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	b, err := base64.RawURLEncoding.DecodeString(body)
	if !ok || err != nil || len(b) != 24+sha256.Size {
		return Token{}, errors.New("this is not a complete join token")
	}
	return Token{b[:24], b[24:]}, nil
}

// Secret is what the new node sends. It is useless without the cluster's log.
func (t Token) Secret() string { return base64.RawURLEncoding.EncodeToString(t.secret) }

// HashSecret turns a received secret into the stored form.
func HashSecret(s string) string {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return hashSecret(b)
}

// VerifyServer accepts only a server certified by the authority in the token.
func (t Token) VerifyServer(cs tls.ConnectionState) error {
	for _, c := range cs.PeerCertificates[min(1, len(cs.PeerCertificates)):] {
		if sum := sha256.Sum256(c.Raw); bytes.Equal(sum[:], t.fingerprint) {
			pool := x509.NewCertPool()
			pool.AddCert(c)
			_, _, err := PeerPin(cs, pool)
			return err
		}
	}
	return errors.New("this server does not belong to the cluster the token is for")
}

// Seal encrypts data for storage with the cluster's key.
func Seal(key, data []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return g.Seal(nil, nil, data, nil), nil
}

func Unseal(key, data []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nil, data, nil)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}
