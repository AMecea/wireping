package probe

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CertInfo describes the certificate a target presented.
type CertInfo struct {
	Fingerprint string
	Issuer      string
	NotAfter    time.Time
}

// CertError means the target answered but its certificate is not valid.
type CertError struct{ Problems []string }

func (e *CertError) Error() string { return "certificate " + strings.Join(e.Problems, "; ") }

// inspect reads the certificate and reports every problem with it, not just the first.
func inspect(cs tls.ConnectionState, name string, roots *x509.CertPool, now time.Time) (*CertInfo, error) {
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	info := &CertInfo{hex.EncodeToString(sum[:16]), leaf.Issuer.CommonName, leaf.NotAfter}
	if info.Issuer == "" {
		info.Issuer = strings.Join(leaf.Issuer.Organization, " ")
	}

	var problems []string
	at := now
	if now.After(leaf.NotAfter) {
		problems = append(problems, "expired on "+leaf.NotAfter.UTC().Format("2 January 2006"))
		at = leaf.NotAfter.Add(-time.Second) // still find out whether the chain is otherwise good
	} else if now.Before(leaf.NotBefore) {
		problems = append(problems, "is not valid until "+leaf.NotBefore.UTC().Format("2 January 2006"))
		at = leaf.NotBefore.Add(time.Second)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		problems = append(problems, fmt.Sprintf("is for %s, not %s", certNames(leaf), name))
	}
	pool := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: at})
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			problems = append(problems, "is not signed by a trusted authority")
		} else {
			problems = append(problems, "is not trusted: "+strings.TrimPrefix(err.Error(), "x509: "))
		}
	}
	if len(problems) > 0 {
		return info, &CertError{problems}
	}
	info.NotAfter = chainExpiry(chains)
	return info, nil
}

// chainExpiry is when the longest-lived chain stops working. An intermediate
// can expire before the certificate it signed.
func chainExpiry(chains [][]*x509.Certificate) (best time.Time) {
	for _, chain := range chains {
		end := chain[0].NotAfter
		for _, c := range chain[1:max(1, len(chain)-1)] { // the root's own expiry does not matter
			if c.NotAfter.Before(end) {
				end = c.NotAfter
			}
		}
		if end.After(best) {
			best = end
		}
	}
	return best
}

func certNames(c *x509.Certificate) string {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	switch {
	case len(names) == 0:
		return "no name"
	case len(names) > 3:
		return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
	}
	return strings.Join(names, ", ")
}
