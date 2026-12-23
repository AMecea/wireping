// Command pages helps test/lab/pages.sh to show the dashboard with example
// data. It plays the example sites, writes a year of history, and makes a
// dashboard reachable from outside its container, which WirePing itself refuses.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"wireping/internal/store/storetest"
)

const day = 24 * time.Hour

type site struct {
	id, host string
	usual    time.Duration
	left     time.Duration // of its certificate
	fails    float64       // in the generated history
}

// The checks in pages.sh have the same names.
var sites = []site{
	{"checkout", "shop.example.com", 184 * time.Millisecond, 62 * day, 0},
	{"public-api", "api.example.com", 96 * time.Millisecond, 41 * day, .002},
	{"customer-portal", "portal.example.com", 231 * time.Millisecond, 9*day + time.Hour, 0},
	{"mail-relay", "mail.example.com", 48 * time.Millisecond, 77 * day, 0},
	{"search", "search.example.com", 320 * time.Millisecond, 62 * day, .0005},
	{"image-server", "images.example.com", 35 * time.Millisecond, 62 * day, 0},
	{"intranet-wiki", "wiki.example.com", 410 * time.Millisecond, 150 * day, 0},
	{"router", "router.example.com", 12 * time.Millisecond, 0, .001},
	{"warehouse", "warehouse.example.net", 140 * time.Millisecond, 30 * day, .01},
}

func main() {
	switch os.Args[1] {
	case "sites":
		serve(os.Args[2])
	case "fill":
		fill(os.Args[2], os.Args[3])
	case "forward":
		forward()
	}
}

// fill writes the history of a node. The nodes are in different places, so
// their response times differ.
func fill(dir, node string) {
	now := time.Now().Truncate(time.Minute) // so that nodes see the same certificates
	far := map[string]float64{"frankfurt": 1, "virginia": 1.7, "singapore": 2.6}[node]
	var acme, load []storetest.Check
	for _, s := range sites {
		c := storetest.Check{ID: s.id, Interval: 30 * time.Second, Usual: time.Duration(float64(s.usual) * far), Fails: s.fails, Plain: s.left == 0}
		if s.left > 0 {
			c.Cert = now.Add(s.left)
		}
		if s.id == "customer-portal" {
			c.Slow = now.Add(-9 * time.Hour)
		}
		acme = append(acme, c)
	}
	for i := range 41 {
		load = append(load, storetest.Check{ID: fmt.Sprintf("store-%d", i+1), Interval: 30 * time.Second, Usual: time.Duration(80+i*7) * time.Millisecond, Cert: now.Add(time.Duration(40+i) * day)})
	}
	for org, checks := range map[string][]storetest.Check{"acme": acme, "globex": load} {
		if err := storetest.Fill(dir, org, checks, now); err != nil {
			log.Fatal(err)
		}
	}
}

func serve(ca string) {
	root, rootKey := certificate(nil, nil, "Example CA", 365*day)
	byHost := map[string]*tls.Certificate{}
	for _, s := range sites {
		c, key := certificate(root, rootKey, s.host, s.left)
		byHost[s.host] = &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}
	}
	for _, name := range []string{"hooks.slack.com", "events.pagerduty.com", "api.telegram.org"} {
		c, key := certificate(root, rootKey, name, 90*day)
		byHost[name] = &tls.Certificate{Certificate: [][]byte{c.Raw}, PrivateKey: key}
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o644); err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	down := map[string]bool{}
	wait := func(host, from string) {
		for _, s := range sites {
			if s.host == host {
				far := map[string]float64{"12": 1.7, "13": 2.6}[from[strings.LastIndex(from, ".")+1:]]
				time.Sleep(time.Duration(float64(s.usual) * max(far, 1) * .8 * math.Exp(mrand.NormFloat64()*.15)))
			}
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")
		from, _, _ := net.SplitHostPort(r.RemoteAddr)
		mu.Lock()
		defer mu.Unlock()
		if name := r.URL.Query().Get("down"); r.URL.Path == "/lab" {
			clear(down)
			down[name] = true
			return
		}
		off := down[host]
		mu.Unlock()
		wait(host, from)
		mu.Lock()
		if off {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		io.WriteString(w, `{"status": "ok"}`)
	})
	config := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := byHost[h.ServerName]; c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("no certificate for %q", h.ServerName)
	}}
	go http.ListenAndServe(":80", handler)
	go func() { // the mail server
		l, err := tls.Listen("tcp", ":465", config)
		if err != nil {
			log.Fatal(err)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func() { c.(*tls.Conn).Handshake(); time.Sleep(time.Second); c.Close() }()
		}
	}()
	log.Fatal((&http.Server{Addr: ":443", Handler: handler, TLSConfig: config, ErrorLog: log.New(io.Discard, "", 0)}).ListenAndServeTLS("", ""))
}

func certificate(ca *x509.Certificate, caKey *ecdsa.PrivateKey, name string, life time.Duration) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(mrand.Int64()), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(max(life, time.Hour))}
	if ca == nil {
		c.IsCA, c.DNSNames, c.KeyUsage = true, nil, x509.KeyUsageCertSign
		ca, caKey = c, key
	}
	der, err := x509.CreateCertificate(rand.Reader, c, ca, key.Public(), caKey)
	if err != nil {
		log.Fatal(err)
	}
	if c, err = x509.ParseCertificate(der); err != nil {
		log.Fatal(err)
	}
	return c, key
}

func forward() {
	l, err := net.Listen("tcp", ":9000")
	if err != nil {
		log.Fatal(err)
	}
	for {
		in, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer in.Close()
			out, err := net.Dial("tcp", "127.0.0.1:8080")
			if err != nil {
				return
			}
			go func() { io.Copy(out, in); out.Close() }()
			io.Copy(in, out)
		}()
	}
}
