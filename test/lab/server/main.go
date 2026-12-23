// Command server plays the outside world in the Linux tests: Slack, PagerDuty,
// Telegram and a site to check. It logs what it receives.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

func main() {
	var down atomic.Bool
	go http.ListenAndServe(":80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/set-down":
			down.Store(true)
		case r.URL.Path == "/set-up":
			down.Store(false)
		case down.Load():
			w.WriteHeader(500)
		}
	}))
	server := &http.Server{Addr: ":443", TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate(os.Args[1])}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var m struct {
				Text   string
				Action string `json:"event_action"`
				Dedup  string `json:"dedup_key"`
			}
			json.Unmarshal(b, &m)
			fmt.Println("GOT", r.Host, strings.ReplaceAll(m.Text, "\n", " "), m.Action, m.Dedup)
		})}
	log.Fatal(server.ListenAndServeTLS("", ""))
}

// certificate makes one for these services and saves it where the nodes trust it.
func certificate(file string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"hooks.slack.com", "events.pagerduty.com", "api.telegram.org"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
