//go:build conformance

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	acmetest "github.com/cert-manager/cert-manager/test/acme"
	"github.com/miekg/dns"
)

func startMockDNSServer(t *testing.T, mockAPI *mockWebsupportAPI, zone string) string {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind UDP port for mock DNS server: %v", err)
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		defer func() {
			_ = w.WriteMsg(m)
		}()

		if len(r.Question) == 0 {
			return
		}
		q := r.Question[0]
		trimmedZone := strings.TrimSuffix(zone, ".")

		switch q.Qtype {
		case dns.TypeSOA:
			soaRR, err := dns.NewRR(fmt.Sprintf("%s 60 IN SOA ns1.%s admin.%s 1 28800 7200 2419200 60", zone, zone, zone))
			if err == nil {
				m.Answer = append(m.Answer, soaRR)
			}
		case dns.TypeTXT:
			for _, rec := range mockAPI.getRecords(trimmedZone) {
				if rec.Type != "TXT" {
					continue
				}
				fqdn := rec.Name + "." + zone
				if rec.Name == "" {
					fqdn = zone
				}
				if strings.EqualFold(fqdn, q.Name) {
					m.Answer = append(m.Answer, &dns.TXT{
						Hdr: dns.RR_Header{
							Name:   q.Name,
							Rrtype: dns.TypeTXT,
							Class:  dns.ClassINET,
							Ttl:    uint32(rec.Ttl),
						},
						Txt: []string{rec.Content},
					})
				}
			}
		}
	})

	ready := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           handler,
		NotifyStartedFunc: func() { close(ready) },
	}

	go func() {
		_ = srv.ActivateAndServe()
	}()
	<-ready

	t.Cleanup(func() {
		_ = srv.Shutdown()
	})

	return pc.LocalAddr().String()
}

func TestRunsSuite(t *testing.T) {
	if zone := os.Getenv("TEST_ZONE_NAME"); zone != "" {
		fixture := acmetest.NewFixture(&webSupportDNSProviderSolver{},
			acmetest.SetResolvedZone(zone),
			acmetest.SetAllowAmbientCredentials(false),
			acmetest.SetManifestPath("testdata/websupport-solver"),
		)
		fixture.RunBasic(t)
		fixture.RunExtended(t)
		return
	}

	const (
		testZone  = "example.com."
		apiKey    = "conformance-api-key"
		apiSecret = "conformance-api-secret"
	)

	mockAPI := newMockWebsupportAPI(t, apiKey, apiSecret)
	dnsAddr := startMockDNSServer(t, mockAPI, testZone)

	manifestDir := t.TempDir()
	secretYAML := fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: websupport-secret
type: Opaque
stringData:
  ApiKey: %q
  ApiSecret: %q
`, apiKey, apiSecret)
	if err := os.WriteFile(filepath.Join(manifestDir, "secret.yaml"), []byte(secretYAML), 0600); err != nil {
		t.Fatalf("failed to write test secret manifest: %v", err)
	}
	configJSON := `{"apiKeySecretRef":{"name":"websupport-secret"}}`
	if err := os.WriteFile(filepath.Join(manifestDir, "config.json"), []byte(configJSON), 0600); err != nil {
		t.Fatalf("failed to write test config.json: %v", err)
	}

	solver := &webSupportDNSProviderSolver{
		apiBaseURL: mockAPI.baseURL(),
	}

	fixture := acmetest.NewFixture(solver,
		acmetest.SetResolvedZone(testZone),
		acmetest.SetManifestPath(manifestDir),
		acmetest.SetDNSServer(dnsAddr),
		acmetest.SetUseAuthoritative(false),
		acmetest.SetAllowAmbientCredentials(false),
		acmetest.SetStrict(true),
		acmetest.SetPollInterval(100*time.Millisecond),
		acmetest.SetPropagationLimit(10*time.Second),
	)
	fixture.RunBasic(t)
	fixture.RunExtended(t)
}
