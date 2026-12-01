package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/bratislava/cert-manager-webhook-websupport/websupport"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
)

// mockWebsupportAPI simulates the Websupport REST v1 DNS records API in memory
// and verifies HMAC-SHA1 Basic Auth on every request.
type mockWebsupportAPI struct {
	mu        sync.Mutex
	apiKey    string
	apiSecret string
	nextID    int
	records   map[string][]websupport.DnsRecord // zone -> records
	server    *httptest.Server
}

func newMockWebsupportAPI(t *testing.T, apiKey, apiSecret string) *mockWebsupportAPI {
	t.Helper()
	m := &mockWebsupportAPI{
		apiKey:    apiKey,
		apiSecret: apiSecret,
		nextID:    1,
		records:   make(map[string][]websupport.DnsRecord),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockWebsupportAPI) baseURL() string {
	return m.server.URL + "/v1/user/self/zone/"
}

func (m *mockWebsupportAPI) getRecords(zone string) []websupport.DnsRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]websupport.DnsRecord, len(m.records[zone]))
	copy(out, m.records[zone])
	return out
}

func (m *mockWebsupportAPI) verifyAuth(r *http.Request) bool {
	user, pass, ok := r.BasicAuth()
	if !ok || user != m.apiKey {
		return false
	}
	dateHeader := r.Header.Get("Date")
	ts, err := time.Parse(time.RFC3339, dateHeader)
	if err != nil {
		return false
	}
	h := hmac.New(sha1.New, []byte(m.apiSecret))
	h.Write([]byte(fmt.Sprintf("%s %s %d", r.Method, r.URL.Path, ts.Unix())))
	want := fmt.Sprintf("%x", h.Sum(nil))
	return hmac.Equal([]byte(pass), []byte(want))
}

func (m *mockWebsupportAPI) handle(w http.ResponseWriter, r *http.Request) {
	if !m.verifyAuth(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(websupport.WebsupportError{
			Errors: websupport.HttpErrorContent{Content: []string{"Unauthorized"}},
		})
		return
	}

	const prefix = "/v1/user/self/zone/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if len(parts) < 2 || parts[1] != "record" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	zone := parts[0]

	m.mu.Lock()
	defer m.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && len(parts) == 2:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(websupport.Domains{Items: m.records[zone]})

	case r.Method == http.MethodPost && len(parts) == 2:
		var rec websupport.DnsRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rec.Id = m.nextID
		m.nextID++
		m.records[zone] = append(m.records[zone], rec)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rec)

	case r.Method == http.MethodDelete && len(parts) == 3:
		id, err := strconv.Atoi(parts[2])
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		recs := m.records[zone]
		for i, rec := range recs {
			if rec.Id == id {
				m.records[zone] = append(recs[:i], recs[i+1:]...)
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestSolverName(t *testing.T) {
	solver := &webSupportDNSProviderSolver{}
	if got := solver.Name(); got != "websupport-solver" {
		t.Errorf("Name() = %q, want %q", got, "websupport-solver")
	}
}

func TestSplitDomain(t *testing.T) {
	tests := []struct {
		domain   string
		wantBase string
		wantSub  string
	}{
		{
			domain:   "_acme-challenge.example.com.",
			wantBase: "example.com",
			wantSub:  "_acme-challenge",
		},
		{
			domain:   "_acme-challenge.sub.example.com.",
			wantBase: "example.com",
			wantSub:  "_acme-challenge.sub",
		},
		{
			domain:   "_acme-challenge.a.b.example.sk.",
			wantBase: "example.sk",
			wantSub:  "_acme-challenge.a.b",
		},
		{
			domain:   "example.com.",
			wantBase: "example.com",
			wantSub:  "",
		},
		{
			domain:   "_acme-challenge.example.com",
			wantBase: "example.com",
			wantSub:  "_acme-challenge",
		},
		{
			domain:   "localhost.",
			wantBase: "localhost",
			wantSub:  "",
		},
		{
			domain:   "",
			wantBase: "",
			wantSub:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.domain, func(t *testing.T) {
			gotBase, gotSub := splitDomain(tc.domain)
			if gotBase != tc.wantBase || gotSub != tc.wantSub {
				t.Errorf("splitDomain(%q) = (%q, %q), want (%q, %q)",
					tc.domain, gotBase, gotSub, tc.wantBase, tc.wantSub)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	t.Run("nil config returns empty config", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{}
		cfg, err := solver.loadConfig(&v1alpha1.ChallengeRequest{})
		if err != nil {
			t.Fatalf("loadConfig returned unexpected error: %v", err)
		}
		if cfg.ApiKey != "" || cfg.ApiSecret != "" {
			t.Errorf("expected empty credentials, got %+v", cfg)
		}
	})

	t.Run("invalid JSON returns error", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{}
		_, err := solver.loadConfig(&v1alpha1.ChallengeRequest{
			Config: &apiextensionsv1.JSON{Raw: []byte(`{invalid}`)},
		})
		if err == nil {
			t.Fatal("expected JSON unmarshal error, got nil")
		}
	})

	t.Run("inline credentials work without k8s secret", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{}
		cfg, err := solver.loadConfig(&v1alpha1.ChallengeRequest{
			Config: &apiextensionsv1.JSON{
				Raw: []byte(`{"ApiKey":"inline-key","ApiSecret":"inline-secret"}`),
			},
		})
		if err != nil {
			t.Fatalf("loadConfig returned unexpected error: %v", err)
		}
		if cfg.ApiKey != "inline-key" || cfg.ApiSecret != "inline-secret" {
			t.Errorf("got credentials (%q, %q), want (inline-key, inline-secret)", cfg.ApiKey, cfg.ApiSecret)
		}
	})

	t.Run("loads credentials from Kubernetes secret", func(t *testing.T) {
		k8sClient := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "websupport-secret",
				Namespace: "cert-manager",
			},
			Data: map[string][]byte{
				"ApiKey":    []byte("secret-api-key"),
				"ApiSecret": []byte("secret-api-secret"),
			},
		})
		solver := &webSupportDNSProviderSolver{client: k8sClient}

		cfg, err := solver.loadConfig(&v1alpha1.ChallengeRequest{
			ResourceNamespace: "cert-manager",
			Config: &apiextensionsv1.JSON{
				Raw: []byte(`{"apiKeySecretRef":{"name":"websupport-secret"}}`),
			},
		})
		if err != nil {
			t.Fatalf("loadConfig returned unexpected error: %v", err)
		}
		if cfg.ApiKey != "secret-api-key" || cfg.ApiSecret != "secret-api-secret" {
			t.Errorf("got credentials (%q, %q), want (secret-api-key, secret-api-secret)", cfg.ApiKey, cfg.ApiSecret)
		}
	})

	t.Run("missing Kubernetes secret returns error", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{client: fake.NewSimpleClientset()}
		_, err := solver.loadConfig(&v1alpha1.ChallengeRequest{
			ResourceNamespace: "cert-manager",
			Config: &apiextensionsv1.JSON{
				Raw: []byte(`{"apiKeySecretRef":{"name":"does-not-exist"}}`),
			},
		})
		if err == nil {
			t.Fatal("expected error for missing secret, got nil")
		}
	})

	t.Run("nil Kubernetes client with secret ref returns error without panic", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{}
		_, err := solver.loadConfig(&v1alpha1.ChallengeRequest{
			ResourceNamespace: "cert-manager",
			Config: &apiextensionsv1.JSON{
				Raw: []byte(`{"apiKeySecretRef":{"name":"websupport-secret"}}`),
			},
		})
		if err == nil {
			t.Fatal("expected error when kubernetes client is nil, got nil")
		}
	})
}

func TestSolverPresentAndCleanUp(t *testing.T) {
	const (
		apiKey    = "test-key"
		apiSecret = "test-secret"
	)

	mockAPI := newMockWebsupportAPI(t, apiKey, apiSecret)
	k8sClient := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "websupport-secret",
			Namespace: "cert-manager",
		},
		Data: map[string][]byte{
			"ApiKey":    []byte(apiKey),
			"ApiSecret": []byte(apiSecret),
		},
	})

	solver := &webSupportDNSProviderSolver{
		client:     k8sClient,
		apiBaseURL: mockAPI.baseURL(),
	}

	rawCfg := &apiextensionsv1.JSON{
		Raw: []byte(`{"apiKeySecretRef":{"name":"websupport-secret"}}`),
	}

	ch1 := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "cert-manager",
		ResolvedZone:      "example.com.",
		ResolvedFQDN:      "_acme-challenge.example.com.",
		Key:               "first-challenge-key",
		Config:            rawCfg,
	}
	ch2 := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "cert-manager",
		ResolvedZone:      "example.com.",
		ResolvedFQDN:      "_acme-challenge.example.com.",
		Key:               "second-challenge-key",
		Config:            rawCfg,
	}

	if err := solver.Present(ch1); err != nil {
		t.Fatalf("Present(ch1) returned unexpected error: %v", err)
	}
	if err := solver.Present(ch2); err != nil {
		t.Fatalf("Present(ch2) returned unexpected error: %v", err)
	}

	recs := mockAPI.getRecords("example.com")
	if len(recs) != 2 {
		t.Fatalf("expected 2 TXT records after Present, got %d: %+v", len(recs), recs)
	}
	if recs[0].Type != "TXT" || recs[0].Name != "_acme-challenge" || recs[0].Content != "first-challenge-key" || recs[0].Ttl != 600 {
		t.Errorf("unexpected first record: %+v", recs[0])
	}
	if recs[1].Type != "TXT" || recs[1].Name != "_acme-challenge" || recs[1].Content != "second-challenge-key" || recs[1].Ttl != 600 {
		t.Errorf("unexpected second record: %+v", recs[1])
	}

	// CleanUp of ch2 must delete ONLY ch2 and keep ch1 intact.
	if err := solver.CleanUp(ch2); err != nil {
		t.Fatalf("CleanUp(ch2) returned unexpected error: %v", err)
	}
	recs = mockAPI.getRecords("example.com")
	if len(recs) != 1 || recs[0].Content != "first-challenge-key" {
		t.Fatalf("expected only ch1 to remain after CleanUp(ch2), got %+v", recs)
	}

	if err := solver.CleanUp(ch1); err != nil {
		t.Fatalf("CleanUp(ch1) returned unexpected error: %v", err)
	}
	if recs := mockAPI.getRecords("example.com"); len(recs) != 0 {
		t.Fatalf("expected 0 records after CleanUp(ch1), got %+v", recs)
	}
}

func TestSolverPresentAndCleanUp_Subdomain(t *testing.T) {
	mockAPI := newMockWebsupportAPI(t, "k", "s")
	solver := &webSupportDNSProviderSolver{apiBaseURL: mockAPI.baseURL()}

	ch := &v1alpha1.ChallengeRequest{
		ResolvedZone: "example.sk.",
		ResolvedFQDN: "_acme-challenge.app.example.sk.",
		Key:          "sub-key",
		Config:       &apiextensionsv1.JSON{Raw: []byte(`{"ApiKey":"k","ApiSecret":"s"}`)},
	}

	if err := solver.Present(ch); err != nil {
		t.Fatalf("Present returned unexpected error: %v", err)
	}

	recs := mockAPI.getRecords("example.sk")
	if len(recs) != 1 || recs[0].Name != "_acme-challenge.app" || recs[0].Content != "sub-key" {
		t.Fatalf("unexpected records for subdomain: %+v", recs)
	}

	if err := solver.CleanUp(ch); err != nil {
		t.Fatalf("CleanUp returned unexpected error: %v", err)
	}
	if recs := mockAPI.getRecords("example.sk"); len(recs) != 0 {
		t.Fatalf("expected 0 records after CleanUp, got %+v", recs)
	}
}

func TestSolverPresent_ReturnsWebsupportErrorWithoutPanic(t *testing.T) {
	mockAPI := newMockWebsupportAPI(t, "expected-key", "expected-secret")
	solver := &webSupportDNSProviderSolver{apiBaseURL: mockAPI.baseURL()}

	ch := &v1alpha1.ChallengeRequest{
		ResolvedZone: "example.com.",
		ResolvedFQDN: "_acme-challenge.example.com.",
		Key:          "token",
		Config:       &apiextensionsv1.JSON{Raw: []byte(`{"ApiKey":"wrong-key","ApiSecret":"wrong-secret"}`)},
	}

	err := solver.Present(ch)
	if err == nil {
		t.Fatal("expected error on unauthorized Websupport API response, got nil")
	}
	var wsErr *websupport.WebsupportError
	if !errors.As(err, &wsErr) {
		t.Fatalf("expected *websupport.WebsupportError, got %T (%v)", err, err)
	}
}

func TestSolverCleanUp_Errors(t *testing.T) {
	t.Run("missing record returns error", func(t *testing.T) {
		mockAPI := newMockWebsupportAPI(t, "k", "s")
		solver := &webSupportDNSProviderSolver{apiBaseURL: mockAPI.baseURL()}

		err := solver.CleanUp(&v1alpha1.ChallengeRequest{
			ResolvedZone: "example.com.",
			ResolvedFQDN: "_acme-challenge.example.com.",
			Key:          "non-existent-key",
			Config:       &apiextensionsv1.JSON{Raw: []byte(`{"ApiKey":"k","ApiSecret":"s"}`)},
		})
		if err == nil {
			t.Fatal("expected error when cleaning up missing record, got nil")
		}
	})

	t.Run("config error aborts CleanUp", func(t *testing.T) {
		solver := &webSupportDNSProviderSolver{client: fake.NewSimpleClientset()}
		err := solver.CleanUp(&v1alpha1.ChallengeRequest{
			ResourceNamespace: "cert-manager",
			ResolvedFQDN:      "_acme-challenge.example.com.",
			Key:               "tok",
			Config:            &apiextensionsv1.JSON{Raw: []byte(`{"apiKeySecretRef":{"name":"missing"}}`)},
		})
		if err == nil {
			t.Fatal("expected error when secret is missing, got nil")
		}
	})
}
