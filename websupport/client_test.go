package websupport

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func expectedHMAC(method, path, secret string, ts int64) string {
	h := hmac.New(sha1.New, []byte(secret))
	h.Write([]byte(fmt.Sprintf("%s %s %d", method, path, ts)))
	return fmt.Sprintf("%x", h.Sum(nil))
}

func TestWebsupportErrorError(t *testing.T) {
	tests := []struct {
		name string
		err  *WebsupportError
		want string
	}{
		{
			name: "returns first content message when present",
			err: &WebsupportError{
				Status: "400 Bad Request",
				Errors: HttpErrorContent{Content: []string{"record already exists", "extra"}},
			},
			want: "record already exists",
		},
		{
			name: "falls back to status when errors content is empty",
			err: &WebsupportError{
				Status: "401 Unauthorized",
			},
			want: "websupport API error: 401 Unauthorized",
		},
		{
			name: "falls back to generic message when empty",
			err:  &WebsupportError{},
			want: "websupport API error",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSecretSignature(t *testing.T) {
	fixedTime := time.Date(2026, 6, 15, 12, 30, 45, 0, time.UTC)

	tests := []struct {
		name    string
		method  string
		fullUrl string
		secret  string
		path    string
	}{
		{
			name:    "GET records endpoint",
			method:  http.MethodGet,
			fullUrl: "https://rest.websupport.sk/v1/user/self/zone/example.com/record",
			secret:  "super-secret",
			path:    "/v1/user/self/zone/example.com/record",
		},
		{
			name:    "POST with query parameters signs path only",
			method:  http.MethodPost,
			fullUrl: "https://rest.websupport.sk/v1/user/self/zone/example.com/record?foo=bar",
			secret:  "another-secret",
			path:    "/v1/user/self/zone/example.com/record",
		},
		{
			name:    "DELETE specific record id",
			method:  http.MethodDelete,
			fullUrl: "http://127.0.0.1:8080/v1/user/self/zone/example.com/record/42",
			secret:  "delete-secret",
			path:    "/v1/user/self/zone/example.com/record/42",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := secretSignature(tc.method, tc.fullUrl, tc.secret, fixedTime)
			if err != nil {
				t.Fatalf("secretSignature returned unexpected error: %v", err)
			}
			want := expectedHMAC(tc.method, tc.path, tc.secret, fixedTime.Unix())
			if got != want {
				t.Errorf("secretSignature() = %q, want %q", got, want)
			}
		})
	}

	t.Run("invalid URL returns error", func(t *testing.T) {
		if _, err := secretSignature(http.MethodGet, "://bad-url", "secret", fixedTime); err == nil {
			t.Fatal("expected error for invalid URL, got nil")
		}
	})
}

func TestClientBaseUrl(t *testing.T) {
	tests := []struct {
		name   string
		config *Config
		want   string
	}{
		{
			name:   "nil config uses default base URL",
			config: nil,
			want:   "https://rest.websupport.sk/v1/user/self/zone/",
		},
		{
			name:   "empty BaseUrl uses default base URL",
			config: &Config{ApiKey: "k", ApiSecret: "s"},
			want:   "https://rest.websupport.sk/v1/user/self/zone/",
		},
		{
			name:   "custom BaseUrl without trailing slash gets normalized",
			config: &Config{BaseUrl: "http://127.0.0.1:9999/v1/user/self/zone"},
			want:   "http://127.0.0.1:9999/v1/user/self/zone/",
		},
		{
			name:   "custom BaseUrl with trailing slash keeps single slash",
			config: &Config{BaseUrl: "http://127.0.0.1:9999/v1/user/self/zone///"},
			want:   "http://127.0.0.1:9999/v1/user/self/zone/",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(tc.config)
			if got := c.BaseUrl(); got != tc.want {
				t.Errorf("BaseUrl() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClientNewRequest(t *testing.T) {
	fixedTime := time.Date(2026, 6, 15, 12, 30, 45, 0, time.UTC)
	c := NewClient(&Config{
		ApiKey:    "my-api-key",
		ApiSecret: "my-api-secret",
	})
	c.now = func() time.Time { return fixedTime }

	payload := []byte(`{"type":"TXT","name":"_acme-challenge","content":"tok","ttl":600}`)
	reqURL := "https://rest.websupport.sk/v1/user/self/zone/example.com/record"

	req, err := c.NewRequest(http.MethodPost, reqURL, payload)
	if err != nil {
		t.Fatalf("NewRequest returned unexpected error: %v", err)
	}

	if req.Method != http.MethodPost {
		t.Errorf("Method = %q, want %q", req.Method, http.MethodPost)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := req.Header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q, want application/json", got)
	}
	if got := req.Header.Get("Date"); got != fixedTime.Format(time.RFC3339) {
		t.Errorf("Date = %q, want %q", got, fixedTime.Format(time.RFC3339))
	}

	user, pass, ok := req.BasicAuth()
	if !ok {
		t.Fatal("expected HTTP Basic Auth header to be set")
	}
	if user != "my-api-key" {
		t.Errorf("BasicAuth user = %q, want %q", user, "my-api-key")
	}
	wantSig := expectedHMAC(http.MethodPost, "/v1/user/self/zone/example.com/record", "my-api-secret", fixedTime.Unix())
	if pass != wantSig {
		t.Errorf("BasicAuth signature = %q, want %q", pass, wantSig)
	}

	bodyBytes, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("failed reading request body: %v", err)
	}
	if string(bodyBytes) != string(payload) {
		t.Errorf("Body = %q, want %q", string(bodyBytes), string(payload))
	}

	t.Run("GET with nil data produces nil body", func(t *testing.T) {
		getReq, err := c.NewRequest(http.MethodGet, reqURL, nil)
		if err != nil {
			t.Fatalf("NewRequest returned unexpected error: %v", err)
		}
		if getReq.Body != nil {
			t.Errorf("expected nil Body for GET with nil data, got %T", getReq.Body)
		}
	})

	t.Run("invalid URL returns error", func(t *testing.T) {
		if _, err := c.NewRequest(http.MethodGet, "://invalid", nil); err == nil {
			t.Fatal("expected error for invalid URL, got nil")
		}
	})
}

func TestClientRequest_NetworkErrorDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	c := NewClient(&Config{
		ApiKey:    "key",
		ApiSecret: "secret",
		BaseUrl:   closedURL,
	})

	resp, err := c.Request(http.MethodGet, closedURL+"/example.com/record", nil)
	if err == nil {
		if resp != nil {
			resp.Body.Close()
		}
		t.Fatal("expected network error from closed server, got nil")
	}
	if resp != nil {
		t.Errorf("expected nil response on network error, got %v", resp)
	}
}

func TestClientRequest_HTTPErrors(t *testing.T) {
	t.Run("JSON validation error populates WebsupportError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(WebsupportError{
				Errors: HttpErrorContent{Content: []string{"Duplicate TXT record"}},
			})
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		resp, err := c.Request(http.MethodPost, srv.URL+"/example.com/record", []byte(`{}`))
		if resp != nil {
			resp.Body.Close()
			t.Fatalf("expected nil response on 400, got %v", resp)
		}
		var wsErr *WebsupportError
		if !errors.As(err, &wsErr) {
			t.Fatalf("expected *WebsupportError, got %T (%v)", err, err)
		}
		if wsErr.Error() != "Duplicate TXT record" {
			t.Errorf("Error() = %q, want %q", wsErr.Error(), "Duplicate TXT record")
		}
		if !strings.HasPrefix(wsErr.Status, "400") {
			t.Errorf("Status = %q, want prefix 400", wsErr.Status)
		}
	})

	t.Run("non-JSON 401 error does not panic when formatted", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		_, err := c.Request(http.MethodGet, srv.URL+"/example.com/record", nil)
		var wsErr *WebsupportError
		if !errors.As(err, &wsErr) {
			t.Fatalf("expected *WebsupportError, got %T (%v)", err, err)
		}
		if !strings.Contains(wsErr.Error(), "401") {
			t.Errorf("Error() = %q, expected it to contain 401", wsErr.Error())
		}
	})
}

func TestClientGetDNSRecords(t *testing.T) {
	t.Run("returns parsed records", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("Method = %q, want GET", r.Method)
			}
			if r.URL.Path != "/v1/user/self/zone/example.com/record" {
				t.Errorf("Path = %q, want /v1/user/self/zone/example.com/record", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(Domains{
				Items: []DnsRecord{
					{Id: 1, Type: "A", Name: "@", Content: "192.0.2.1", Ttl: 600},
					{Id: 2, Type: "TXT", Name: "_acme-challenge", Content: "token-1", Ttl: 600},
				},
			})
		}))
		defer srv.Close()

		c := NewClient(&Config{
			ApiKey:    "key",
			ApiSecret: "secret",
			BaseUrl:   srv.URL + "/v1/user/self/zone",
		})
		domains, err := c.GetDNSRecords("example.com")
		if err != nil {
			t.Fatalf("GetDNSRecords returned unexpected error: %v", err)
		}
		if len(domains.Items) != 2 {
			t.Fatalf("len(Items) = %d, want 2", len(domains.Items))
		}
		if domains.Items[1].Id != 2 || domains.Items[1].Content != "token-1" {
			t.Errorf("unexpected second record: %+v", domains.Items[1])
		}
	})

	t.Run("invalid JSON returns decode error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("{not-json"))
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		if _, err := c.GetDNSRecords("example.com"); err == nil {
			t.Fatal("expected JSON decode error, got nil")
		}
	})

	t.Run("server error propagates", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		if _, err := c.GetDNSRecords("example.com"); err == nil {
			t.Fatal("expected error for 500 response, got nil")
		}
	})
}

func TestClientFindDNSRecord(t *testing.T) {
	items := []DnsRecord{
		{Id: 10, Type: "TXT", Name: "_acme-challenge", Content: "key-one", Ttl: 600},
		{Id: 11, Type: "TXT", Name: "_acme-challenge", Content: "key-two", Ttl: 600},
		{Id: 12, Type: "TXT", Name: "_acme-challenge", Content: "key-two", Ttl: 300},
		{Id: 13, Type: "A", Name: "_acme-challenge", Content: "192.0.2.1", Ttl: 600},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Domains{Items: items})
	}))
	defer srv.Close()

	c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})

	tests := []struct {
		name    string
		query   *DnsRecord
		wantID  int
		wantErr bool
	}{
		{
			name:   "matches specific content among multiple TXT records with same name",
			query:  &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "key-two", Ttl: 600},
			wantID: 11,
		},
		{
			name:   "matches by TTL when content and name are identical",
			query:  &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "key-two", Ttl: 300},
			wantID: 12,
		},
		{
			name:   "matches by Id when specified",
			query:  &DnsRecord{Type: "TXT", Name: "_acme-challenge", Id: 10},
			wantID: 10,
		},
		{
			name:   "matches ignoring zero/empty optional fields",
			query:  &DnsRecord{Type: "A", Name: "_acme-challenge"},
			wantID: 13,
		},
		{
			name:    "returns WebsupportError when record not found",
			query:   &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "missing", Ttl: 600},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := c.FindDNSRecord("example.com", tc.query)
			if tc.wantErr {
				var wsErr *WebsupportError
				if !errors.As(err, &wsErr) {
					t.Fatalf("expected *WebsupportError, got %T (%v)", err, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("FindDNSRecord returned unexpected error: %v", err)
			}
			if rec.Id != tc.wantID {
				t.Errorf("matched record Id = %d, want %d", rec.Id, tc.wantID)
			}
		})
	}
}

func TestClientCreateRecord(t *testing.T) {
	var gotMethod, gotPath string
	var gotRecord DnsRecord

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&gotRecord); err != nil {
			t.Errorf("failed to decode request body: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	c := NewClient(&Config{
		ApiKey:    "key",
		ApiSecret: "secret",
		BaseUrl:   srv.URL + "/v1/user/self/zone",
	})
	input := &DnsRecord{
		Type:    "TXT",
		Name:    "_acme-challenge",
		Content: "challenge-token",
		Ttl:     600,
	}

	if err := c.CreateRecord("example.com", input); err != nil {
		t.Fatalf("CreateRecord returned unexpected error: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("Method = %q, want POST", gotMethod)
	}
	if gotPath != "/v1/user/self/zone/example.com/record" {
		t.Errorf("Path = %q, want /v1/user/self/zone/example.com/record", gotPath)
	}
	if gotRecord != *input {
		t.Errorf("sent record = %+v, want %+v", gotRecord, *input)
	}
}

func TestClientUpdateRecord(t *testing.T) {
	t.Run("finds record and sends PUT to its ID", func(t *testing.T) {
		var putPath string
		var putBody DnsRecord

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(Domains{
					Items: []DnsRecord{
						{Id: 77, Type: "TXT", Name: "_acme-challenge", Content: "old-key", Ttl: 600},
					},
				})
			case http.MethodPut:
				putPath = r.URL.Path
				_ = json.NewDecoder(r.Body).Decode(&putBody)
				w.WriteHeader(http.StatusOK)
			default:
				t.Errorf("unexpected method %s", r.Method)
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL + "/v1/user/self/zone"})
		oldRec := &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "old-key", Ttl: 600}
		newRec := &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "new-key", Ttl: 300}

		if err := c.UpdateRecord("example.com", oldRec, newRec); err != nil {
			t.Fatalf("UpdateRecord returned unexpected error: %v", err)
		}
		if putPath != "/v1/user/self/zone/example.com/record/77" {
			t.Errorf("PUT path = %q, want /v1/user/self/zone/example.com/record/77", putPath)
		}
		if putBody != *newRec {
			t.Errorf("PUT body = %+v, want %+v", putBody, *newRec)
		}
	})

	t.Run("returns error and skips PUT when record is missing", func(t *testing.T) {
		putCalled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				putCalled = true
			}
			_ = json.NewEncoder(w).Encode(Domains{Items: nil})
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		err := c.UpdateRecord(
			"example.com",
			&DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "missing"},
			&DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "new"},
		)
		if err == nil {
			t.Fatal("expected error when record does not exist, got nil")
		}
		if putCalled {
			t.Error("PUT should not be called when record lookup fails")
		}
	})
}

func TestClientDeleteRecord(t *testing.T) {
	t.Run("deletes only matching record by ID", func(t *testing.T) {
		var deletedPath string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(Domains{
					Items: []DnsRecord{
						{Id: 101, Type: "TXT", Name: "_acme-challenge", Content: "keep-me", Ttl: 600},
						{Id: 102, Type: "TXT", Name: "_acme-challenge", Content: "delete-me", Ttl: 600},
					},
				})
			case http.MethodDelete:
				deletedPath = r.URL.Path
				w.WriteHeader(http.StatusOK)
			default:
				t.Errorf("unexpected method %s", r.Method)
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL + "/v1/user/self/zone"})
		err := c.DeleteRecord("example.com", &DnsRecord{
			Type:    "TXT",
			Name:    "_acme-challenge",
			Content: "delete-me",
			Ttl:     600,
		})
		if err != nil {
			t.Fatalf("DeleteRecord returned unexpected error: %v", err)
		}
		if deletedPath != "/v1/user/self/zone/example.com/record/102" {
			t.Errorf("DELETE path = %q, want /v1/user/self/zone/example.com/record/102", deletedPath)
		}
	})

	t.Run("returns error when record does not exist", func(t *testing.T) {
		deleteCalled := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				deleteCalled = true
			}
			_ = json.NewEncoder(w).Encode(Domains{Items: nil})
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		err := c.DeleteRecord("example.com", &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "nope"})
		if err == nil {
			t.Fatal("expected error when deleting non-existent record, got nil")
		}
		if deleteCalled {
			t.Error("DELETE should not be called when record lookup fails")
		}
	})

	t.Run("propagates HTTP error from DELETE", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(Domains{
					Items: []DnsRecord{{Id: 55, Type: "TXT", Name: "_acme-challenge", Content: "tok", Ttl: 600}},
				})
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		c := NewClient(&Config{ApiKey: "k", ApiSecret: "s", BaseUrl: srv.URL})
		err := c.DeleteRecord("example.com", &DnsRecord{Type: "TXT", Name: "_acme-challenge", Content: "tok", Ttl: 600})
		var wsErr *WebsupportError
		if !errors.As(err, &wsErr) {
			t.Fatalf("expected *WebsupportError, got %T (%v)", err, err)
		}
	})
}
