package netsite

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// fakeAPI is an in-memory implementation of the (assumed) netsite API.
type fakeAPI struct {
	mu      sync.Mutex
	token   string
	nextID  int
	records map[string][]apiRecord // zone -> records
}

func newFakeAPI(t *testing.T, token string) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{token: token, records: map[string][]apiRecord{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(apiError{Message: "invalid token"})
		return
	}

	if r.Method == http.MethodGet && r.URL.Path == "/domains" {
		domains := []apiDomain{}
		for z := range f.records {
			domains = append(domains, apiDomain{Name: z})
		}
		json.NewEncoder(w).Encode(domains)
		return
	}

	// Paths: /domains/{zone}/records[/{id}]
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 3 || parts[0] != "domains" || parts[2] != "records" {
		http.NotFound(w, r)
		return
	}
	zone := parts[1]

	switch {
	case r.Method == http.MethodGet && len(parts) == 3:
		recs := f.records[zone]
		if recs == nil {
			recs = []apiRecord{}
		}
		json.NewEncoder(w).Encode(recs)

	case r.Method == http.MethodPost && len(parts) == 3:
		var rec apiRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.nextID++
		rec.ID = strconv.Itoa(f.nextID)
		f.records[zone] = append(f.records[zone], rec)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(rec)

	case r.Method == http.MethodDelete && len(parts) == 4:
		recs := f.records[zone]
		for i, rec := range recs {
			if rec.ID == parts[3] {
				f.records[zone] = append(recs[:i], recs[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		http.NotFound(w, r)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func newTestProvider(t *testing.T) (*Provider, *fakeAPI) {
	f, srv := newFakeAPI(t, "secret")
	return &Provider{APIToken: "secret", BaseURL: srv.URL}, f
}

const zone = "example.com."

func TestACMEChallengeFlow(t *testing.T) {
	// This is what Caddy does for a DNS-01 challenge: append a TXT record,
	// then delete it again.
	p, f := newTestProvider(t)
	ctx := context.Background()

	txt := libdns.TXT{Name: "_acme-challenge", Text: "token-value", TTL: 2 * time.Minute}

	added, err := p.AppendRecords(ctx, zone, []libdns.Record{txt})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("expected 1 added record, got %d", len(added))
	}
	if got, ok := added[0].(libdns.TXT); !ok || got.Text != "token-value" {
		t.Fatalf("unexpected added record: %#v", added[0])
	}
	if stored := f.records["example.com"]; len(stored) != 1 || stored[0].TTL != 120 {
		t.Fatalf("unexpected stored records: %+v", stored)
	}

	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{txt})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 1 {
		t.Fatalf("expected 1 deleted record, got %d", len(deleted))
	}
	if n := len(f.records["example.com"]); n != 0 {
		t.Fatalf("expected empty zone, got %d records", n)
	}
}

func TestGetRecordsReturnsTypedRecords(t *testing.T) {
	p, f := newTestProvider(t)
	f.records["example.com"] = []apiRecord{
		{ID: "1", Name: "@", Type: "A", Content: "192.0.2.1", TTL: 3600},
		{ID: "2", Name: "www", Type: "CNAME", Content: "example.com.", TTL: 3600},
		{ID: "3", Name: "@", Type: "MX", Content: "10 mail.example.com.", TTL: 3600},
	}

	recs, err := p.GetRecords(context.Background(), zone)
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 records, got %d", len(recs))
	}
	if _, ok := recs[0].(libdns.Address); !ok {
		t.Errorf("record 0: expected libdns.Address, got %T", recs[0])
	}
	if _, ok := recs[1].(libdns.CNAME); !ok {
		t.Errorf("record 1: expected libdns.CNAME, got %T", recs[1])
	}
	if mx, ok := recs[2].(libdns.MX); !ok || mx.Preference != 10 {
		t.Errorf("record 2: expected MX with preference 10, got %#v", recs[2])
	}
}

func TestSetRecordsReplacesOnlyTheRRset(t *testing.T) {
	p, f := newTestProvider(t)
	f.records["example.com"] = []apiRecord{
		{ID: "1", Name: "@", Type: "A", Content: "192.0.2.1", TTL: 3600},
		{ID: "2", Name: "@", Type: "A", Content: "192.0.2.2", TTL: 3600},
		{ID: "3", Name: "@", Type: "TXT", Content: "hello world", TTL: 3600},
	}
	f.nextID = 3

	ip := libdns.RR{Name: "@", Type: "A", Data: "192.0.2.2", TTL: time.Hour}
	newIP := libdns.RR{Name: "@", Type: "A", Data: "192.0.2.3", TTL: time.Hour}
	if _, err := p.SetRecords(context.Background(), zone, []libdns.Record{ip, newIP}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}

	got := map[string]bool{}
	for _, r := range f.records["example.com"] {
		got[r.Type+" "+r.Content] = true
	}
	want := []string{"A 192.0.2.2", "A 192.0.2.3", "TXT hello world"}
	if len(got) != len(want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	// 192.0.2.2 was already correct and should not have been recreated.
	for _, r := range f.records["example.com"] {
		if r.Content == "192.0.2.2" && r.ID != "2" {
			t.Errorf("unchanged record was recreated with ID %s", r.ID)
		}
	}
}

func TestDeleteRecordsWildcards(t *testing.T) {
	p, f := newTestProvider(t)
	f.records["example.com"] = []apiRecord{
		{ID: "1", Name: "_acme-challenge", Type: "TXT", Content: "a", TTL: 60},
		{ID: "2", Name: "_acme-challenge", Type: "TXT", Content: "b", TTL: 60},
		{ID: "3", Name: "www", Type: "TXT", Content: "c", TTL: 60},
	}

	// Only Name and Type set: deletes all TXT records on that name.
	deleted, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{
		libdns.RR{Name: "_acme-challenge", Type: "TXT"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("expected 2 deleted, got %d", len(deleted))
	}
	if left := f.records["example.com"]; len(left) != 1 || left[0].Name != "www" {
		t.Fatalf("unexpected remaining records: %+v", left)
	}
}

func TestMissingToken(t *testing.T) {
	p := &Provider{}
	if _, err := p.GetRecords(context.Background(), zone); err == nil {
		t.Fatal("expected error without APIToken")
	}
}

func TestAPIErrorIsReported(t *testing.T) {
	_, srv := newFakeAPI(t, "secret")
	p := &Provider{APIToken: "wrong", BaseURL: srv.URL}
	_, err := p.GetRecords(context.Background(), zone)
	if err == nil || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("expected invalid token error, got %v", err)
	}
}

func TestListZones(t *testing.T) {
	p, f := newTestProvider(t)
	f.records["example.com"] = []apiRecord{}

	zones, err := p.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	if len(zones) != 1 || zones[0].Name != "example.com." {
		t.Fatalf("unexpected zones: %+v", zones)
	}
}
