// Package netsite implements a DNS record management client compatible with
// the libdns interfaces for netsite.dk.
//
// The netsite.dk DNS API is not published yet; the HTTP details in client.go
// are assumptions. Everything in this file only relies on three operations
// (list, create, delete records) and should not need changes when the real
// API arrives.
package netsite

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with netsite.dk.
type Provider struct {
	// APIToken is the API key created in the netsite.dk control panel.
	APIToken string `json:"api_token,omitempty"`

	// BaseURL overrides the API endpoint. Optional; mostly useful for tests.
	BaseURL string `json:"base_url,omitempty"`

	// HTTPClient is used for API requests. Optional; defaults to a client
	// with a 30 second timeout.
	HTTPClient *http.Client `json:"-"`

	// mu serializes operations, so that read-modify-write sequences like
	// SetRecords do not interleave. libdns requires concurrency safety.
	mu sync.Mutex
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c, err := p.client()
	if err != nil {
		return nil, err
	}
	apiRecs, err := c.listRecords(ctx, apiZone(zone))
	if err != nil {
		return nil, err
	}
	recs := make([]libdns.Record, 0, len(apiRecs))
	for _, ar := range apiRecs {
		recs = append(recs, toLibdns(ar))
	}
	return recs, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c, err := p.client()
	if err != nil {
		return nil, err
	}
	var added []libdns.Record
	for _, rec := range records {
		created, err := c.createRecord(ctx, apiZone(zone), fromLibdns(rec))
		if err != nil {
			return added, err
		}
		added = append(added, toLibdns(created))
	}
	return added, nil
}

// SetRecords makes sure that, for every (name, type) pair in the input, the
// zone contains exactly the given records. Records already present with the
// same value and TTL are left alone; others of that (name, type) are deleted.
//
// This is not atomic: if an error is returned, the zone may be partially
// updated.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c, err := p.client()
	if err != nil {
		return nil, err
	}
	z := apiZone(zone)

	existing, err := c.listRecords(ctx, z)
	if err != nil {
		return nil, err
	}

	want := make([]apiRecord, 0, len(records))
	rrsets := map[string]bool{} // keys of the (name, type) pairs being set
	for _, rec := range records {
		ar := fromLibdns(rec)
		want = append(want, ar)
		rrsets[rrsetKey(ar)] = true
	}

	// Delete existing records in the affected RRsets that are not wanted, and
	// remember which wanted records already exist.
	alreadyThere := make([]bool, len(want))
	for _, ex := range existing {
		if !rrsets[rrsetKey(ex)] {
			continue
		}
		keep := false
		for i, w := range want {
			if !alreadyThere[i] && sameRecord(ex, w) {
				alreadyThere[i] = true
				keep = true
				break
			}
		}
		if !keep {
			if err := c.deleteRecord(ctx, z, ex.ID); err != nil {
				return nil, err
			}
		}
	}

	// Create what is missing.
	result := make([]libdns.Record, 0, len(want))
	for i, w := range want {
		if alreadyThere[i] {
			result = append(result, toLibdns(w))
			continue
		}
		created, err := c.createRecord(ctx, z, w)
		if err != nil {
			return result, err
		}
		result = append(result, toLibdns(created))
	}
	return result, nil
}

// DeleteRecords deletes the given records from the zone if they exist. A
// record's Type, TTL and Data may be left empty to act as wildcards; Name is
// always required. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c, err := p.client()
	if err != nil {
		return nil, err
	}
	z := apiZone(zone)

	existing, err := c.listRecords(ctx, z)
	if err != nil {
		return nil, err
	}

	var deleted []libdns.Record
	for _, ex := range existing {
		for _, rec := range records {
			if matchesForDelete(ex, rec.RR()) {
				if err := c.deleteRecord(ctx, z, ex.ID); err != nil {
					return deleted, err
				}
				deleted = append(deleted, toLibdns(ex))
				break
			}
		}
	}
	return deleted, nil
}

// ListZones lists the zones (domains) on the account.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	domains, err := c.listDomains(ctx)
	if err != nil {
		return nil, err
	}
	zones := make([]libdns.Zone, 0, len(domains))
	for _, d := range domains {
		// libdns zones are fully qualified, with a trailing dot.
		zones = append(zones, libdns.Zone{Name: strings.TrimSuffix(d.Name, ".") + "."})
	}
	return zones, nil
}

// client builds an API client from the provider's configuration.
func (p *Provider) client() (*client, error) {
	if p.APIToken == "" {
		return nil, errors.New("netsite: APIToken is required")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	httpClient := p.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &client{baseURL: baseURL, token: p.APIToken, httpClient: httpClient}, nil
}

// Interface guards: compilation fails if Provider stops satisfying these.
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
