package netsite

// This file is the only part of the package that knows how the netsite.dk
// HTTP API looks. The API is not published yet (see
// https://www.netsite.dk/support/dns/api/), so everything here is a guess.
// Search for "ASSUMPTION" to find the places that must be checked against the
// real documentation once it is available.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ASSUMPTION: base URL of the API.
const defaultBaseURL = "https://api.netsite.dk/v1"

// client is a minimal HTTP client for the netsite DNS API.
type client struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

// listDomains returns the domains (zones) on the account.
//
// ASSUMPTION: GET /domains returns a JSON array of apiDomain, unpaginated.
func (c *client) listDomains(ctx context.Context) ([]apiDomain, error) {
	var domains []apiDomain
	err := c.do(ctx, http.MethodGet, "/domains", nil, &domains)
	return domains, err
}

// listRecords returns all records in the zone.
//
// ASSUMPTION: GET /domains/{zone}/records returns a JSON array, unpaginated.
func (c *client) listRecords(ctx context.Context, zone string) ([]apiRecord, error) {
	var recs []apiRecord
	err := c.do(ctx, http.MethodGet, "/domains/"+url.PathEscape(zone)+"/records", nil, &recs)
	return recs, err
}

// createRecord creates a record and returns it as stored by the API (with ID).
//
// ASSUMPTION: POST /domains/{zone}/records with an apiRecord body, responds
// with the created apiRecord.
func (c *client) createRecord(ctx context.Context, zone string, rec apiRecord) (apiRecord, error) {
	var created apiRecord
	err := c.do(ctx, http.MethodPost, "/domains/"+url.PathEscape(zone)+"/records", rec, &created)
	return created, err
}

// deleteRecord deletes the record with the given ID.
//
// ASSUMPTION: DELETE /domains/{zone}/records/{id}.
func (c *client) deleteRecord(ctx context.Context, zone, id string) error {
	return c.do(ctx, http.MethodDelete, "/domains/"+url.PathEscape(zone)+"/records/"+url.PathEscape(id), nil, nil)
}

// do sends a request with an optional JSON body and decodes an optional JSON
// response into out.
func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encoding request: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.baseURL, "/")+path, reqBody)
	if err != nil {
		return err
	}
	// ASSUMPTION: the token is sent as a bearer token.
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var apiErr apiError
		if json.Unmarshal(raw, &apiErr) == nil && apiErr.Message != "" {
			return fmt.Errorf("netsite: %s %s: %s (HTTP %d)", method, path, apiErr.Message, resp.StatusCode)
		}
		return fmt.Errorf("netsite: %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("netsite: decoding response of %s %s: %w", method, path, err)
	}
	return nil
}
