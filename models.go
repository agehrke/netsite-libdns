package netsite

import (
	"fmt"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// apiRecord is a DNS record as the netsite API represents it on the wire.
//
// ASSUMPTION: field names and types. Name is assumed to be relative to the
// zone with "@" for the apex, TTL in seconds, and Content the RDATA in zone
// file syntax (for MX/SRV the priority etc. is assumed to be part of Content).
//
// ASSUMPTION: TXT content is sent and returned unquoted. If the API turns out
// to use quoted zone-file syntax (like Cloudflare), add encode/decode helpers
// (see txt.go in github.com/libdns/cloudflare) and use them in
// toLibdns/fromLibdns.
type apiRecord struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"` // seconds
}

// apiDomain is a domain (zone) on the account.
//
// ASSUMPTION: field names.
type apiDomain struct {
	Name string `json:"name"` // e.g. "example.com", without trailing dot
}

// apiError is the error body returned by the API.
//
// ASSUMPTION: error format.
type apiError struct {
	Message string `json:"message"`
}

// apiZone turns a libdns zone ("example.com.") into the form the API expects.
//
// ASSUMPTION: the API identifies zones by domain name without trailing dot.
func apiZone(zone string) string {
	return strings.ToLower(strings.TrimSuffix(zone, "."))
}

// toLibdns converts an API record to the most specific libdns type available
// (libdns.TXT, libdns.Address, ...), falling back to the generic libdns.RR.
func toLibdns(ar apiRecord) libdns.Record {
	rr := libdns.RR{
		Name: ar.Name,
		Type: ar.Type,
		TTL:  time.Duration(ar.TTL) * time.Second,
		Data: ar.Content,
	}
	if parsed, err := rr.Parse(); err == nil {
		return parsed
	}
	return rr
}

// fromLibdns converts a libdns record to the API representation.
func fromLibdns(rec libdns.Record) apiRecord {
	rr := rec.RR()
	return apiRecord{
		Name:    apiName(rr.Name),
		Type:    strings.ToUpper(rr.Type),
		Content: rr.Data,
		TTL:     int(rr.TTL / time.Second),
	}
}

// apiName normalizes a libdns relative name; "" and "@" both mean the apex.
func apiName(name string) string {
	if name == "" {
		return "@"
	}
	return name
}

// rrsetKey identifies the RRset (name + type) a record belongs to.
func rrsetKey(ar apiRecord) string {
	return fmt.Sprintf("%s\x00%s", strings.ToLower(ar.Name), strings.ToUpper(ar.Type))
}

// sameRecord reports whether two records are identical (ignoring ID).
func sameRecord(a, b apiRecord) bool {
	return rrsetKey(a) == rrsetKey(b) && a.Content == b.Content && a.TTL == b.TTL
}

// matchesForDelete implements the DeleteRecords matching rules: name must
// match; type, TTL and data match only if they are set in the input.
func matchesForDelete(ex apiRecord, in libdns.RR) bool {
	if !strings.EqualFold(ex.Name, apiName(in.Name)) {
		return false
	}
	if in.Type != "" && !strings.EqualFold(ex.Type, in.Type) {
		return false
	}
	if in.TTL != 0 && ex.TTL != int(in.TTL/time.Second) {
		return false
	}
	if in.Data != "" && ex.Content != in.Data {
		return false
	}
	return true
}
