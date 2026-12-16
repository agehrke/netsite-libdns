// Package main runs the official libdns conformance suite against the real
// netsite.dk API. It is a separate module so that the root module does not
// depend on the test suite.
//
// It creates and deletes real records (prefixed "test-") in the test zone.
// Skipped unless NETSITE_API_TOKEN and NETSITE_TEST_ZONE are set.
package main

import (
	"os"
	"strings"
	"testing"

	"github.com/libdns/libdns/libdnstest"
	"github.com/libdns/netsite"
)

func TestNetsiteProvider(t *testing.T) {
	token := os.Getenv("NETSITE_API_TOKEN")
	zone := os.Getenv("NETSITE_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("set NETSITE_API_TOKEN and NETSITE_TEST_ZONE to run live tests")
	}
	if !strings.HasSuffix(zone, ".") {
		t.Fatalf("NETSITE_TEST_ZONE must end with a dot, e.g. example.com.")
	}

	provider := &netsite.Provider{APIToken: token}
	libdnstest.NewTestSuite(provider, zone).RunTests(t)
}
