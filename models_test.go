package netsite

import (
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func intPtr(i int) *int { return &i }

// TestRoundTrip checks that converting a libdns record to the API form and
// back gives the same record, and that the API form is what Netsite expects.
func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		in     libdns.Record
		wantOp apiBatchOp
	}{
		{
			name:   "TXT plain",
			in:     libdns.TXT{Name: "_acme-challenge", Text: "abc-123", TTL: time.Minute},
			wantOp: apiBatchOp{Action: "create", Host: "_acme-challenge", Type: "TXT", Value: "abc-123", TTLSeconds: 60},
		},
		{
			name:   "TXT with quotes and spaces is sent quoted",
			in:     libdns.TXT{Name: "q", Text: ` say "hi" `},
			wantOp: apiBatchOp{Action: "create", Host: "q", Type: "TXT", Value: `" say \"hi\" "`},
		},
		{
			name:   "MX priority is split out, trailing dot removed",
			in:     libdns.MX{Name: "@", Preference: 10, Target: "mail.example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "@", Type: "MX", Value: "mail.example.dk", Priority: intPtr(10), TTLSeconds: 3600},
		},
		{
			name:   "SRV",
			in:     libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", Priority: 10, Weight: 20, Port: 5060, Target: "sip.example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "_sip._tcp", Type: "SRV", Value: "20 5060 sip.example.dk", Priority: intPtr(10), TTLSeconds: 3600},
		},
		{
			name:   "CNAME",
			in:     libdns.CNAME{Name: "www", Target: "example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "www", Type: "CNAME", Value: "example.dk", TTLSeconds: 3600},
		},
		{
			name:   "CAA",
			in:     libdns.CAA{Name: "@", Tag: "issue", Value: "letsencrypt.org", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "@", Type: "CAA", Value: `0 issue "letsencrypt.org"`, TTLSeconds: 3600},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := fromLibdns(tt.in)
			if err != nil {
				t.Fatalf("fromLibdns: %v", err)
			}
			if op.Host != tt.wantOp.Host || op.Type != tt.wantOp.Type || op.Value != tt.wantOp.Value ||
				op.TTLSeconds != tt.wantOp.TTLSeconds || deref(op.Priority) != deref(tt.wantOp.Priority) {
				t.Fatalf("fromLibdns:\n got  %+v\n want %+v", op, tt.wantOp)
			}

			// The API returns TXT decoded, unless it needs the quoted form;
			// either way toLibdns must give the original record back.
			back := toLibdns(apiRecord{Host: op.Host, Type: op.Type, Value: op.Value, TTLSeconds: op.TTLSeconds, Priority: op.Priority})
			if back.RR() != tt.in.RR() {
				t.Fatalf("round trip:\n got  %+v\n want %+v", back.RR(), tt.in.RR())
			}
		})
	}
}

func TestDecodeTXT(t *testing.T) {
	tests := map[string]string{
		`plain text`:           "plain text",
		`"v=DKIM1; p=AB" "CD"`: "v=DKIM1; p=ABCD",
		`"a \"quoted\" word"`:  `a "quoted" word`,
		`"back\\slash \065"`:   `back\slash A`,
	}
	for in, want := range tests {
		got, err := decodeTXT(in)
		if err != nil || got != want {
			t.Errorf("decodeTXT(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{`"unterminated`, `"a" b`} {
		if _, err := decodeTXT(bad); err == nil {
			t.Errorf("decodeTXT(%q): expected error", bad)
		}
	}
}

func TestAPITTL(t *testing.T) {
	cases := map[time.Duration]int{0: 0, time.Second: 60, 5 * time.Minute: 300, 48 * time.Hour: 86400}
	for in, want := range cases {
		if got := apiTTL(in); got != want {
			t.Errorf("apiTTL(%v) = %d, want %d", in, got, want)
		}
	}
}
