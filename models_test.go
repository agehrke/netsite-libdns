package netsite

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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

func TestQuoteTXT(t *testing.T) {
	tests := map[string]string{
		` lead`:       `" lead"`,
		"a\"\tb":      "\"a\\\"\tb\"", // the tab stays a tab
		`back\slash"`: `"back\\slash\""`,
		"bell\x07":    `"bell\007"`,
		`"æøå"`:       `"\"æøå\""`, // UTF-8 is kept as is
	}
	for in, want := range tests {
		if got := quoteTXT(in); got != want {
			t.Errorf("quoteTXT(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTXTRoundTrip checks that every TXT value survives encodeTXT and
// decodeTXT unchanged, including long values that must be split into
// character-strings of at most 255 bytes.
func TestTXTRoundTrip(t *testing.T) {
	long := `"` + strings.Repeat("æ", 200) + strings.Repeat("x", 300) // 701 bytes, UTF-8 across a split
	values := []string{
		"plain", " leading space", "trailing space ", `say "hi"`, "a\t\"b",
		`back\slash "quoted"`, "control\x01char ", long,
	}
	for _, v := range values {
		enc := encodeTXT(v)
		if !utf8.ValidString(enc) {
			t.Errorf("encodeTXT(%q) is not valid UTF-8: %q", v, enc)
		}
		got, err := decodeTXT(enc)
		if err != nil || got != v {
			t.Errorf("round trip of %q: got %q, err %v (encoded %q)", v, got, err, enc)
		}
	}

	// Each character-string of the long value holds at most 255 bytes.
	parts := strings.Split(strings.Trim(quoteTXT(long), `"`), `" "`)
	if len(parts) < 3 {
		t.Fatalf("expected the long value split into 3+ strings, got %d", len(parts))
	}
	for i, part := range parts {
		dec, err := unescapeTXT(part)
		if err != nil || len(dec) > maxTXTString {
			t.Errorf("part %d: %d bytes, err %v", i, len(dec), err)
		}
	}
}
