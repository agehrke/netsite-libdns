netsite.dk for [`libdns`](https://github.com/libdns/libdns)
=======================

[![Go Reference](https://pkg.go.dev/badge/test.svg)](https://pkg.go.dev/github.com/libdns/netsite)

This package implements the [libdns interfaces](https://github.com/libdns/libdns) for
[netsite.dk](https://www.netsite.dk/), allowing you to manage DNS records, for example
to solve ACME DNS-01 challenges in [Caddy](https://caddyserver.com/).

> **Status: scaffold.** The netsite.dk DNS API is not published yet
> ([announcement](https://www.netsite.dk/support/dns/api/)). The HTTP details in
> `client.go` and `models.go` are guesses, each marked with `ASSUMPTION:`. They must be
> checked against the real API documentation before this package can be used.

## Authenticating

Create an API key in the netsite.dk control panel and set it as `APIToken`.

## Example configuration

```go
p := &netsite.Provider{
	APIToken: "your-api-key",
}

records, err := p.GetRecords(ctx, "example.com.")
```

A custom HTTP client can be supplied:

```go
p := &netsite.Provider{
	APIToken:   "your-api-key",
	HTTPClient: &http.Client{Timeout: 10 * time.Second},
}
```

## Behaviour

- Supports `GetRecords`, `AppendRecords`, `SetRecords`, `DeleteRecords` and `ListZones`.
- `SetRecords` only touches the (name, type) RRsets in the input. Records that are
  already correct are left alone, others in the RRset are deleted, and missing ones
  are created. It is **not atomic**: on error the zone may be partially updated.
- `DeleteRecords` treats empty `Type`, `TTL` and `Data` as wildcards.

## Code layout

| File | Contents |
|------|----------|
| `provider.go` | The `Provider` type and the libdns methods. Independent of the HTTP API. |
| `models.go`   | API wire types and conversion to and from libdns records. |
| `client.go`   | The HTTP calls: list domains, list/create/delete records. |
| `provider_test.go` | Unit tests against an in-memory fake of the assumed API. |
| `libdnstest/` | Separate module that runs the official libdns test suite against the live API. |

## Testing

Unit tests (no network):

```sh
go test ./...
```

Live tests against a real zone. These create and delete records prefixed `test-`:

```sh
cd libdnstest
cp .env.example .env   # fill in token and zone
set -a && source .env && set +a && go test -v
```
