module github.com/libdns/netsite/libdnstest

go 1.23

replace github.com/libdns/netsite => ../

replace github.com/libdns/libdns => github.com/libdns/libdns v1.2.0-alpha.1.0.20260625195721-43599001f01c

require (
	github.com/libdns/libdns v1.1.1
	github.com/libdns/netsite v0.0.0-00010101000000-000000000000
)
