module github.com/aborkun/quic-over-fec

go 1.27.3

require (
	github.com/aborkun/netem-udp v0.0.0-20261219161619-163296fa3b46
	github.com/quic-go/quic-go v0.0.0-00010101000000-000000000000
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.50.0
)

require golang.org/x/net v0.60.0 // indirect

replace github.com/quic-go/quic-go => ./third_party/quic-go
