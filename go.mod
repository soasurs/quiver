module github.com/soasurs/quiver

go 1.27.5

require (
	github.com/quic-go/quic-go v0.67.0
	golang.org/x/sys v0.51.0
)

require (
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/net v0.64.0 // indirect
)

replace github.com/quic-go/quic-go => ./third_party/quic-go
