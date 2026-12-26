# Quiver

A lightweight, source-routed SDN overlay built in Go (`1.27`) using a **post-quantum AEAD-over-UDP data plane** (`ML-DSA-65` + `P-384 ECDH + ML-KEM-1024` + `AES-256-GCM`), **standard upstream QUIC** for the control plane (`TLS 1.3 mTLS` with `SecP384r1MLKEM1024`), and a centralized **Path Computation Engine (PCE)**.

See [SPEC.md](./SPEC.md) for the full wire format, control-plane protocol, PCE rules, and failure model, and [BENCHMARK.md](./BENCHMARK.md) for container data-plane benchmarks and optimization notes.

## Components

- `cmd/quiver-ctrl` — Controller daemon (upstream QUIC mTLS control plane with `ML-DSA-65` + `SecP384r1MLKEM1024`, PCE with `standby` & Waypoint/Avoid policies, HTTP inspection/drain API).
- `cmd/quiverd` — Data-plane Agent (zero-fork PQ AEAD-over-UDP transport with Linux `recvmmsg`/`sendmmsg` batching and `IFF_VNET_HDR` GSO/GRO, **Edge** mode with Linux TUN + source routing + ICMP PTB, **Relay** mode with zero-TUN in-place forwarding, optional dual-port transparent UDP `control_relay`, built-in TCP/UDP `port_forwards`, and multi-endpoint `controller_addrs` failover).
- `cmd/quiverctl` — Operator CLI for `ML-DSA-65` (FIPS 204) PKI initialization, certificate issuance, and inspecting/draining controller nodes.

## Build & Test

```bash
go vet ./...
go test -race -v ./...

# Cross-compile static Linux amd64 binaries
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/ ./cmd/...
```

## Quickstart (PKI + Example Topology)

```bash
# 1. Generate Root CA, controller cert, and node certs
./bin/quiverctl pki init --out ./pki
./bin/quiverctl pki issue-controller --ca-dir ./pki --out ./pki --dns controller.quiver.internal --ip 127.0.0.1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 11 --name edge-b1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 12 --name edge-b2
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 101 --name relay-1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 102 --name relay-2
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 1 --name edge-a1
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 2 --name edge-a2
./bin/quiverctl pki issue-node --ca-dir ./pki --out ./pki --id 3 --name edge-a3

# 2. See deploy/example/ for controller.json, agent-edge.json, agent-relay.json, and systemd units.
```

## Runtime Inspection

```bash
./bin/quiverctl topology --api http://127.0.0.1:9090
./bin/quiverctl events --api http://127.0.0.1:9090
./bin/quiverctl drain --api http://127.0.0.1:9090 --id 101 --reason "maintenance"
./bin/quiverctl undrain --api http://127.0.0.1:9090 --id 101
```
