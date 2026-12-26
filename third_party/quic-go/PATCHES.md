# Local Patches on `github.com/quic-go/quic-go v0.67.0`

Minimal fork kept strictly for Quiver's unreliable RFC 9221 `DATAGRAM` data plane (`quiver-ctrl` continues to use standard `CongestionControlNewReno`).

1. **`CongestionControlNone` (NoCC)**
   - Files: `internal/congestion/interface.go`, `internal/congestion/nocc.go`, `interface.go`, `config.go`, `internal/ackhandler/sent_packet_handler.go`.
   - Disables outer QUIC congestion control and pacing so inner TCP/BBR flows do not suffer double congestion control collapse.
2. **Non-blocking enlarged datagram queues**
   - File: `datagram_queue.go`.
   - Raises `maxDatagramSendQueueLen` from `32` to `512` and `maxDatagramRcvQueueLen` from `128` to `1024`.
   - Drops excess outbound datagrams immediately instead of blocking `SendDatagram`, preventing relay backpressure from stalling upstream `ReceiveDatagram`.
