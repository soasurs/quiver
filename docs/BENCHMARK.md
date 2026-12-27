# Quiver Data-Plane & Control-Plane Benchmarks

Local container benchmarks comparing Quiver's post-quantum AEAD-over-UDP data plane (`AES-256-GCM`) across four revisions and against Linux kernel WireGuard and raw Docker `veth`, followed by synthetic control-plane scaling benchmarks up to `N = 254`.

## Highlights (`0f990d4`)

- **1-hop TCP**: **`7,932.1 Mbps`** (1-stream, `retr 4`, **`+47.2%`** vs `c9a0a41`, **`3.33×`** kernel WireGuard's `2,381.7 Mbps`) / **`8,152.2 Mbps`** (4-stream, **`+40.5%`** vs `c9a0a41`, **`3.36×`** kernel WireGuard's `2,425.4 Mbps`), with sender `sys` CPU cut from `58.8%` to **`16.3%`** on 1-stream (`3.6×` lower).
- **1-hop UDP `-b 0` (`1200B`, `-w 4M`)**: **`7,939.0 Mbps`** (1-stream, **`+118.3%`** vs `c9a0a41`) / **`9,559.9 Mbps`** (2-stream, **`+143.8%`** vs `c9a0a41`, **`2.44×`**), with receiver TUN write rate cut from `394.2k pps` to **`31.5k pps`** (`12.5×` fewer TUN writes via `UDP_L4` GRO).
- **2-hop Zero-TUN Relay TCP**: **`5,810.0 Mbps`** (1-stream, `retr 6`, **`+48.6%`** vs `c9a0a41`) / **`7,491.6 Mbps`** (4-stream, **`+98.2%`** vs `c9a0a41`), cutting relay CPU on 1-stream from `75.6%` to **`39.1%`** (`sys 8.2%`).
- **2-hop Zero-TUN Relay UDP `-b 0` (`1200B`, `-w 4M`)**: **`7,628.3 Mbps`** (**`+145.5%`** vs `c9a0a41`).
- **Port-Forward (`:22391`) + 2-hop Relay**: **`5,802.5 Mbps`** (TCP 1-stream, **`+54.0%`**) / **`8,423.7 Mbps`** (TCP 4-stream, **`+131.1%`**) / **`995.5 Mbps`** (UDP `1G -w 4M`, `0.40%` loss, CPU halved on all 3 nodes) / **`5,126.7 Mbps`** (UDP `-b 0 -w 4M` via batched lock-free `UDPRelay`).
- **Checksum integrity**: `IpInHdrErrors = 0`, `TcpInCsumErrors = 0`, and `UdpInCsumErrors = 0` on both edge nodes.

> **Note**: `62d86fb`..`c9a0a41` were measured on OrbStack Kernel `7.2.12`; `0f990d4` was measured on OrbStack Kernel `7.3.7` on the same 12 vCPU `linux/arm64` host with identical MTU `1300`.

## Test Environment & Topology

- **Host**: OrbStack Linux VM (`linux/arm64`, 12 vCPU, Kernel `7.2.12` for `62d86fb`..`c9a0a41` / `7.3.7` for `0f990d4`, ARMv8 AES-NI/PMULL).
- **Build**: Go `1.27.5`, `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`.
- **Containers**: Three `alpine:3.21` containers on Docker bridge `172.30.0.0/24`:
  - `qv-edge-a` (`172.30.0.11`, node `1`): TUN `qv0` (MTU `1300`), `10.200.1.1/24` (1-hop) & `10.200.11.1/24` (2-hop), port-forward `:22391 -> 10.200.22.1:5201`.
  - `qv-relay` (`172.30.0.101`, node `101`): zero-TUN relay (`tun.enabled=false`).
  - `qv-edge-b` (`172.30.0.12`, node `2`): TUN `qv0` (MTU `1300`), `10.200.2.1/24` (1-hop) & `10.200.22.1/24` (2-hop).
- **Kernel WireGuard reference**: `wg0` (`10.201.1.1/24 <-> 10.201.2.1/24`, MTU `1300`) directly between `qv-edge-a` and `qv-edge-b`.
- **Methodology**:
  - `iperf3` duration `5s` per test; UDP payload length `-l 1200`.
  - `quiverd` CPU sampled from `/proc/<pid>/stat` (`100% = 1 vCPU`), formatted as `total% (user/sys)`.
  - Packet rates sampled from `/sys/class/net/<iface>/statistics/{rx,tx}_packets` (`qv0` on edges, `eth0` on relay).
  - Checksum errors checked via `nstat -az IpInHdrErrors TcpInCsumErrors UdpInCsumErrors`.

## Revisions Benchmarked

| Commit | Description |
| :--- | :--- |
| `62d86fb` | Baseline PQ AEAD-over-UDP (`AES-256-GCM`) with single-packet TUN & UDP syscalls and zero-alloc `netip.AddrPort` hot path. |
| `1ebfc01` | Added Linux `recvmmsg`/`sendmmsg` batching (`MaxBatchSize=64`), `IFF_VNET_HDR` GSO/GRO (`TSO4`/`TSO6`/`USO4`/`USO6`), pure-Go `SplitGSO` & `tcpGROCoalescer`, `DataHeadroom=20` in-place zero-copy, and lock-free `rxMap`. |
| `c9a0a41` | Added `activeMask uint16` + fast non-TCP bypass in `tcpGROCoalescer`, non-blocking `rawConn.Read` multi-packet TUN drain, `count==1` `WriteToUDPAddrPort` fast path, and incremental `rxBatchState` reset. |
| `0f990d4` | Added outer UDP `UDP_SEGMENT` scatter-gather GSO + `UDP_GRO` super-packet RX, TUN RX `UDP_L4` GRO (64-segment cap), 64-bit native-endian `checksumUpdate`, zero-alloc pre-bound `rawConn` closures & `Agent` RX buffers, lock-free single-reader `replayWindow`, batch-level `lastRxNS`/padded byte counters, 1-slot `rxSID` cache, batched lock-free `UDPRelay`, and scalable per-prefix-length FIB map (`>8` routes). |

## Reference Baselines

| Scenario | Mode | Throughput | Notes |
| :--- | :--- | ---: | :--- |
| Raw Docker `veth` | TCP 1-stream | `103,239.8 Mbps` | `172.30.0.11 -> 172.30.0.12` |
| Raw Docker `veth` | TCP 4-stream | `349,622.6 Mbps` | `172.30.0.11 -> 172.30.0.12` |
| Kernel WireGuard (1-hop, MTU `1300`) | TCP 1-stream | `2,381.7 Mbps` | `wg0` TX `230.9k pps` |
| Kernel WireGuard (1-hop, MTU `1300`) | TCP 4-stream | `2,425.4 Mbps` | `wg0` TX `233.7k pps` |
| Kernel WireGuard (1-hop, MTU `1300`) | UDP `-b 0` (`1200B`) | `2,633.5 Mbps` | `wg0` TX `272.2k pps`, loss `2.72%` |

## Quiver Data-Plane Comparison

All throughput values are received bitrates (`Mbps`). CPU percentages are per-container `quiverd` usage (`100% = 1 vCPU`).

| Scenario | Mode | `62d86fb` | `1ebfc01` | `c9a0a41` | `0f990d4` | `0f990d4` CPU / PPS |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| 1-hop Direct | TCP 1-stream | `2,968.9` (`retr 52`, a:`59.1%` u16.7/s42.4, b:`54.9%`, `qv0` TX `285.7k`) | `5,093.3` (`retr 5`, a:`86.7%` u28.6/s58.1, b:`79.4%` u29.4/s50.1, `qv0` TX `14.0k`) | `5,388.5` (`retr 1`, a:`86.9%` u28.1/s58.8, b:`81.3%`) | **`7,932.1`** (`retr 4`) | a:`48.1%` (u31.8/s16.3), b:`83.2%` (u34.7/s48.5), `qv0` TX `20.5k` |
| 1-hop Direct | TCP 4-stream | `2,936.2` (`retr 2123`, a:`57.6%`, b:`56.6%`) | `5,557.7` (`retr 29`, a:`97.8%` u32.3/s65.4, b:`91.6%` u32.1/s59.5) | `5,801.9` (`retr 32`, a:`95.9%`, b:`89.4%`) | **`8,152.2`** (`retr 1020`) | a:`58.3%` (u35.9/s22.4), b:`108.4%` (u40.9/s67.5), `qv0` TX `18.3k` |
| 1-hop Direct | UDP `-b 0 -w 4M` | `3,491.5`* (default buf) | `2,667.2`* (default buf) | `3,637.0` (a:`82.0%`, b:`54.4%`, b_rx `363.4k`) | **`7,939.0`** | a:`95.5%` (u56.1/s39.3), b:`69.4%` (u33.1/s36.4), a_tx `955.0k`, b_rx `29.9k` |
| 1-hop Direct | UDP `-b 0 -w 4M -P 2` | — | — | `3,922.0` (a:`86.6%`, b:`67.5%`, b_rx `394.2k`) | **`9,559.9`** | a:`96.3%` (u56.1/s40.2), b:`70.9%` (u35.2/s35.8), a_tx `976.3k`, b_rx `31.5k` |
| 1-hop Direct | UDP `2G -w 4M` | — | `1,768.1` (loss `11.55%`, a:`37.5%`, b:`35.2%`) | `1,880.8` (loss `5.90%`, a:`31.2%`, b:`23.4%`) | **`1,961.4`** (loss `1.87%`) | a:`16.0%` (u9.6/s6.4), b:`13.5%` (u7.2/s6.3), a_tx `199.7k`, b_rx `7.6k` |
| 2-hop Relay | TCP 1-stream | `1,980.0` (`retr 80`, a:`40.4%`, r:`47.1%`, b:`39.1%`) | `3,869.3` (`retr 174`, a:`65.4%`, r:`76.7%`, b:`61.9%`) | `3,910.6` (`retr 0`, a:`65.1%`, r:`75.6%`, b:`59.3%`, r:`424.1k`) | **`5,810.0`** (`retr 6`) | a:`34.8%` (u23.7/s11.1), r:`39.1%` (u30.9/s8.2), b:`60.5%`, r_rx `25.4k` |
| 2-hop Relay | TCP 4-stream | `2,043.5` (`retr 965`, a:`42.0%`, r:`48.3%`, b:`41.4%`) | `3,707.7` (`retr 691`, a:`66.8%`, r:`80.2%`, b:`64.5%`) | `3,779.1` (`retr 936`, a:`65.7%`, r:`78.1%`, b:`60.7%`, r:`415.9k`) | **`7,491.6`** (`retr 1519`) | a:`49.1%`, r:`53.7%` (u40.1/s13.6), b:`90.6%`, r_rx `47.0k` |
| 2-hop Relay | UDP `-b 0 -w 4M` | `2,433.9` (default buf) | `2,844.1` (default buf) | `3,106.8` (a:`99.9%`, r:`82.9%`, b:`55.1%`) | **`7,628.3`** | a:`95.7%`, r:`70.9%` (u54.7/s16.2), b:`67.8%`, a_tx `1,002.3k`, b_rx `31.1k` |
| PF `:22391` + 2-hop | TCP 1-stream | `2,102.5` (`retr 1`, a:`51.5%`, r:`51.7%`, b:`41.0%`) | `3,610.0` (`retr 104`, a:`63.7%`, r:`72.4%`, b:`57.7%`) | `3,767.9` (`retr 125`, a:`63.6%`, r:`71.4%`, b:`56.3%`) | **`5,802.5`** (`retr 1096`) | a:`35.0%` (u23.9/s11.1), r:`38.1%` (u29.9/s8.2), b:`57.7%` |
| PF `:22391` + 2-hop | TCP 4-stream | `2,136.2` (`retr 451`, a:`57.1%`, r:`53.8%`, b:`46.7%`) | `3,670.1` (`retr 83`, a:`73.6%`, r:`82.7%`, b:`64.9%`) | `3,644.7` (`retr 499`, a:`72.5%`, r:`82.4%`, b:`62.6%`) | **`8,423.7`** (`retr 836`) | a:`60.9%` (u35.8/s25.1), r:`59.7%` (u44.4/s15.4), b:`100.8%` |
| PF `:22391` + 2-hop | UDP `1G -w 4M` | `999.5` (default buf loss `10.28%`) | `994.3` (loss `0.49%`, a:`37.6%`, r:`23.0%`, b:`18.4%`) | `995.2` (loss `0.40%`, a:`34.9%`, r:`23.8%`, b:`18.2%`) | **`995.5`** (loss `0.40%`) | a:`19.1%` (u10.5/s8.6), r:`10.5%`, b:`8.8%` |
| PF `:22391` + 2-hop | UDP `-b 0 -w 4M` | — | — | — | **`5,126.7`** | a:`118.9%` (u35.5/s83.4), r:`38.6%`, b:`37.2%`, b_rx `16.8k` |

\* `62d86fb` and `1ebfc01` 1-hop UDP `-b 0` rows used `iperf3 -s`'s default `212KB` receive buffer (on `c9a0a41`, default buf measured `3,249.2 Mbps` with `UdpRcvbufErrors=242,196` and `qv0 rx_dropped=0`).  
- Follow-up `c9a0a41` 1-hop `4G -w 4M` run achieved `2,582.6 Mbps` (`UdpRcvbufErrors=0`).
- **Scalable FIB microbenchmark** (`BenchmarkLookup1000Routes-12`, Apple M4 Pro, `1,024` overlapping `/24` routes): **`10.65 ns/op`, `0 B/op`, `0 allocs/op`**.

## Key Findings & Optimization Notes

1. **GSO/GRO syscall amortization**: Enabling `IFF_VNET_HDR` dropped sender `qv0` read rate on 1-hop TCP 1-stream from **`285.7k pps`** to **`13.9k pps`** (~20× fewer TUN syscalls). Combined with ARMv8 AES-NI/PMULL and batched `recvmmsg`/`sendmmsg`, Quiver nearly doubled its baseline TCP throughput and reached `2.39×` kernel WireGuard (`wg0`, which uses single-packet TUN/crypto paths on this workload).
2. **Eliminating 65.5 KB `groFlow` `memclr`**: An early draft of `1ebfc01` initialized `c.flows[newSlot] = groFlow{...}`, which zeroed the embedded `[VirtioNetHdrSize + 65535]byte` buffer on every new slot, pinning receiver user CPU at `u66.2%` and capping TCP at `2.79 Gbps`. Assigning scalar fields individually immediately raised 1-hop TCP to `5.09–5.56 Gbps`.
3. **Fixing the `1ebfc01` 1-hop non-GSO UDP regression**:
   - `1ebfc01` regressed 1-hop UDP `-b 0` from `3,491.5` to `2,667.2 Mbps` because `linuxTUN.ReadBatch` performed only one `file.Read` per batch for non-GSO packets (causing `sendmmsg(1)`) and `tcpGROCoalescer.coalesceBatch` scanned all 16 × 65 KB-strided `flows` slots even for pure-UDP traffic (raising `edge-b` user CPU to `u36.6%`).
   - `c9a0a41` fixed both with a non-blocking `rawConn.Read` drain loop (up to 64 queued non-GSO packets per batch) and an `activeMask uint16` + fast non-TCP bypass, cutting `edge-b` user CPU nearly in half (`u36.6% -> u19.8%`) and total CPU from `74.2%` to `53.5%`.
   - Under `iperf3 -s`'s default `212KB` UDP receive buffer, faster 64-packet bursts overflowed the test server's socket buffer (`UdpRcvbufErrors=242,196`, `qv0 rx_dropped=0`). Passing `-w 4M` lifted delivered 1-hop UDP `-b 0` throughput to **`3,637.0 Mbps`** (`-P 2`: **`3,922.0 Mbps`**).
4. **Zero-TUN relay efficiency**: In 2-hop mode, `qv-relay` forwards frames in place with zero TUN overhead and in-place hop-by-hop AEAD re-encryption, sustaining **`424.1k pps`** at `75.6%` on `c9a0a41` and **`7.49 Gbps`** TCP / **`7.63 Gbps`** UDP on `0f990d4`.
5. **Checksum correctness**: After all benchmark runs, `nstat -az` confirmed zero `IpInHdrErrors`, `TcpInCsumErrors`, and `UdpInCsumErrors` on both `qv-edge-a` and `qv-edge-b`.
6. **Kernel UDP offload & zero-alloc hot path (`0f990d4`)**:
   - Outer `UDP_SEGMENT` scatter-gather GSO + `UDP_GRO` cut sender `sys` CPU **`3.6×`** on 1-hop TCP 1-stream (`58.8% -> 16.3%`) and relay CPU nearly in half on 2-hop TCP 1-stream (`75.6% -> 39.1%`, `sys 8.2%`), pushing 1-hop TCP to **`7.93–8.15 Gbps`** and PF+2-hop TCP 4-stream to **`8.42 Gbps`**.
   - TUN RX `UDP_L4` GRO cut receiver `qv0` writes **`12.5×`** (`394.2k -> 31.5k pps`), lifting 1-hop UDP `-b 0 -w 4M` to **`7.94 Gbps`** (1s) / **`9.56 Gbps`** (2s).
   - 64-bit native-endian checksums, pre-bound `rawConn` callbacks, lock-free single-reader `replayWindow`, batch-level `lastRxNS`/padded byte counters, 1-slot `rxSID` cache, and batched lock-free `UDPRelay` eliminated per-batch hot-path heap allocations and halved CPU across all three nodes on `PF+2hop UDP 1G`.

---

## Control-Plane Scaling Benchmarks

Synthetic sparse dual-stack topologies matching Quiver's role model (oversea dual-stack ring/chords + domestic edges + relays with 1 standby) comparing `a0bd85f` (map-based bounded Dijkstra, synchronous `broadcastPeers`/`FibPush`, `RegisterResp` race) against `6482af9` (flat-array hop-DP PCE + debounced diff `PeerSync` + per-session async coalescing writer + race fix).

### 1. PCE `ComputeAll` Scaling (`N = 6 .. 254`)

| `N` | Edges | Pairs | Dir Links | Before Steady (`ms`) | After Steady (`ms`) | Speedup | Before Alloc (`MB`) | After Alloc (`MB`) | After 1s Tick? |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `6` | `4` | `6` | `28` | `0.23` | **`0.02`** | `11.5×` | `0.04` | **`0.01`** | OK (`0.002%`) |
| `20` | `16` | `120` | `164` | `17.63` | **`0.23`** | `76.7×` | `2.91` | **`0.09`** | OK (`0.02%`) |
| `50` | `40` | `780` | `410` | `586.84` | **`2.08`** | `282×` | `60.07` | **`0.62`** | OK (`0.21%`) |
| `100` | `85` | `3,570` | `790` | `5,587.20` | **`4.36`** | **`1,281×`** | `414.98` | **`1.87`** | OK (`0.44%`) |
| `200` | `175` | `15,225` | `1,550` | ~`90,000`+ (aborted) | **`13.16`** | — | — | **`6.34`** | OK (`1.32%`) |
| `254` | `224` | `24,976` | `1,944` | ~`240,000`+ (aborted) | **`20.60`** | — | — | **`13.28`** | OK (`2.06%`) |

### 2. Concurrent mTLS QUIC Controller (`SecP384r1MLKEM1024` + `ML-DSA-65`)

All `N` agents connect simultaneously on startup (thundering herd) with `Warmup = 100ms`, then a primary relay is drained and edge `FibPush` convergence latency is measured (`ulimit -n 4096` for `N=254`).

| `N` | Reg (`ms`) | `PeerSync` Storm (Before → After) | Races (Before → After) | Init FIB (`ms`) | Failover P50 / P99 (`ms`, After) | Before Fail P99 (`ms`) | Heap (`MB`) |
| ---: | ---: | :---: | :---: | ---: | :---: | ---: | ---: |
| `6` | `6.1` | `28` → **`6`** | `0` → **`0`** | `101.5` | **`0.2 / 0.2`** | `0.4` | `5.9` |
| `20` | `21.9` | `232` → **`20`** | `2` → **`0`** | `103.2` | **`1.1 / 1.5`** | `27.2` | `10.0` |
| `50` | `33.7` | `1,332` → **`50`** | `0` → **`0`** | `111.4` | **`4.3 / 5.6`** | `600.0` | `20.1` |
| `100` | `53.3` | `5,244` → **`100`** | `8` → **`0`** | `122.2` | **`9.3 / 11.3`** | `11,182.8` | `35.6` |
| `200` | `92.1` | **`200`** | **`0`** | `149.8` | **`24.9 / 29.8`** | — | `68.0` |
| `254` | `132.4` | **`210`** | **`0`** | `183.8` | **`16.6 / 28.3`** | — | `104.4` |

### Key Control-Plane Fixes
- **Single-source flat-array hop-DP (`internal/pce`)**: Precomputes flat `[256]` node arrays and sorted adjacency/lookup matrices once per `ComputeAll`, replaces map-based bounded Dijkstra with zero-alloc hop-DP (`MaxHops=4`), and memoizes results per source across destinations and backup exclusion keys.
- **`RegisterResp` / `PeerSync` ordering race (`internal/controller`)**: Sends `MsgRegisterResp` on the control stream *before* publishing the session into `s.sessions`, eliminating the race where concurrent `broadcastPeers()` could overtake `RegisterResp`.
- **Debounced diff `PeerSync` & async coalescing writer (`internal/controller`)**: Removes synchronous $O(N^2)$ `broadcastPeers()` from `handleConn`, moves JSON encoding outside `s.mu`, and pushes `PeerSync`/`FibPush` through per-session non-blocking coalescing writer goroutines with a 5s write deadline.
