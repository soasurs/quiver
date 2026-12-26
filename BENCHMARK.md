# Quiver Data-Plane Benchmarks

Local container benchmarks comparing Quiver's post-quantum AEAD-over-UDP data plane (`AES-256-GCM`) across three commits and against Linux kernel WireGuard and raw Docker `veth`.

## Highlights (`c9a0a41`)

- **1-hop TCP**: **`5,388.5 Mbps`** (1-stream, `retr 1`, **`+81.5%`** vs `62d86fb`) / **`5,801.9 Mbps`** (4-stream, `retr 32`, **`+97.6%`** vs `62d86fb`, **`2.39×`** kernel WireGuard's `2,425.4 Mbps`).
- **1-hop UDP `-b 0` (`1200B`, `-w 4M`)**: **`3,637.0 Mbps`** (1-stream) / **`3,922.0 Mbps`** (2-stream), with receiver CPU reduced from `77.1%` (`62d86fb`) and `74.2%` (`1ebfc01`) to **`54.4%`** (`c9a0a41`).
- **2-hop Zero-TUN Relay TCP**: **`3,910.6 Mbps`** (1-stream, `retr 0`, **`+97.5%`** vs `62d86fb`) / **`3,779.1 Mbps`** (4-stream, **`+84.9%`**).
- **2-hop Zero-TUN Relay UDP `-b 0` (`1200B`)**: **`3,106.8 Mbps`** (**`+27.6%`** vs `62d86fb`).
- **Port-Forward (`:22391`) + 2-hop Relay TCP**: **`3,767.9 Mbps`** (1-stream, **`+79.2%`**) / **`3,644.7 Mbps`** (4-stream, **`+70.6%`**).
- **Checksum integrity**: `IpInHdrErrors = 0`, `TcpInCsumErrors = 0`, and `UdpInCsumErrors = 0` on both edge nodes.

## Test Environment & Topology

- **Host**: OrbStack Linux VM (`linux/arm64`, 12 vCPU, Kernel `7.2.12`, ARMv8 AES-NI/PMULL).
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

| Scenario | Mode | `62d86fb` | `1ebfc01` | `c9a0a41` | `c9a0a41` CPU / PPS |
| :--- | :--- | ---: | ---: | ---: | :--- |
| 1-hop Direct | TCP 1-stream | `2,968.9` (`retr 52`, a:`59.1%` u16.7/s42.4, b:`54.9%`, `qv0` TX `285.7k`) | `5,093.3` (`retr 5`, a:`86.7%` u28.6/s58.1, b:`79.4%` u29.4/s50.1, `qv0` TX `14.0k`) | **`5,388.5`** (`retr 1`) | a:`86.9%` (u28.1/s58.8), b:`81.3%` (u29.6/s51.7), `qv0` TX `13.9k` |
| 1-hop Direct | TCP 4-stream | `2,936.2` (`retr 2123`, a:`57.6%`, b:`56.6%`) | `5,557.7` (`retr 29`, a:`97.8%` u32.3/s65.4, b:`91.6%` u32.1/s59.5) | **`5,801.9`** (`retr 32`) | a:`95.9%` (u31.7/s64.2), b:`89.4%` (u30.9/s58.4), `qv0` TX `15.9k` |
| 1-hop Direct | UDP `-b 0` (default `212KB` buf) | `3,491.5` (a:`91.7%` u28.6/s63.1, b:`77.1%` u26.7/s50.5) | `2,667.2` (a:`84.5%` u29.6/s54.8, b:`74.2%` u36.6/s37.5) | **`3,249.2`*** | a:`80.9%` (u28.8/s52.2), b:`53.5%` (u19.8/s33.7), `364.9k pps` |
| 1-hop Direct | UDP `-b 0 -w 4M` | — | — | **`3,637.0`** | a:`82.0%`, b:`54.4%`, a_tx `363.9k/s`, b_rx `363.4k/s`, `UdpRcvbufErrors=4,607` |
| 1-hop Direct | UDP `-b 0 -w 4M -P 2` | — | — | **`3,922.0`** | a:`86.6%`, b:`67.5%`, a_tx `398.0k/s`, b_rx `394.2k/s` |
| 1-hop Direct | UDP `2G -w 4M` | — | `1,768.1` (loss `11.55%`, a:`37.5%`, b:`35.2%`) | **`1,880.8`** (loss `5.90%`) | a:`31.2%`, b:`23.4%`, `187.6k pps` |
| 1-hop Direct | UDP `4G -w 4M` | — | — | **`2,422.2`**† (loss `39.42%`) | a:`39.3%`, b:`30.5%`, `242.1k pps` |
| 2-hop Relay | TCP 1-stream | `1,980.0` (`retr 80`, a:`40.4%`, r:`47.1%`, b:`39.1%`) | `3,869.3` (`retr 174`, a:`65.4%`, r:`76.7%`, b:`61.9%`, r:`423.3k`) | **`3,910.6`** (`retr 0`) | a:`65.1%`, r:`75.6%`, b:`59.3%`, r:`424.1k pps` |
| 2-hop Relay | TCP 4-stream | `2,043.5` (`retr 965`, a:`42.0%`, r:`48.3%`, b:`41.4%`) | `3,707.7` (`retr 691`, a:`66.8%`, r:`80.2%`, b:`64.5%`) | **`3,779.1`** (`retr 936`) | a:`65.7%`, r:`78.1%`, b:`60.7%`, r:`415.9k pps` |
| 2-hop Relay | UDP `-b 0` | `2,433.9` (a:`93.3%`, r:`87.9%`, b:`62.9%`) | `2,844.1` (a:`95.9%`, r:`76.1%`, b:`52.4%`) | **`3,106.8`** | a:`99.9%`, r:`82.9%`, b:`55.1%`, a_tx `449.8k`, r_tx `396.6k`, b_rx `396.0k` |
| PF `:22391` + 2-hop | TCP 1-stream | `2,102.5` (`retr 1`, a:`51.5%`, r:`51.7%`, b:`41.0%`) | `3,610.0` (`retr 104`, a:`63.7%`, r:`72.4%`, b:`57.7%`) | **`3,767.9`** (`retr 125`) | a:`63.6%`, r:`71.4%`, b:`56.3%` |
| PF `:22391` + 2-hop | TCP 4-stream | `2,136.2` (`retr 451`, a:`57.1%`, r:`53.8%`, b:`46.7%`) | `3,670.1` (`retr 83`, a:`73.6%`, r:`82.7%`, b:`64.9%`) | **`3,644.7`** (`retr 499`) | a:`72.5%`, r:`82.4%`, b:`62.6%` |
| PF `:22391` + 2-hop | UDP `1G -w 4M` | `999.5` (r:`29.7%`, default buf loss `10.28%`) | `994.3` (loss `0.49%`, a:`37.6%`, r:`23.0%`, b:`18.4%`) | **`995.2`** (loss `0.40%`) | a:`34.9%`, r:`23.8%`, b:`18.2%` |

\* On the repeat default-buffer trial (`3,120.8 Mbps`, a:`79.5%`, b:`51.1%`), `qv0 rx_dropped=0` while `iperf3 -s`'s default `212KB` UDP socket buffer recorded **`UdpRcvbufErrors=242,196`**.  
† Follow-up `4G -w 4M` run achieved **`2,582.6 Mbps`** (a:`43.4%`, b:`32.1%`, `UdpRcvbufErrors=0`).

## Key Findings & Optimization Notes

1. **GSO/GRO syscall amortization**: Enabling `IFF_VNET_HDR` dropped sender `qv0` read rate on 1-hop TCP 1-stream from **`285.7k pps`** to **`13.9k pps`** (~20× fewer TUN syscalls). Combined with ARMv8 AES-NI/PMULL and batched `recvmmsg`/`sendmmsg`, Quiver nearly doubled its baseline TCP throughput and reached `2.39×` kernel WireGuard (`wg0`, which uses single-packet TUN/crypto paths on this workload).
2. **Eliminating 65.5 KB `groFlow` `memclr`**: An early draft of `1ebfc01` initialized `c.flows[newSlot] = groFlow{...}`, which zeroed the embedded `[VirtioNetHdrSize + 65535]byte` buffer on every new slot, pinning receiver user CPU at `u66.2%` and capping TCP at `2.79 Gbps`. Assigning scalar fields individually immediately raised 1-hop TCP to `5.09–5.56 Gbps`.
3. **Fixing the `1ebfc01` 1-hop non-GSO UDP regression**:
   - `1ebfc01` regressed 1-hop UDP `-b 0` from `3,491.5` to `2,667.2 Mbps` because `linuxTUN.ReadBatch` performed only one `file.Read` per batch for non-GSO packets (causing `sendmmsg(1)`) and `tcpGROCoalescer.coalesceBatch` scanned all 16 × 65 KB-strided `flows` slots even for pure-UDP traffic (raising `edge-b` user CPU to `u36.6%`).
   - `c9a0a41` fixed both with a non-blocking `rawConn.Read` drain loop (up to 64 queued non-GSO packets per batch) and an `activeMask uint16` + fast non-TCP bypass, cutting `edge-b` user CPU nearly in half (`u36.6% -> u19.8%`) and total CPU from `74.2%` to `53.5%`.
   - Under `iperf3 -s`'s default `212KB` UDP receive buffer, faster 64-packet bursts overflowed the test server's socket buffer (`UdpRcvbufErrors=242,196`, `qv0 rx_dropped=0`). Passing `-w 4M` lifted delivered 1-hop UDP `-b 0` throughput to **`3,637.0 Mbps`** (`-P 2`: **`3,922.0 Mbps`**).
   - On paced UDP tests (`2G`/`4G -w 4M`), drops occurred at the sender `qv0` queue (`tx_dropped` under default `txqueuelen`) before entering Quiver (`UdpRcvbufErrors=0` on `4G`).
4. **Zero-TUN relay efficiency**: In 2-hop mode, `qv-relay` forwards encrypted frames in place with zero TUN overhead and zero re-encryption, sustaining **`424.1k pps`** at `75.6%` of a single vCPU.
5. **Checksum correctness**: After all benchmark runs, `nstat -az` confirmed zero `IpInHdrErrors`, `TcpInCsumErrors`, and `UdpInCsumErrors` on both `qv-edge-a` and `qv-edge-b`.

---

## Control-Plane Scaling Benchmarks

Synthetic sparse dual-stack topologies matching Quiver's role model (oversea dual-stack ring/chords + domestic edges + relays with 1 standby) comparing `a0bd85f` (map-based bounded Dijkstra, synchronous `broadcastPeers`/`FibPush`, `RegisterResp` race) against the flat-array hop-DP PCE + debounced diff `PeerSync` + per-session async coalescing writer + race fix.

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

