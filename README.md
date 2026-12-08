# NetShaper v7.1.0

NetShaper is a native, zero-CGO SOCKS5 proxy supervisor and Windows 11 desktop utility written in Go. It manages an adaptive 3-tunnel pool of multiplexed `gh codespace ssh -D` workers behind a single local SOCKS5 endpoint (`127.0.0.1:1080`) for high-jitter, low-speed, aggressive CG-NAT, and low-PMTU networks.

## Overview

Running a raw `gh codespace ssh -D` session directly on unstable or aggressively NATed networks fails in several predictable ways:

- **Silent CG-NAT state drops**: Idle TCP sockets are silently dropped after ~15 seconds without sending a `RST` or `FIN`, leaving half-open zombie tunnels.
- **Relay lane variance**: Individual TCP 5-tuples can land on degraded relay paths (2–4s RTT) while parallel 5-tuples on the same link remain fast (~200–350ms RTT).
- **PMTU blackholing**: Relay endpoints enforcing an effective PMTU of 576 bytes (`20.120.56.11`, `20.250.119.72`, or constrained carrier paths) stall large burst writes unless framing steps down to 8 KiB.
- **Multi-origin browser bursts**: Opening modern web applications spawns dozens of concurrent HTTP/2, SSE, and WebSocket streams that starve naive fixed-slot proxies.
- **API rate limits and WAF lockouts**: Unbounded reconnect loops or simultaneous multi-worker cold starts hammer GitHub's API and trigger HTTP 429 or concurrent VM start HTTP 400 errors.

NetShaper v7.1.0 solves these failure modes with a staggered 3-tunnel supervisory data plane, baseline-normalized 3-way Power-of-Two-Choices (P2C) and anti-flap Sticky routing, a priority-reserved sliding-window GitHub API guard, OS process-job orphan prevention, and a frameless Apple Liquid Glass WebView2 Windows 11 interface.

## Traffic Architecture

```text
+---------------+       +------------------------+       +-----------------------------+
| Local Client  | ----> | NetShaper SOCKS5 Proxy | ----> |  TunnelPool (PoolSize = 3)  |
| (Browser/App) |       |    127.0.0.1:1080      |       |  127.0.0.1:1081 .. :1083    |
+---------------+       +------------------------+       +--------------+--------------+
                                                                        |
                                                    3 outer WAN TCP sockets (RFC 4254 mux)
                                                    up to 64 global / 32 per-worker channels
                                                                        v
                        +------------------------+       +-----------------------------+
                        |       Internet         | <---- |   GitHub Codespace Relay    |
                        |   (Egress via SSH -D)  |       |    (gh codespace ssh -D)    |
                        +------------------------+       +-----------------------------+
```

## Key Capabilities (v7.1.0)

- **Default 3-Tunnel Pool (`PoolSize = 3`) & Staggered Cold-Start**: Boots `tunnel-1` to `HEALTHY` first, then spawns `tunnel-2` and `tunnel-3` sequentially with `WorkerBootStagger` (`2.5s` default) to eliminate concurrent VM-start races and `min_call_spacing` throttles. Clean mid-stagger cancellation joins `launcherWG` strictly before `wg` and `shadowWG`.
- **3-Way P2C Fairness & Anti-Flap Sticky Routing**:
  - **Balanced mode**: Single-snapshot 3-way Power-of-Two-Choices (`~66.7%` rank-1 / `~33.3%` rank-2 / `0%` rank-3 while unsaturated, lossless spillover onto rank-3 at saturation) with Schmitt-trigger hysteresis (`25s` dwell, `30%` rel / `100ms` abs margins).
  - **Sticky mode**: Atomic `stickyAnchor` primary with 2 ranked hot standbys (`ACTIVE`, `BACKUP`, `STANDBY`), non-sticky `capacity_spill`, `120s` dwell / `50%` rel / `250ms` abs / `700ms` usability floor (`0.0/h` false switches over 60h), and `<= 15s` cascading blackhole failover (`T1 -> T2 -> T3`).
- **Single-Concurrent-Eviction Cap & Triple-Degraded Shadow Escape**: At `PoolSize >= 3`, destructive slow-lane evictions serialize to at most 1 replacement in flight (`>= 2` workers always online; additional slow peers soft-divert and log `WORKER_SLOW_LANE_EVICT_DEFERRED`). When all 3 workers degrade on healthy underlay, a `maxOverlap = 1` shadow replacement boots and promotes atomically with zero forced drops on active streams.
- **Auto-Scaled Priority-Reserved GitHub API Guard**: Automatically scales sliding-window budgets to `25 calls / 5m` and `100 calls / 1h` when `PoolSize >= 3` (`18/5m` & `80/1h` when `PoolSize <= 2`) while preserving explicit CLI/env overrides. Reserves `3/5m` & `6/1h` slots exclusively for recovery, refunds pre-network aborts, jitters streak-1 `429` cooldowns across `[60s, 75s]`, and isolates billing-scope `403` errors.
- **Post-Write WAN Liveness & Low-Speed Bufferbloat Survival**: Requires verified `>= 24B` downstream delivery before refreshing `LastWANBytesAt`, attributes real remote RSTs/timeouts while ignoring `StreamErrClientCancel`, and qualifies low-speed (`256–1024 Kbps`) links with `3/5` RTT quorum + `2/3` strict TLS micro-payload checks (`100%` working admission, `0%` dead admission).
- **Adaptive PMTU=576 Framing**: Automatically steps relay buffers from `16 KiB` to `8 KiB` for known constrained relay VIPs (`20.120.56.11`, `20.250.119.72`, or custom CIDRs) and dynamically mid-session on clean-underlay fragmentation signatures.
- **Zero-CGO Apple Liquid Glass Windows 11 UI**: Frameless Win32 + WebView2 host (`CGO_ENABLED=0`, zero external network URLs, strict `connect-src 'none'` CSP) with dynamic 1–4 tunnel cards (`416x616`, Dark & Light themes, `>= 12px` typography floor), Disconnect Bottom Sheet, non-persistent Auto-Disconnect Timer, native drag-select Terminal, Help tab, wait-free `atomic.Pointer` snapshots, and `0` GDI/USER handle leaks (`UT-40`).
- **Read-Only Host Hygiene Diagnostics**: Built-in startup preflight plus standalone `net_hygiene_diag.ps1` with multi-line Defender Firewall rule auditing and zero silent OS mutations.

## Prerequisites

- **Go 1.24+** (pure Go, `CGO_ENABLED=0`, uses `math/rand/v2`; no C compiler or `gcc` required; only needed when building from source)
- **GitHub CLI (`gh`)** installed and available on `PATH`
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11) for desktop GUI mode
- An active GitHub Codespace and authenticated CLI session:

```bash
gh auth login
gh auth refresh -h github.com -s codespace
```

## Quick Start & Build

### Download Pre-Built Binary (Windows 11)

Pre-built `NetShaper.exe` binaries and `SHA256SUMS.txt` checksums are published under **Releases** on GitHub:

1. Download `NetShaper.exe` (and optionally `SHA256SUMS.txt`) from the latest release.
2. Verify the SHA-256 checksum in PowerShell (optional):

```powershell
Get-FileHash .\NetShaper.exe -Algorithm SHA256
```

3. Authenticate GitHub CLI (`gh auth login` + `gh auth refresh -h github.com -s codespace`) and double-click `NetShaper.exe` (or run `.\NetShaper.exe -codespace your-codespace-name`).

### Build from Source — Windows 11 (PowerShell)

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags "-H=windowsgui -s -w -X main.BuildVersion=v7.1.0" -o NetShaper.exe .
.\NetShaper.exe -codespace your-codespace-name
```

### Windows 11 (`cmd.exe`)

```bat
set CGO_ENABLED=0
go build -trimpath -ldflags "-H=windowsgui -s -w -X main.BuildVersion=v7.1.0" -o NetShaper.exe .
NetShaper.exe -codespace your-codespace-name
```

### Headless CLI Mode (Windows / Linux / macOS)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.BuildVersion=v7.1.0" -o netshaper .
./netshaper --headless -codespace your-codespace-name
```

## Usage & Window Lifecycle

- **SOCKS5 Proxy Endpoint**: Configure your browser or local proxy client to use `SOCKS5` at `127.0.0.1:1080` (with remote DNS resolution enabled).
- **Minimize (`_`)**: Hides the window to the Windows system tray, pauses animations, and invokes WebView2 `TrySuspend()` (~0% idle UI CPU).
- **System Tray Menu**: Right-click the tray icon to `Show / Hide NetShaper`, `Start / Stop Tunnel`, `Copy Proxy (127.0.0.1:1080)`, or `Exit NetShaper`.
- **Close (`X`) & Tray `Exit NetShaper`**: Immediately hides the window, removes the tray icon, runs bounded ordered shutdown (sweeping `LocalPort`, all `PoolPorts()`, and any ephemeral shadow ports; optionally stopping the Codespace per Stop Policy), terminates Job Objects, and exits cleanly (`os.Exit(0)`).
- **WAF Guard Budget**: Sliding-window API counters initialize at `0/25 (5m)` and `0/100 (1h)` for `PoolSize = 3` (`0/18` and `0/80` for `PoolSize <= 2`) on each fresh launch and are never persisted to disk.

## Configuration

### Primary CLI Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-codespace` | `NETSHAPER_CODESPACE` | `my-codespace` | Target GitHub Codespace name |
| `-local-port` | `NETSHAPER_LOCAL_PORT` | `1080` | Client-facing local SOCKS5 port |
| `-gh-port` | `NETSHAPER_GH_PORT` | `1081` | Base port for upstream `ssh -D` workers (`1081..1083` at `PoolSize=3`) |
| `-pool-size` | `NETSHAPER_POOL_SIZE` | `3` | Parallel upstream SSH tunnel workers (`1..4`, recommended `2..3`) |
| `-worker-boot-stagger` | `NETSHAPER_WORKER_BOOT_STAGGER` | `2.5s` | Cold-start stagger delay before spawning each secondary worker after `tunnel-1` is healthy |
| `-routing-profile` | `NETSHAPER_ROUTING_PROFILE` | `balanced` | Upstream routing profile (`balanced` or `sticky`) |
| `-max-conns` | `NETSHAPER_MAX_CONNS` | `64` | Global max concurrent multiplexed SSH channels |
| `-per-tunnel-max-conns` | `NETSHAPER_PER_TUNNEL_MAX_CONNS` | `32` | Max concurrent SSH channels per worker |
| `-max-queued-conns` | `NETSHAPER_MAX_QUEUED_CONNS` | `128` | Bounded burst wait queue depth |
| `-pmtu576-copy-buffer-bytes` | `NETSHAPER_PMTU576_COPY_BUFFER_BYTES` | `8192` | Adaptive copy buffer size for PMTU=576 relay VIPs / dynamic fallback |
| `-tcp-keepalive` | `NETSHAPER_TCP_KEEPALIVE` | `8s` | TCP keepalive period (strictly `< 15s` CG-NAT drop) |
| `-ssh-alive-interval` | `NETSHAPER_SSH_ALIVE_INTERVAL` | `10` | OpenSSH `ServerAliveInterval` in seconds |
| `-ssh-alive-count-max` | `NETSHAPER_SSH_ALIVE_COUNT_MAX` | `3` | Missed SSH keepalives before disconnect |
| `-streaming-pressure-idle-timeout` | `NETSHAPER_STREAMING_PRESSURE_IDLE_TIMEOUT` | `20s` | Pressure idle timeout for established streams (`< 25s` semaphore wait) |
| `-semaphore-wait` | `NETSHAPER_SEMAPHORE_WAIT` | `25s` | Max queue wait time for an upstream slot |
| `-gh-max-calls-5m` | `NETSHAPER_GH_MAX_CALLS_5M` | `18` (`25` effective at `Pool>=3`) | Sliding 5-minute GitHub CLI invocation cap (explicit overrides preserved) |
| `-gh-max-calls-hour` | `NETSHAPER_GH_MAX_CALLS_HOUR` | `80` (`100` effective at `Pool>=3`) | Sliding 60-minute GitHub CLI invocation cap (explicit overrides preserved) |
| `-gh-min-call-spacing` | `NETSHAPER_GH_MIN_CALL_SPACING` | `2s` | Minimum spacing between consecutive `gh` calls |
| `-hysteresis-dwell-window` | `NETSHAPER_HYSTERESIS_DWELL_WINDOW` | `25s` | Continuous dwell time before balanced routing mode/primary change |
| `-stop-on-exit` | `NETSHAPER_STOP_ON_EXIT` | `true` | Run `gh codespace stop` on shutdown if a worker reached `HEALTHY` or woke VM |
| `--headless` | `NETSHAPER_HEADLESS` | `false` | Run in headless terminal mode without launching the GUI |

Run `NetShaper.exe -h` for the full flag list.

### UI Persistence (`netshaper_ui.json`) & Precedence

When using the desktop UI, preferences (`codespace_name`, `minimize_to_tray`, `last_account`, `stop_policy`, `routing_profile`, `theme`) are saved beside the executable in `netshaper_ui.json`. Auto-disconnect timers are strictly non-persistent across restarts.

**Precedence rule**: Passing `-codespace` on the command line or setting `NETSHAPER_CODESPACE` sets `CodespaceExplicit=true` and overrides the saved value in `netshaper_ui.json` for that session.

## Testing & Verification

### Go Test Suite (177 Tests across Core, Windows UI, and Stage 1–3)

```powershell
$env:CGO_ENABLED = "0"
go vet ./...
go test -v -count=1 ./...
```

On Windows, `UT-40` (`ui_stress_windows_test.go`) runs a real Win32/WebView2 host stress soak (`240` DPI transitions, `50` tray cycles, `26` Dark/Light DWM toggles, `15` `TaskbarCreated` recoveries, and dual-cycle `GetGuiResources` verification asserting `GDI delta == 0, USER delta == 0`).

### Static Audit, Simulations & Read-Only Network Hygiene

```powershell
python -X utf8 verify_static.py
python -X utf8 stage3_sim_verify.py
python -X utf8 stage2_sim_verify.py
python -X utf8 stage1_sim_verify.py
powershell -NoProfile -ExecutionPolicy Bypass -File net_hygiene_diag.ps1
```

## Architecture

- [ARCHITECTURE.md](./ARCHITECTURE.md) — State machines, 3-tunnel routing math, shadow overlap, deadlock-freedom proofs, and WebView2 IPC architecture.

## License

This project is licensed under the MIT License. See [LICENSE](./LICENSE).
