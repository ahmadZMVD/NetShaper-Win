# NetShaper

NetShaper is a zero-CGO Go desktop utility and SOCKS5 proxy supervisor for Windows 11. It manages a pool of staggered `gh codespace ssh -D` tunnels behind a single local SOCKS5 endpoint (`127.0.0.1:1080`) so connections stay usable on high-jitter links, cellular networks with DNS tampering or SNI inspection, aggressive CG-NAT timeouts, and constrained PMTU paths.

## Why It Exists

Running a plain `gh codespace ssh -D` session directly on unstable or filtered networks usually breaks down in a few recurring ways:

- **DNS poisoning and blocked DoH**: ISP resolvers return sinkhole IPs for GitHub and Azure relay domains, while plain unfragmented TLS connections to public DoH servers get reset or injected with non-TLS responses.
- **SNI inspection on relay handshakes**: Standard single-record TLS ClientHello packets to cloud relay endpoints stall or reset on mobile carriers.
- **Silent CG-NAT drops**: Idle TCP sockets disappear after ~15 seconds without a `FIN` or `RST`, leaving zombie tunnels until manually restarted.
- **Relay lane variance and low PMTU**: One TCP 5-tuple can sit at 1500+ ms RTT with packet loss while a parallel tunnel on the same link runs at 300 ms. Some relay VIPs also drop large writes unless framing steps down to 1420 B or 8 KiB.
- **GitHub API rate limits**: Naive reconnect loops burn through GitHub's API budget and trigger HTTP 429 cooldowns or concurrent Codespace start errors.

NetShaper handles these layers locally in pure Go: a managed IP-bootstrapped DoH and TLS framing bridge for `gh`/`ssh`, a 3-tunnel adaptive pool with hysteresis and automatic failover, a sliding-window GitHub API guard, Windows Job Object cleanup, and a native WebView2 GUI that runs without spawning console windows.

## Architecture Overview

```text
Local Client (Browser / App)
        |
        v
NetShaper Local SOCKS5 (127.0.0.1:1080)
        |
        +---> Adaptive 3-Tunnel Pool (127.0.0.1:1081 .. :1083)
        |         |
        |         v
        |     LocalTransportBridge (loopback HTTPS_PROXY)
        |         |-- Tiered IP-DoH Pool (Fragmented TLS) + Layer-2 Fallback
        |         |-- Early-Byte TLS ClientHello Framing (Split2B -> S15/S16)
        |         v
        |     3 Staggered gh codespace ssh -D Workers (Windows Job Object)
        |         |
        |         v
        +---> GitHub Codespace Relay ---> Internet
```

## What's New in v7.2.2

- **Fragmented IP-DoH Resolver Pool**: Bootstraps DNS directly over IP endpoints (`Cloudflare`, `Quad9`, `Google`, and corrected `OpenDNS 146.112.41.2`) with proper HTTP authority headers and fragmented TLS handshakes, backed by an automatic Layer-2 fallback (`Electro`, `Shecan`) when DoH is unreachable.
- **Early-Byte TLS ClientHello Framing**: Supports proactive early-byte record splitting (`Split2B`, `Split1B`, `Split5B`, `Delay2`, `S15`, `S16`, `Multi8`) while keeping Go's default TLS curve preferences intact for Azure relay compatibility.
- **Cellular Survival Controls in the GUI**: All managed transport, DoH, TLS framing, adaptive flow budget, upload pacing (`1420 B`), health confirmation, and region scoring flags are wired into the **Account** tab, including a one-click **Iran Cellular Preset**.
- **Zero-Console Windows GUI**: Compiled as a native `WINDOWS_GUI` binary (`kernel32.dll` import hygiene, no MinGW runtime dependencies). Every child process runs hidden via `CREATE_NO_WINDOW`, and GitHub browser login displays the device code inside the local UI instead of popping open a terminal window.
- **Same-Subnet Network Handoff & Longer Cellular Deadlines**: Handles Wi-Fi to cellular switches cleanly (even across matching private subnets) and raises cold handshake/first-byte deadlines (`7–8s`) so cellular TCP SYN retransmissions do not trigger false disconnects.
- **Privacy-Safe Log Exports**: Active logs and exported diagnostic bundles redact usernames, tokens, ephemeral login codes, and Codespace identifiers automatically.

## Core Features

- **Staggered 3-Tunnel Pool (`PoolSize = 3`)**: Brings `tunnel-1` online first, then boots `tunnel-2` and `tunnel-3` with a configurable stagger (`2.5s`) to avoid concurrent VM-start races.
- **Balanced & Sticky Routing**: Supports 3-way Power-of-Two-Choices (P2C) load balancing and Sticky primary routing with ranked hot standbys (`ACTIVE`, `BACKUP`, `STANDBY`), Schmitt-trigger hysteresis, `lossy_peer_avoided` auto-switching, and cascading failover.
- **GitHub API WAF Guard**: Tracks 5-minute and 1-hour call budgets (`25/5m` and `100/1h` at `PoolSize >= 3`), reserves emergency recovery slots, refunds pre-network aborts, and applies jittered cooldowns on HTTP 429.
- **Bounded Shutdown & Orphan Prevention**: Uses Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and ordered port cleanup so closing the app never leaves background `ssh.exe` or `gh.exe` processes behind.
- **Frameless Windows 11 WebView2 UI**: Light and dark themes, live tunnel status cards, copyable terminal view, auto-disconnect timer, system tray controls, and `TrySuspend()` idle behavior when minimized to tray.

## Requirements

- **Windows 11 (x64)** with Microsoft Edge WebView2 Runtime (pre-installed on Windows 11)
- **GitHub CLI (`gh`)** installed and available on `PATH`
- **Go 1.24+** (only required if building from source; `CGO_ENABLED=0`, no C compiler needed for release builds)
- A GitHub account with a Codespace and authenticated CLI session:

```powershell
gh auth login
gh auth refresh -h github.com -s codespace
```

## Download or Build

### Prebuilt Binary

Download `NetShaper.exe` and `SHA256SUMS.txt` from the [Releases](https://github.com/ahmadZMVD/NetShaper-Win/releases) page, then verify the hash in PowerShell:

```powershell
Get-FileHash .\NetShaper.exe -Algorithm SHA256
```

### Build from Source (Windows PowerShell)

```powershell
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags "-H=windowsgui -s -w -X main.BuildVersion=v7.2.2" -o NetShaper.exe .
.\NetShaper.exe
```

### Headless Mode (Windows / Linux / macOS)

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.BuildVersion=v7.2.2" -o netshaper .
./netshaper --headless -codespace your-codespace-name
```

## Basic Usage

1. Launch `NetShaper.exe` and open the **Account** tab to select or enter your Codespace name.
2. On standard Wi-Fi, the default settings work out of the box. On restricted cellular networks, open **Transport & Cellular Survival** under **Account** and click **Iran Cellular Preset** (enable **Diagnostic Telemetry** if you want detailed transport logs).
3. Point your browser or local proxy client to `SOCKS5` at `127.0.0.1:1080` with remote DNS enabled.
4. Minimizing hides the window to the system tray (`~0%` idle UI CPU). Right-click the tray icon to toggle the tunnel, copy the proxy address, or exit cleanly.

## Configuration Reference

All common options can be set in the GUI, via CLI flags, or via environment variables. Run `NetShaper.exe -h` for the complete list.

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `-codespace` | `NETSHAPER_CODESPACE` | `my-codespace` | Target GitHub Codespace name |
| `-local-port` | `NETSHAPER_LOCAL_PORT` | `1080` | Local SOCKS5 listen port |
| `-gh-port` | `NETSHAPER_GH_PORT` | `1081` | Base port for upstream `ssh -D` workers |
| `-pool-size` | `NETSHAPER_POOL_SIZE` | `3` | Parallel SSH tunnel workers (`1..4`) |
| `-worker-boot-stagger` | `NETSHAPER_WORKER_BOOT_STAGGER` | `2.5s` | Delay between starting secondary workers |
| `-routing-profile` | `NETSHAPER_ROUTING_PROFILE` | `balanced` | Routing mode (`balanced` or `sticky`) |
| `-max-conns` | `NETSHAPER_MAX_CONNS` | `64` | Global max concurrent SSH channels |
| `-per-tunnel-max-conns` | `NETSHAPER_PER_TUNNEL_MAX_CONNS` | `32` | Max concurrent SSH channels per worker |
| `-managed-transport` | `NETSHAPER_MANAGED_TRANSPORT` | `true` | Route `gh`/`ssh` control plane through `LocalTransportBridge` |
| `-compat-tls-framing` | `NETSHAPER_COMPAT_TLS_FRAMING` | `true` | Enable early-byte TLS ClientHello framing ladder |
| `-doh-resolver-pool` | `NETSHAPER_DOH_RESOLVER_POOL` | `true` | Use IP-bootstrapped fragmented DoH resolver pool |
| `-stop-on-exit` | `NETSHAPER_STOP_ON_EXIT` | `true` | Stop Codespace on exit if this session started it |
| `--headless` | `NETSHAPER_HEADLESS` | `false` | Run without launching the desktop GUI |

## Testing

```powershell
$env:CGO_ENABLED = "0"
go vet ./...
go test -count=1 ./...
```

With a C toolchain installed (`gcc`), the full race detector suite also passes:

```powershell
$env:CGO_ENABLED = "1"
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
