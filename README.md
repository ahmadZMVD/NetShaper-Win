# NetShaper for Windows

NetShaper is a single-binary, zero-CGO Go desktop utility and proxy supervisor for Windows 11 (x64). It maintains an adaptive three-tunnel pool of `gh codespace ssh -D` workers behind local HTTP (`127.0.0.1:1084`) and SOCKS5 (`127.0.0.1:1080`) listeners, with optional no-admin Windows System Proxy integration and built-in Iran/LAN bypass routing.

## Why NetShaper Exists

Running a raw `gh codespace ssh -D` tunnel on unstable Wi-Fi, cellular hotspots, or aggressive CG-NAT links breaks down in predictable ways:

- **Silent NAT timeouts:** Idle TCP sessions drop after ~15 seconds without a `RST` or `FIN`, leaving a dead local port until restarted manually.
- **Relay lane variance:** One SSH connection can land on a congested 2-4 second RTT path while another parallel connection on the same link stays around 200-350 ms.
- **Low-PMTU stalls:** Constrained carrier and relay links with an effective 576-byte PMTU stall burst writes unless frame sizing adapts.
- **API rate-limit lockouts:** Naive reconnect loops or simultaneous worker startups trigger GitHub HTTP 429 or concurrent VM-start errors.
- **Manual proxy friction:** Configuring per-app SOCKS5 settings on Windows is tedious, while leaving a static system proxy behind after a crash breaks normal browsing.

NetShaper handles these failure modes automatically from a portable executable with a native WebView2 interface.

## Traffic Architecture

```text
Browser / Desktop App
        |
        +---> 127.0.0.1:1084 (Native HTTP / HTTPS CONNECT Proxy)
        |           |
        |           +---> Direct (LAN, .local, .ir, domestic services, custom bypass)
        |           |
        |           +---> 127.0.0.1:1080 (Local SOCKS5 Multiplexer)
        |                       |
App with SOCKS5 ----------------+
                                |
                                v
                  TunnelPool (3 SSH Workers)
                  127.0.0.1:1081 .. :1083
                                |
                                v
                   GitHub Codespace Relay
                   (gh codespace ssh -D)
```

- `127.0.0.1:1084`: Native HTTP/1.1 proxy with `CONNECT` (HTTPS) and WebSocket `101` upgrade support. Enforces bypass rules, loop protection, and connection admission limits (`256` total, `64` slots reserved for direct traffic so tunneled congestion cannot stall local or domestic sites).
- `127.0.0.1:1080`: Local SOCKS5 endpoint for applications that configure their own proxy. Enable remote DNS in the client when available.
- `127.0.0.1:1081`-`1083`: Private loopback worker ports used internally by the tunnel pool. Keep these ports free.

## Features

- **Tri-Lane Tunnel Pool (`PoolSize = 3`):** Boots `tunnel-1` to `HEALTHY` first, then staggers `tunnel-2` and `tunnel-3` to avoid concurrent VM-start races. Supports **Balanced** (3-way Power-of-Two-Choices with hysteresis) and **Sticky** (single-lane stability with automatic failover) routing modes.
- **No-Admin Windows System Proxy:** One-click globe toggle under the Timer on Home (or **Auto System Proxy** in Settings). Applies per-user WinINet LAN settings only while the tunnel is healthy and never requires UAC elevation.
- **Crash-Safe WinINet Recovery:** Records your previous Windows proxy and PAC settings in a two-phase local journal (`%AppData%\NetShaper\proxy_restore_state.json`) with process PID + creation-time ownership checks. If another proxy or PAC script is active, NetShaper asks before temporarily replacing it. On disconnect, exit, Windows logoff, or relaunch after an abrupt crash, it restores your original settings without overwriting unrelated edits made by other apps.
- **Smart Iran & LAN Bypass:** Enabled by default. Private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local, `.local`, `.lan`, `home.arpa`), `.ir` domains, and common domestic services connect directly. Add up to `1024` custom domain suffixes or CIDRs in **Settings -> Custom Bypass & Endpoints**.
- **Guided GitHub Sign-In (`Switch Account`):** Single-step `gh auth login` with the `codespace` scope, automatic clipboard copy of the one-time device code, browser handoff to `github.com/login/device`, and instant cancellation.
- **Transport & Cellular Survival Controls:** Optional managed TLS/DoH bridge, ClientHello split framing, adaptive concurrency governor, dynamic PMTU-576 step-down, slow-lane soft draining, and GitHub API sliding-window guard.
- **Desktop Controls & Privacy:** Auto-disconnect timer, on-disconnect Codespace policy (`Ask`, `Stop`, `Keep`), on-demand quota check, Windows system tray quick controls, light/dark themes, and privacy-redacted structured log export.

## Release History

### v7.3.0
- Added native pure-Go HTTP/HTTPS proxy listener on `127.0.0.1:1084` (configurable via `--http-port`) with `CONNECT`, WebSocket upgrade, request-smuggling rejection, and DNS-rebinding protection.
- Added no-admin Windows System Proxy manager (`WinINet`) with two-phase crash-recovery journal, foreign-proxy consent prompt, startup orphan recovery, Windows logoff handling, and **Repair Windows Proxy** controls in Settings and the system tray.
- Added **Bypass Iran & LAN** routing policy (server-side and Windows `ProxyOverride`) plus custom domain/CIDR bypass editor.
- Rebuilt **Switch Account** into a single-step device login flow with Windows clipboard copy, direct browser launch, live phase status, and cancellation.
- Fixed DoH `FramingSplit2` plaintext `HTTP/` retry handling (`managed_tls.go`) and routed all control `gh` commands through the managed transport bridge when enabled.
- Updated UI: renamed **Account** tab to **Settings**, added icon-only System Proxy globe under Timer, live proxy health/reset pill on Home, **Tri-lane** 3-rail traffic animation, moved **Check Quota** under **Stop Server**, and added Step 6 (**System Proxy & TUN Mode**) in Help.

### v7.2.2
- Added resilient managed transport layer, DoH/DNS multi-tier resolver fallback, TLS ClientHello framing strategies, and cellular survival presets.
- Hardened telemetry redaction (`privacy_version: 2`) across live logs, rotated `.jsonl.gz` archives, and diagnostic exports.
- Added deterministic zero-CGO PE binary hygiene verification (`asInvoker`, minimal imports).

### v7.2.1
- Added **Transport & Cellular Survival** settings panel with accessible toggle switches and persistent portable preferences.
- Improved Codespace quota reporting and billing-limit guardrails.

### v7.1.0
- Introduced default 3-tunnel staggered pool (`1081`-`1083`), 3-way P2C Balanced and anti-flap Sticky routing, slow-lane soft draining, and dynamic PMTU-576 mitigation.
- Added WebView2 Windows 11 desktop shell, auto-disconnect timer, tray menu, and OS Job Object child-process cleanup.

## Requirements

- **OS:** Windows 11 x64 (or Windows 10 x64 with Microsoft Edge WebView2 Runtime installed)
- **GitHub CLI (`gh`):** Installed and available in `PATH` ([cli.github.com](https://cli.github.com/))
- **Windows OpenSSH Client (`ssh.exe`):** Included by default on Windows 10/11
- **GitHub Account:** With access to at least one GitHub Codespace you own

## Installation and First Connection

1. Download `NetShaper.exe` and `SHA256SUMS.txt` from the [Releases](https://github.com/ahmadZMVD/NetShaper-Win/releases) page.
2. Verify the download hash in PowerShell:

```powershell
Get-FileHash .\NetShaper.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

3. Place `NetShaper.exe` in its own folder (it is portable and creates `ui_config.json` next to the executable, or in `%AppData%\NetShaper` if the folder is read-only) and launch it.
4. Open **Settings** and click **Switch Account**. NetShaper copies the one-time code to your clipboard and opens `https://github.com/login/device`. Paste the code and approve the `codespace` scope.
5. Start or select a Codespace you own, paste its name into **Settings -> Codespace**, and click **Apply**.
6. Go to **Home** and press the power button. Wait until the tunnel pool connects.
7. Click the **globe icon** below the Timer (or toggle **Auto System Proxy** in **Settings**) to route Windows browsers and desktop apps through NetShaper automatically. Click the globe again to return to manual mode.

> Only approve GitHub device sign-ins that you started. GitHub's terms of service, organization policies, and Codespaces usage quotas apply.

## Using With Browsers, Apps, and External TUN Clients

- **Chrome / Edge / System-aware apps:** Work automatically when **Auto System Proxy** is active.
- **Firefox / Telegram / VS Code / Extensions:** Either set them to follow system proxy settings, or point them manually to `127.0.0.1:1084` (HTTP) or `127.0.0.1:1080` (SOCKS5). Copy either address from **Settings -> Custom Bypass & Endpoints**.
- **Games, CLI tools, and apps that ignore Windows proxy settings (External TUN Mode):**
  1. Connect NetShaper with **System Proxy turned OFF**.
  2. In `v2rayN`, `sing-box`, or `Hiddify`, add a `SOCKS5` outbound pointing to `127.0.0.1:1080`.
  3. Add direct process bypass rules for `NetShaper.exe`, `gh.exe`, and `ssh.exe` before enabling TUN to prevent routing loops.
  4. Note: SSH `-D` tunnels carry **TCP only** (no native UDP). Native TUN is planned for a future release.

## Configuration and CLI Flags

Common optional command-line flags when launching `NetShaper.exe`:

| Flag | Default | Description |
| --- | --- | --- |
| `--http-port` | `1084` | Loopback HTTP/HTTPS proxy port (must not overlap `1080`-`1083` or `10808`). |
| `--local-port` | `1080` | Loopback SOCKS5 multiplexer port. |
| `--pool-size` | `3` | Number of SSH tunnel workers (`1`-`3`). |
| `--version` | - | Print build version and exit. |

Preferences are saved in `ui_config.json` (existing `netshaper_ui.json` files from `v7.2.x` are read automatically on upgrade).

## Recovery and Troubleshooting

- **Another VPN or PAC script is active:** NetShaper detects existing Windows proxy settings and prompts before temporarily replacing them. Declining keeps your existing settings untouched.
- **Abrupt crash or power loss while System Proxy was active:** Reopen `NetShaper.exe` once to run automatic startup recovery, or open **Settings -> Custom Bypass & Endpoints -> Repair Windows Proxy** (also available from the system tray right-click menu).
- **Keep recovery state private:** `%AppData%\NetShaper\proxy_restore_state.json` stores your pre-existing proxy/PAC settings during an active session; do not share it publicly.
- **Disconnecting vs. stopping compute:** Disconnecting closes the local tunnels, while the remote Codespace may stay running depending on **Settings -> Preferences -> On Disconnect** (`Ask`, `Stop`, or `Keep`). Use **Stop Server** to shut down the remote VM immediately and save core-hours.

## Building From Source

Requires Windows 10/11 x64 and Go `1.27.1` (matching `.github/workflows/release.yml`):

```powershell
$env:CGO_ENABLED = '0'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'

go vet ./...
go test -count=1 ./...
go build -trimpath -buildvcs=false -ldflags="-H=windowsgui -s -w -X main.BuildVersion=v7.3.0" -o NetShaper.exe .
Get-FileHash .\NetShaper.exe -Algorithm SHA256
```

Pushing an annotated version tag (`v*`, such as `v7.3.0`) triggers `.github/workflows/release.yml` on `windows-latest`, which runs `go vet`, builds `NetShaper.exe` with `CGO_ENABLED=0`, executes the full test suite including PE binary hygiene checks, generates `SHA256SUMS.txt`, and publishes both assets to GitHub Releases.

## License

MIT License. See [LICENSE](LICENSE).
