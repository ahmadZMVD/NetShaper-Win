# NetShaper Architecture (v7.1.0)

This document details the internal state machines, 3-tunnel routing mathematics, shadow-overlap recovery, data-plane concurrency controls, Win32/WebView2 zero-lock UI isolation model, and priority-reserved GitHub API safeguards in **NetShaper v7.1.0**.

---

## 1. Subsystem Topology & State Machines

NetShaper separates lifecycle orchestration, 3-worker tunnel supervision, multiplexed TCP relaying, and Apple Liquid Glass WebView2 UI presentation into isolated layers:

```text
+-------------------------------------------------------------------+
| UI Layer (ui_windows.go / webview2_windows.go / ui_assets/*) - T0 |
|  - Frameless Win32 + WebView2 host; connect-src 'none' CSP        |
|  - Wait-free reads only (AtomicTelemetry / CachedSnapshot)        |
|  - Dynamic 1..4 tunnel cards (default 3); TrySuspend() in tray    |
+-------------------------------+-----------------------------------+
                                | Typed JSON IPC / Atomic Snapshot
                                v
+-------------------------------------------------------------------+
| Bridge (ui_bridge.go) - SessionController                         |
|  - Serialized lifecycleWorker FSM + non-persistent timerWorker    |
|  - 1Hz snapshotPublisher; SmartTerminalBuffer (2500 lines O(1))   |
+-------------------------------+-----------------------------------+
                                |
                                v
+-------------------------------------------------------------------+
| Supervisor (supervisor.go, BuildVersion = "v7.1.0")               |
|  - ProcessJob (KILL_ON_JOB_CLOSE), PortInspector, NetHygiene      |
|  - GitHubGuard (25/5m, 100/1h at Pool>=3), UnderlayProbeLoop      |
+---------------+-----------------------------------+---------------+
                |                                   |
                v                                   v
+-------------------------------+   +-------------------------------+
| ProxyServer (proxy.go)        |   | TunnelPool (tunnel_pool.go)   |
|  - 127.0.0.1:1080 listener    |-->|  - PoolSize = 3 workers       |
|  - 64 global / 128 wait queue |   |  - 127.0.0.1:1081..1083       |
|  - Post-write >=24B WAN gate  |   |  - Staggered boot + 3-way P2C |
|  - Live PMTU576 8KiB step-down|   |  - Sticky anchor + 2 standbys |
+-------------------------------+   +-------------------------------+
```

### Worker & Staggered Cold-Start Lifecycle (`tunnel_pool.go`, `tunnel_instance.go`)

Each `TunnelInstance` progresses through strict operational states (`STARTING`, `HEALTHY`, `DEGRADED`, `DRAINING`, `DEAD`):

- **Staggered Cold-Start Coordinator (`TunnelPool.Start` & `Close`)**:
  1. `tunnel-1` boots first and must reach `HEALTHY` (signaling `firstReady` and marking the Codespace VM `Available`) before any secondary worker spawns, preventing HTTP 400 concurrent VM-start collisions.
  2. A dedicated launcher goroutine tracked by `launcherWG` waits `WorkerBootStagger` (`2.5s` default, strictly `>= GitHubMinCallSpacing`) before launching `tunnel-2`, and waits `WorkerBootStagger` again before launching `tunnel-3` (and `tunnel-4` if configured).
  3. On `Close()`, `poolCtx` is canceled and `launcherWG.Wait()` completes **strictly before** `wg.Wait()` and `shadowWG.Wait()`, guaranteeing zero `WaitGroup` add/wait races and zero spawned secondary workers after mid-stagger cancellation.
- **Two-Stage Quorum & Bufferbloat Qualification (`BootAndQualifyWithReservation`)**:
  1. Stage 1 runs up to `5` E2E SOCKS5 RTT probes stopping at `3` successes (`3/5` quorum).
  2. Stage 2 runs up to `3` strict TLS micro-payload probes (`ProbeSOCKS5MicroPayload`) requiring valid `0x16/0x15 0x03` TLS replies (`>= 2/3` on slow links).
  3. Working slow/bufferbloated links (`Failures == 0 && MicroPayloadOK`, `P50 <= max(2200ms, 3*B_raw)`) qualify via `ShouldProvisionalAccept()` (`BOOT_QUALITY_PROVISIONAL_ACCEPT`) on attempt 1 (`100%` working admission across `256–1024 Kbps`, `0%` dead/garbage admission).
- **Ordered Shutdown & Port Sweep (`supervisor.go:executeOrderedShutdown`)**: Stops `ProxyServer`, captures `pool.ActivePorts()` (union of configured `PoolPorts()` `1081..1083`, active worker ports, `pendingShadow`, and `trackedShadowPorts`), closes `TunnelPool`, sweeps all ports via `CleanTargetPorts`, and executes a bounded `gh codespace stop` only when permitted by `StopOnExit`, `everHealthy || vmWoken`, and `GitHubGuard.ReserveForOrderedShutdown`.

### SessionController Serialized FSM (`ui_bridge.go`)

UI actions (`Start`, `Stop`, `ReAuth`, `StopCodespace`, `Shutdown`) execute on a single serialized `lifecycleWorker` goroutine (`STOPPED -> STARTING -> RUNNING/DEGRADED -> STOPPING -> STOPPED`). A separate `timerWorker` enforces wall-clock auto-disconnect deadlines without persisting timer state to `netshaper_ui.json`.

---

## 2. Baseline-Normalized 3-Tunnel Routing, Hysteresis & Eviction

### Direct Underlay Baseline `B_raw(t)` & True Peer Median

Every `UnderlayProbeInterval` (`35s`), `underlayAndHysteresisLoop` measures 1-RTT direct TLS latency against non-GitHub endpoints (`1.1.1.1:443,20.120.56.11:443`, guarded by `IsGitHubHost()`) with `2.0x` upward outlier clamping to compute `B_raw(t)`. Worker relative overhead is:

```text
rho_i = EWMA_RTT_i / max(B_raw(t), 50ms)
```

`PeerFastMedianMS(excludeID)` computes the **true median** of healthy non-slow peers (`vals[n/2]` for odd `n`; `(vals[n/2-1] + vals[n/2]) / 2.0` for even `n`, yielding exact 2-peer arithmetic mean when `PoolSize = 3`).

### Balanced Profile: 3-Way Single-Snapshot P2C & Schmitt-Trigger Hysteresis

- **3-Way Single-Snapshot P2C (`AcquireEndpoint`)**: When `len(order) > 2` in balanced mode, `AcquireEndpoint` snapshots `RoutingScore()` once into `scores := make([]float64, len(order))`, draws distinct random indices `(i, j)`, performs lossless swaps into `[better(i,j), worse(i,j), remaining sorted by snapshotted score]`, and acquires a generation-verified slot via `TryAcquireSlotForGen`. For 3 unsaturated workers ranked `R1 < R2 < R3`, traffic converges to `2/3` (`66.7%`) on `R1`, `1/3` (`33.3%`) on `R2`, and `0%` on `R3`, while saturated `R1+R2` spills 100% cleanly onto `R3`.
- **Schmitt-Trigger Hysteresis (`EvaluateRoutingMode`)**: Transitions between `balanced`, `primary_preferred`, `single_primary`, and `degraded` require `HysteresisDwellWindow (25s)`, `30%` relative gain, and `100ms` absolute gain (clearing `challengerSince` immediately whenever the incumbent reclaims rank-1).

### Sticky Profile: Atomic Anchor + 2 Ranked Hot Standbys

- `stickyAnchor` (`atomic.Pointer[stickyAnchorState{ID, Gen, Reason}]`) is the single source of truth.
- Routine jitter never moves `stickyAnchor`. Switching requires either anchor departure, `slow_lane_soft_divert`, `verified_sustained_loss` (`>= 10` attributable outcomes in 60s, `StreamErrorRate >= 0.20` for `12s` vs a clean peer `< 0.10`), or `sustained_sticky_challenger` (incumbent `>= 700ms`, `>= 50%` relative gain, `>= 250ms` absolute gain continuously for `120s`).
- Capacity overflow on the anchor spills excess streams onto the fastest healthy standby (`DecisionReason = "capacity_spill"`) without altering `stickyAnchor`.
- On cascading anchor failures (`T1 -> T2 -> T3`), both standbys are already warm, completing failover in `<= 15s` (`12s` simulated) with zero proxy errors.

### Single-Concurrent-Eviction Cap & Triple-Degraded Shadow Escape

- **Active Stream Shield & Soft Diversion**: After `SoftDivertDwellWindow (20s)` above `SlowLaneEvictRatio (3.5)` and `SlowLaneAbsoluteFloor (700ms)` with peer advantage (`>= 200ms` & `>= 1.50x`), new flows divert away (`SlowLaneDegraded = true`) while live streams remain shielded (`WORKER_SLOW_LANE_SOFT_DRAIN`) unless corroborated blackholed.
- **Single-Concurrent-Eviction Cap (`PoolSize >= 3`)**: Before destructive `slow_lane_evict` on a non-blackholed worker, `CheckSlowLaneEviction` counts `inFlight` (`Starting`, `Draining`, or `IsEvictionTriggered()`) and `onlineCount` (`Healthy`/`Degraded` and `!IsEvictionTriggered()`). If `inFlight >= 1 || onlineCount <= 2`, destructive eviction is deferred (`WORKER_SLOW_LANE_EVICT_DEFERRED`, `defer_reason: "concurrent_replacement_in_flight"`) while keeping `SlowLaneDegraded = true`, ensuring `>= 2` workers always stay online.
- **Triple-Degraded Shadow Overlap (`healthyFastCount == 0`)**: When all 3 healthy workers are chronically slow on healthy underlay (`B_raw <= 400ms`) for `DualSlowOverlapDwell (30s)`, `shadowOverlapActive` enforces strictly `maxOverlap = 1` shadow replacement targeting the worst worker. If the shadow qualifies faster, `runShadowOverlapReplacement` atomically swaps `workers[worstIdx]`, `workerByID[id]`, `pendingShadow[worstIdx]`, and `trackedShadowPorts[shadowPort]` under `p.mu`, while `superviseWorker.adoptPendingShadow()` drains the old worker with zero forced stream drops.

---

## 3. Multiplexed SOCKS5 Data Plane & Concurrency Control

- **Outer Socket Economy**: `PoolSize = 3` maintains 3 outer WAN TCP sockets multiplexing up to `MaxActiveConns = 64` global (`PerTunnelMaxConns = 32` nominal per worker, bursting smoothly up to `64` on surviving peers during failover) with `MaxQueuedConns = 128` bounded burst queue.
- **Generation-Safe Slot CAS**: `TryAcquireSlotForGen` and `ReleaseSlotForGen` bind every `UpstreamLease` to `TunnelInstance.Generation()`, guaranteeing zero draining leases and zero counter drift under concurrent teardown.
- **Post-Write WAN Liveness & E2E Error Attribution**: `remoteDC.onWriteBytes` updates `LastWANBytesAt` only after `>= 24B` (`DefaultWANVerifiedMinDownBytes`) of real downstream payload has been delivered, defeating 12-byte SOCKS5 blackhole poisoning. `relayBidirectional` distinguishes `StreamErrClientCancel` (zero worker blame) from remote resets/timeouts routed to `StreamOutcomeNotifier.NotifyStreamOutcome`.
- **Deadlock-Free Two-Tier Pressure Reaper**: Reaps stalled handshakes (`<= 128B`, `12s`) first and oldest-idle established streams (`> 128B`, `20s`) up to the `65%` low-water deficit. Invariant `StreamingPressureIdleTimeout (20s) < SemaphoreWaitTimeout (25s)` mathematically prevents saturation deadlocks.
- **CG-NAT & Adaptive PMTU=576**: `TCPKeepAlivePeriod = 8s` and OpenSSH `ServerAliveInterval = 10s` (`CountMax = 3`) beat 15s CG-NAT drops. `IsPMTU576RelayIPWithExtra` covers `20.120.56.11`, `20.250.119.72`, and custom CIDRs; `MaybeEnableDynamicPMTU576` triggers mid-session `8 KiB` framing via `lease.IsPMTU576Active()`.

---

## 4. Win32/WebView2 Zero-Lock UI Architecture & 3-Card Projection

- **Thread Affinity (`T0`) & Crash Isolation**: `RunPlatformUI` pins `T0` (`runtime.LockOSThread()`), initializes COM STA (`CoInitializeEx`), sets explicit `AppUserModelID`, acquires `Local\NetShaperV7_SingleInstance`, hosts a frameless DWM Acrylic/Mica window (`416x616`), serves embedded assets exclusively via `SHCreateMemStream` on `https://netshaper.local` with wildcard request filtering and `connect-src 'none'` CSP, suspends WebView2 on tray minimize (`TrySuspend`), pauses animations on Windows lock (`WTSRegisterSessionNotification`), and recovers cleanly on renderer crashes (`ProcessFailed`).
- **3-Worker Badge & Active Resolution (`ui_bridge.go`)**:
  - `ResolveActiveTunnelID` prioritizes healthy non-slow `StickyAnchorID` in `sticky` mode before `PrimaryTunnelID`.
  - `ResolveTunnelBadge` assigns `OFFLINE`, `STARTING`, `SLOW`, then in `sticky` mode `ACTIVE` (anchor), `BACKUP` (1st ranked healthy peer by `EWMARTTMS` ascending / `ID` tie-break or any peer with `ActiveStreams > 0`), and `STANDBY` (2nd+ peers). In `balanced` mode: `primary_preferred` -> `ACTIVE`/`BACKUP`/`STANDBY`, otherwise `HealthyWorkers >= 2` -> `SHARED` (`UIWorkerIPC.Active = true` for `ACTIVE` or `SHARED`).
  - `BuildSnapshotIPC` & `publishSnapshotNow` enforce zero phantom RTTs when stopped/unhealthy and default `APILimit5m`/`APILimit1h` to `25`/`100` for `>= 3` workers (`18`/`80` for `<= 2`).
- **Dynamic N-Card Home UI (`ui_assets/tabs/home.js`, `ui_assets/shell.css`)**: Caches DOM references per card count (`1..4`, default `3`), rebuilding only when `totalWorkers` changes. Inside `.home-split` (`226px` height at `416x616`), 3 tunnel cards (`3 * 71.33px + 2 * 6px = 226px`) align pixel-for-pixel with the 3 metric tiles (`3 * 70px + 2 * 8px = 226px`) while keeping all 52 CSS `font-size` rules `>= 12px`.

---

## 5. Priority-Reserved GitHub API / WAF Guard (`github_guard.go`)

- **Auto-Scaled Sliding Windows**: `Config.EffectiveGitHubBudgets()` returns `(25, 100)` when `PoolSize >= 3` and defaults are unchanged, `(18, 80)` when `PoolSize <= 2`, and preserves explicit overrides.
- **Priority Recovery Reserve & Pre-Network Refund**: `GuardClassOptional` (e.g. on-demand quota queries) leaves `3/5m` & `6/1h` slots reserved for `GuardClassRecovery`. Reservations aborted before spawning a subprocess refund cleanly (`RefundPreNetwork`), while post-spawn failures never refund.
- **Backoff & Classification**: Enforces `2s` `min_call_spacing`, parses numeric and RFC 9110 HTTP-date `Retry-After` headers, jitters streak-1 `429` cooldowns across `[60s, 75s]`, classifies HTTP `400/410` VM transitions separately from permanent `FatalBootError` (`404` missing codespace, `401` revoked auth, spending limit), isolates billing `403`, and never invokes nonexistent `gh codespace start`.
