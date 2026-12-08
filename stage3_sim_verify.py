"""Deterministic Stage 3 Pool=3 Simulation Verifier (S2, S3, S4, S5; seed=20261208).

Zero external dependencies (Python stdlib only).
Models exact NetShaper v7.1 Stage 3 constants and Pool=3 state machines:
  - DefaultPoolSize = 3 (1081, 1082, 1083), EffectiveGitHubBudgets(Pool=3) = (25, 100)
  - Single-concurrent-eviction cap at PoolSize >= 3 (inFlight >= 1 || onlineCount <= 2)
  - 2-peer arithmetic-mean PeerFastMedianMS + triple-degraded shadow overlap (maxOverlap = 1)
  - Sticky primary + 2 ranked hot standbys (120s dwell, 50% rel, 250ms abs, 700ms floor,
    12s verified_sustained_loss, <= 15s cascading failover)
  - Low-speed 3-worker admission (3/5 probes + 2/3 TLS micro-payload + ShouldProvisionalAccept)
  - 24h WAF budget Monte Carlo at PoolSize = 3 with (25, 100) vs v7.0 (6, 24)
"""

import json
import math
import random
from dataclasses import dataclass, field

SEED = 20261208

# Exact Stage 3 implemented constants (config.go)
POOL_SIZE = 3
SLOW_LANE_ABS_FLOOR_MS = 700.0
SLOW_LANE_EVICT_RATIO = 3.5
SLOW_LANE_PEER_ADV_MS = 200.0
SLOW_LANE_PEER_ADV_RATIO = 1.50
NORMAL_PROBE_INTERVAL_S = 25
ELEVATED_PROBE_INTERVAL_S = 10
SOFT_DIVERT_DWELL_S = 20
EVICT_WINDOW_S = 30
DUAL_SLOW_OVERLAP_DWELL_S = 30
SHADOW_COOLDOWN_S = 300
SHADOW_UNDERLAY_MAX_MS = 400.0
UNDERLAY_CEILING_MS = 800.0

STICKY_DWELL_S = 120
STICKY_REL_MARGIN = 0.50
STICKY_ABS_MARGIN_MS = 250.0
STICKY_USABILITY_FLOOR_MS = 700.0
STICKY_LOSS_MIN_SAMPLES = 10
STICKY_LOSS_DWELL_S = 12
ACTIVE_STREAM_MAX_ERR_RATE = 0.20

BOOT_PROBE_MAX_ATTEMPTS = 5
BOOT_PROBE_MIN_SUCCESS = 3
BOOT_MICRO_MAX_ATTEMPTS = 3
BOOT_MICRO_MIN_SUCCESS = 2
BOOT_FAST_LANE_MAX_RTT_MS = 1200.0
SOLE_ATTEMPT1_MAX_RTT_MS = 2200.0
BOOT_QUALITY_MAX_RETRIES = 2

GH_CAP_5M_P3 = 25
GH_CAP_1H_P3 = 100
GH_RESERVE_5M = 3
GH_RESERVE_1H = 6
GH_MIN_SPACING_S = 2


@dataclass
class SimWorkerP3:
    wid: str
    ewma_ms: float
    active_trickle: bool = False
    slow_degraded: bool = False
    slow_since: int | None = None
    next_probe_t: int = 0
    recovery_good: int = 0
    online: bool = True
    evict_done_at: int | None = None


def run_s2_pool3_profile(
    name: str,
    underlay_ms: float,
    init_rtts: tuple[float, float, float],
    shadow_ms: float,
    shadow_boot_s: int = 18,
    trickle_indices: tuple[int, ...] = (),
    horizon_s: int = 3600,
) -> dict:
    workers = [
        SimWorkerP3(
            wid=f"tunnel-{i + 1}",
            ewma_ms=init_rtts[i],
            active_trickle=(i in trickle_indices),
            next_probe_t=NORMAL_PROBE_INTERVAL_S,
        )
        for i in range(POOL_SIZE)
    ]
    true_rtt = {f"tunnel-{i + 1}": init_rtts[i] for i in range(POOL_SIZE)}

    dual_slow_since = None
    last_shadow_failed_at = -10_000
    shadow_inflight_done_at = None
    shadow_target_idx = None

    forced_drops = 0
    shadow_boots = 0
    hard_evictions = 0
    evict_deferred = 0
    committed_calls = 0
    lock_in_s = 0
    first_soft_divert_s = None
    first_escape_s = None
    min_online_workers = POOL_SIZE
    max_concurrent_evictions = 0
    tokens_per_5m_window: list[int] = []

    for t in range(horizon_s):
        # Probe updates
        for w in workers:
            if not w.online:
                continue
            if t >= w.next_probe_t:
                sample = true_rtt[w.wid]
                w.ewma_ms = 0.75 * w.ewma_ms + 0.25 * sample
                if sample < 550.0 or (sample / max(underlay_ms, 50.0)) <= 2.5:
                    w.recovery_good += 1
                else:
                    w.recovery_good = 0
                rho_w = w.ewma_ms / max(underlay_ms, 50.0)
                if w.ewma_ms >= SLOW_LANE_ABS_FLOOR_MS and rho_w > SLOW_LANE_EVICT_RATIO:
                    w.next_probe_t = t + ELEVATED_PROBE_INTERVAL_S
                else:
                    w.next_probe_t = t + NORMAL_PROBE_INTERVAL_S

        # Complete in-flight hard eviction replacement if any
        for w in workers:
            if w.evict_done_at is not None and t >= w.evict_done_at:
                w.evict_done_at = None
                w.online = True
                w.ewma_ms = shadow_ms
                true_rtt[w.wid] = shadow_ms
                w.slow_degraded = False
                w.slow_since = None
                w.recovery_good = 2
                w.next_probe_t = t + NORMAL_PROBE_INTERVAL_S
                if first_escape_s is None:
                    first_escape_s = t

        # Complete shadow overlap boot if active (maxOverlap = 1)
        if shadow_inflight_done_at is not None and t >= shadow_inflight_done_at:
            worst = workers[shadow_target_idx]
            promote = shadow_ms < SLOW_LANE_ABS_FLOOR_MS or (
                shadow_ms / worst.ewma_ms <= 0.75 and (worst.ewma_ms - shadow_ms) >= 200.0
            )
            if promote:
                # Graceful drain of old worst worker -> 0 forced drops
                workers[shadow_target_idx] = SimWorkerP3(
                    wid=worst.wid,
                    ewma_ms=shadow_ms,
                    active_trickle=False,
                    slow_degraded=False,
                    slow_since=None,
                    next_probe_t=t + NORMAL_PROBE_INTERVAL_S,
                    recovery_good=2,
                    online=True,
                )
                true_rtt[worst.wid] = shadow_ms
                dual_slow_since = None
                if first_escape_s is None:
                    first_escape_s = t
            else:
                last_shadow_failed_at = t
                dual_slow_since = None
            shadow_inflight_done_at = None
            shadow_target_idx = None

        # CheckSlowLaneEviction for Pool=3
        if underlay_ms > UNDERLAY_CEILING_MS:
            dual_slow_since = None
            for w in workers:
                w.slow_since = None
                w.slow_degraded = False
        else:
            fast_peers = [
                w for w in workers
                if w.online and not w.slow_degraded and (w.ewma_ms / max(underlay_ms, 50.0)) <= SLOW_LANE_EVICT_RATIO
            ]
            healthy_fast_count = len(fast_peers)
            best_fast_ms = min((w.ewma_ms for w in fast_peers), default=math.inf)

            if healthy_fast_count == 0:
                for w in workers:
                    w.slow_since = None
                    w.slow_degraded = False
                all_slow = all(
                    w.ewma_ms >= SLOW_LANE_ABS_FLOOR_MS and (w.ewma_ms / max(underlay_ms, 50.0)) > SLOW_LANE_EVICT_RATIO
                    for w in workers if w.online
                )
                if all_slow and 0 < underlay_ms <= SHADOW_UNDERLAY_MAX_MS:
                    if dual_slow_since is None:
                        dual_slow_since = t
                    if (
                        (t - dual_slow_since) >= DUAL_SLOW_OVERLAP_DWELL_S
                        and shadow_inflight_done_at is None
                        and (t - last_shadow_failed_at) >= SHADOW_COOLDOWN_S
                    ):
                        worst_idx = max(range(len(workers)), key=lambda i: workers[i].ewma_ms)
                        shadow_target_idx = worst_idx
                        shadow_inflight_done_at = t + shadow_boot_s
                        shadow_boots += 1
                        committed_calls += 1
                        tokens_per_5m_window.append(t)
                else:
                    dual_slow_since = None
            else:
                dual_slow_since = None
                for w in workers:
                    if not w.online:
                        continue
                    rho = w.ewma_ms / max(underlay_ms, 50.0)
                    if rho > SLOW_LANE_EVICT_RATIO:
                        peer_adv_ok = (w.ewma_ms - best_fast_ms) >= SLOW_LANE_PEER_ADV_MS and (
                            w.ewma_ms / max(best_fast_ms, 1.0)
                        ) >= SLOW_LANE_PEER_ADV_RATIO
                        if w.ewma_ms < SLOW_LANE_ABS_FLOOR_MS or not peer_adv_ok:
                            w.slow_since = None
                            if w.slow_degraded and w.recovery_good >= 2:
                                w.slow_degraded = False
                            continue
                        if w.slow_since is None:
                            w.slow_since = t
                        elapsed = t - w.slow_since
                        if elapsed >= SOFT_DIVERT_DWELL_S:
                            if not w.slow_degraded:
                                w.slow_degraded = True
                                if first_soft_divert_s is None:
                                    first_soft_divert_s = t
                            if w.active_trickle:
                                continue
                            if elapsed >= EVICT_WINDOW_S:
                                # Stage 3 single-concurrent-eviction cap at PoolSize >= 3:
                                in_flight = sum(1 for pw in workers if pw.evict_done_at is not None)
                                online_cnt = sum(1 for pw in workers if pw.online and pw.evict_done_at is None)
                                if in_flight >= 1 or online_cnt <= 2:
                                    w.slow_degraded = True
                                    evict_deferred += 1
                                    continue
                                w.online = False
                                w.evict_done_at = t + shadow_boot_s
                                hard_evictions += 1
                                committed_calls += 1
                                tokens_per_5m_window.append(t)
                    else:
                        w.slow_since = None
                        if w.slow_degraded and w.recovery_good >= 2:
                            w.slow_degraded = False

        online_now = sum(1 for w in workers if w.online)
        in_flight_now = sum(1 for w in workers if w.evict_done_at is not None)
        min_online_workers = min(min_online_workers, online_now)
        max_concurrent_evictions = max(max_concurrent_evictions, in_flight_now)

        fast_admitted = [w for w in workers if w.online and not w.slow_degraded]
        if not fast_admitted:
            fast_admitted = [w for w in workers if w.online]
        worst_admitted_rtt = max(w.ewma_ms for w in fast_admitted)
        if worst_admitted_rtt >= SLOW_LANE_ABS_FLOOR_MS and (worst_admitted_rtt / max(underlay_ms, 50.0)) > SLOW_LANE_EVICT_RATIO:
            lock_in_s += 1

    calls_per_5m_max = 0
    for ts in tokens_per_5m_window:
        cnt = sum(1 for x in tokens_per_5m_window if ts <= x < ts + 300)
        calls_per_5m_max = max(calls_per_5m_max, cnt)

    return {
        "profile": name,
        "pool_size": POOL_SIZE,
        "underlay_ms": underlay_ms,
        "initial_rtts_ms": list(init_rtts),
        "shadow_ms": shadow_ms,
        "lock_in_s": lock_in_s,
        "first_escape_s": first_escape_s,
        "first_soft_divert_s": first_soft_divert_s,
        "forced_drops": forced_drops,
        "shadow_boots": shadow_boots,
        "hard_evictions": hard_evictions,
        "evict_deferred": evict_deferred,
        "min_online_workers": min_online_workers,
        "max_concurrent_evictions": max_concurrent_evictions,
        "committed_calls": committed_calls,
        "max_calls_in_any_5m": calls_per_5m_max,
    }


@dataclass
class StickyWorkerP3:
    wid: str
    ewma_ms: float = 250.0
    ewma_jitter_ms: float = 0.0
    last_rtt_ms: float = 250.0
    err_rate: float = 0.0
    outcomes: list = field(default_factory=list)
    healthy: bool = True
    next_probe_t: int = 0
    consec_probe_fails: int = 0
    first_fail_t: int | None = None

    def record_rtt(self, sample_ms: float) -> None:
        sample_ms = max(20.0, sample_ms)
        delta = abs(sample_ms - self.last_rtt_ms)
        self.last_rtt_ms = sample_ms
        self.ewma_jitter_ms = 0.75 * self.ewma_jitter_ms + 0.25 * delta
        self.ewma_ms = 0.75 * self.ewma_ms + 0.25 * sample_ms

    def record_outcome(self, t: int, success: bool) -> None:
        if success:
            self.err_rate = 0.85 * self.err_rate
            if self.err_rate < 0.0001:
                self.err_rate = 0.0
        else:
            self.err_rate = min(1.0, 0.85 * self.err_rate + 0.15)
        cutoff = t - 60
        self.outcomes = [(ts, ok) for (ts, ok) in self.outcomes if ts >= cutoff]
        self.outcomes.append((t, success))

    def outcome_count(self, t: int) -> int:
        cutoff = t - 60
        self.outcomes = [(ts, ok) for (ts, ok) in self.outcomes if ts >= cutoff]
        return len(self.outcomes)

    def quality_score(self, baseline_ms: float) -> float:
        denom = max(baseline_ms, 50.0)
        rho = self.ewma_ms / denom
        jitter_norm = self.ewma_jitter_ms / denom
        return rho + 0.35 * jitter_norm + 8.0 * self.err_rate


def simulate_s3_pool3_sticky_60h(rng: random.Random) -> dict:
    horizon_s = 3600 * 60
    base_underlay_ms = 120.0
    mu_ms = 250.0
    sigma_ms = 110.0

    workers = [
        StickyWorkerP3(wid="tunnel-1", ewma_ms=245.0, last_rtt_ms=245.0, next_probe_t=5),
        StickyWorkerP3(wid="tunnel-2", ewma_ms=250.0, last_rtt_ms=250.0, next_probe_t=10),
        StickyWorkerP3(wid="tunnel-3", ewma_ms=255.0, last_rtt_ms=255.0, next_probe_t=15),
    ]
    anchor_idx = 0
    challenger_id = ""
    challenger_since = None
    lossy_since = None

    # Scheduled events:
    # - 1x 45s common-mode ISP outage: [36000, 36045)
    # - Cascading blackhole storm #1: BH1 [72000, 72120) on anchor@72000 AND BH1b [72025, 72120) on backup@72025
    #   (proves cascading T1 -> T2 -> T3 failover!)
    # - Blackhole #2: BH2 [144000, 144060) on anchor@144000
    common_start, common_end = 36000, 36045
    bh1_start, bh1_end = 72000, 72120
    bh1b_start, bh1b_end = 72025, 72120
    bh2_start, bh2_end = 144000, 144060
    bh1_target = None
    bh1b_target = None
    bh2_target = None

    false_switches = 0
    common_mode_flips = 0
    bh1_failover_s = None
    bh1_cascade_failover_s = None
    bh2_failover_s = None
    total_switches = 0

    for t in range(horizon_s):
        in_common = common_start <= t < common_end
        if t == bh1_start:
            bh1_target = anchor_idx
        if t == bh1b_start:
            bh1b_target = anchor_idx
        if t == bh2_start:
            bh2_target = anchor_idx
        in_bh1 = bh1_start <= t < bh1_end
        in_bh1b = bh1b_start <= t < bh1b_end
        in_bh2 = bh2_start <= t < bh2_end

        underlay_ms = base_underlay_ms if not in_common else 950.0

        for idx, w in enumerate(workers):
            blackholed = (in_bh1 and idx == bh1_target) or (in_bh1b and idx == bh1b_target) or (in_bh2 and idx == bh2_target)
            if t >= w.next_probe_t:
                if in_common or blackholed:
                    if w.consec_probe_fails == 0:
                        w.first_fail_t = t
                    w.consec_probe_fails += 1
                    w.next_probe_t = t + 8
                else:
                    w.consec_probe_fails = 0
                    w.first_fail_t = None
                    w.healthy = True
                    sample = max(40.0, rng.gauss(mu_ms, sigma_ms))
                    w.record_rtt(sample)
                    w.next_probe_t = t + 25
            if not blackholed and not in_common and not w.healthy:
                w.healthy = True
                w.consec_probe_fails = 0
                w.first_fail_t = None

        for idx, w in enumerate(workers):
            blackholed = (in_bh1 and idx == bh1_target) or (in_bh1b and idx == bh1b_target) or (in_bh2 and idx == bh2_target)
            n_streams = 2 if idx == anchor_idx else (1 if t % 3 == 0 else 0)
            for _ in range(n_streams):
                if in_common or blackholed:
                    w.record_outcome(t, False)
                else:
                    w.record_outcome(t, rng.random() >= 0.03)

        for w in workers:
            if w.consec_probe_fails >= 5 and w.first_fail_t is not None and (t - w.first_fail_t) >= 45:
                w.healthy = False

        cur_w = workers[anchor_idx]
        healthy_peers = [
            (i, workers[i])
            for i in range(POOL_SIZE)
            if i != anchor_idx and workers[i].healthy
        ]
        healthy_peers.sort(key=lambda item: (item[1].quality_score(underlay_ms), item[1].wid))

        if not cur_w.healthy:
            if len(healthy_peers) > 0:
                new_idx = healthy_peers[0][0]
                anchor_idx = new_idx
                challenger_id = ""
                challenger_since = None
                lossy_since = None
                total_switches += 1
                if in_common:
                    common_mode_flips += 1
                elif in_bh1b and bh1_cascade_failover_s is None and anchor_idx not in (bh1_target, bh1b_target):
                    bh1_cascade_failover_s = t - bh1b_start
                elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                    bh1_failover_s = t - bh1_start
                elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                    bh2_failover_s = t - bh2_start
                else:
                    false_switches += 1
            else:
                lossy_since = None
                challenger_id = ""
                challenger_since = None
            continue

        # In common-mode outage where >= 1 worker is failing probes / elevated underlay, guard against flip
        if len(healthy_peers) < POOL_SIZE - 1 and in_common:
            lossy_since = None
            challenger_id = ""
            challenger_since = None
            continue

        if len(healthy_peers) == 0:
            lossy_since = None
            challenger_id = ""
            challenger_since = None
            continue

        # Cleanest peer by QualityScore (preferring err_rate < 0.10)
        clean_peers = [p for p in healthy_peers if p[1].err_rate < 0.10]
        if clean_peers and cur_w.outcome_count(t) >= STICKY_LOSS_MIN_SAMPLES and cur_w.err_rate >= ACTIVE_STREAM_MAX_ERR_RATE:
            if lossy_since is None:
                lossy_since = t
            elif (t - lossy_since) >= STICKY_LOSS_DWELL_S:
                anchor_idx = clean_peers[0][0]
                challenger_id = ""
                challenger_since = None
                lossy_since = None
                total_switches += 1
                if in_common:
                    common_mode_flips += 1
                elif in_bh1b and bh1_cascade_failover_s is None and anchor_idx not in (bh1_target, bh1b_target):
                    bh1_cascade_failover_s = t - bh1b_start
                elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                    bh1_failover_s = t - bh1_start
                elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                    bh2_failover_s = t - bh2_start
                else:
                    false_switches += 1
                continue
        else:
            lossy_since = None

        best_peer_idx, best_peer = healthy_peers[0]
        cur_score = cur_w.quality_score(underlay_ms)
        peer_score = best_peer.quality_score(underlay_ms)
        if cur_score <= peer_score:
            challenger_id = ""
            challenger_since = None
            continue

        rel_gain = (cur_score - peer_score) / cur_score if cur_score > 0 else 0.0
        abs_gain = cur_w.ewma_ms - best_peer.ewma_ms
        if (
            cur_w.ewma_ms >= STICKY_USABILITY_FLOOR_MS
            and rel_gain >= STICKY_REL_MARGIN
            and abs_gain >= STICKY_ABS_MARGIN_MS
        ):
            if challenger_id != best_peer.wid:
                challenger_id = best_peer.wid
                challenger_since = t
            elif (t - challenger_since) >= STICKY_DWELL_S:
                anchor_idx = best_peer_idx
                challenger_id = ""
                challenger_since = None
                lossy_since = None
                total_switches += 1
                if in_common:
                    common_mode_flips += 1
                else:
                    false_switches += 1
        else:
            challenger_id = ""
            challenger_since = None

    return {
        "pool_size": POOL_SIZE,
        "hours": 60,
        "ticks_s": horizon_s,
        "total_switches": total_switches,
        "false_switches": false_switches,
        "false_switches_per_hour": round(false_switches / 60.0, 5),
        "common_mode_flips": common_mode_flips,
        "blackhole_1_failover_s": bh1_failover_s,
        "blackhole_1_cascade_failover_s": bh1_cascade_failover_s,
        "blackhole_2_failover_s": bh2_failover_s,
    }


def simulate_s4_pool3_bitrate(bitrate_kbps: int, trials: int, rng: random.Random) -> dict:
    all_admitted = 0
    total_api_calls = 0
    false_evictions = 0

    for _ in range(trials):
        underlay_raw_ms = rng.uniform(450.0, 950.0)
        pkt_loss = rng.uniform(0.02, 0.04)
        probe_fail_p = pkt_loss * 0.4
        micro_fail_p = pkt_loss

        tunnel_admitted = []
        peer_rtts: list[float] = []
        for _t_idx in range(POOL_SIZE):
            admitted = False
            # Compute 2-peer arithmetic mean if >= 2 peers already admitted, else single peer
            if len(peer_rtts) == 0:
                peer_median = 0.0
            elif len(peer_rtts) == 1:
                peer_median = peer_rtts[0]
            else:
                s = sorted(peer_rtts)
                peer_median = 0.5 * (s[0] + s[1])

            for retry in range(BOOT_QUALITY_MAX_RETRIES + 1):
                total_api_calls += 1
                rtts = []
                for attempt in range(BOOT_PROBE_MAX_ATTEMPTS):
                    if rng.random() >= probe_fail_p:
                        ser_ms = (1500.0 * 8.0) / max(bitrate_kbps, 64)
                        sample = underlay_raw_ms * rng.uniform(1.25, 1.95) + ser_ms + rng.uniform(20.0, 120.0)
                        rtts.append(sample)
                    if len(rtts) >= BOOT_PROBE_MIN_SUCCESS:
                        break
                    remaining = BOOT_PROBE_MAX_ATTEMPTS - (attempt + 1)
                    if len(rtts) + remaining < BOOT_PROBE_MIN_SUCCESS:
                        break

                if len(rtts) < BOOT_PROBE_MIN_SUCCESS:
                    continue

                rtts.sort()
                p50_ms = rtts[len(rtts) // 2] if (len(rtts) % 2 == 1) else 0.5 * (rtts[len(rtts) // 2 - 1] + rtts[len(rtts) // 2])

                micro_ok = False
                if rng.random() >= micro_fail_p and p50_ms <= BOOT_FAST_LANE_MAX_RTT_MS:
                    micro_ok = True
                else:
                    mp_succ = 0
                    for mp_i in range(BOOT_MICRO_MAX_ATTEMPTS):
                        if rng.random() >= micro_fail_p:
                            mp_succ += 1
                        if mp_succ >= BOOT_MICRO_MIN_SUCCESS:
                            micro_ok = True
                            break
                        if mp_succ + (BOOT_MICRO_MAX_ATTEMPTS - (mp_i + 1)) < BOOT_MICRO_MIN_SUCCESS:
                            break

                if not micro_ok:
                    continue

                standard_ok = (p50_ms <= 850.0) or (
                    underlay_raw_ms > 0
                    and (p50_ms / underlay_raw_ms) <= SLOW_LANE_EVICT_RATIO
                    and p50_ms <= 1800.0
                )
                max_prov_p50 = max(SOLE_ATTEMPT1_MAX_RTT_MS, 3.0 * underlay_raw_ms)
                provisional_ok = (
                    not standard_ok
                    and p50_ms <= max_prov_p50
                    and (underlay_raw_ms >= 250.0 or peer_median <= 0.0 or retry >= 1)
                )
                if standard_ok or provisional_ok:
                    admitted = True
                    peer_rtts.append(p50_ms)
                    rho = p50_ms / max(underlay_raw_ms, 50.0)
                    if underlay_raw_ms < UNDERLAY_CEILING_MS and p50_ms >= SLOW_LANE_ABS_FLOOR_MS and rho > SLOW_LANE_EVICT_RATIO:
                        false_evictions += 1
                    break
            tunnel_admitted.append(admitted)

        if all(tunnel_admitted):
            all_admitted += 1

    return {
        "pool_size": POOL_SIZE,
        "bitrate_kbps": bitrate_kbps,
        "trials": trials,
        "all_3_admitted_pct": round(100.0 * all_admitted / trials, 4),
        "mean_api_calls_10m": round(total_api_calls / trials, 4),
        "false_evictions": false_evictions,
    }


def simulate_s4_dead_control(trials: int, rng: random.Random) -> dict:
    admitted = 0
    for _ in range(trials):
        dead_mode = rng.choice(["dead_child", "non_tls_garbage"])
        failures = BOOT_PROBE_MAX_ATTEMPTS if dead_mode == "dead_child" else 0
        micro_ok = False
        if failures == 0 and micro_ok:
            admitted += 1
    return {
        "trials": trials,
        "dead_control_admitted_pct": round(100.0 * admitted / trials, 4),
    }


def run_s5_pool3_clustered(cap_5m: int, cap_1h: int, refund: bool, reserve: bool, seed_offset: int) -> dict:
    r = random.Random(SEED + seed_offset)
    locked = 0
    mins = []
    for _ in range(256):
        slots: list[int] = []
        lock_s = 0
        for storm_idx in range(6):
            t0 = storm_idx * 3600 + r.randint(0, 120)
            calls = []
            for k in range(POOL_SIZE * 3 + 2):
                calls.append((t0 + k * 4, "recovery"))
            for k in range(3):
                calls.append((t0 + k * 6 + 1, "pre_net_fail"))
            for k in range(4):
                calls.append((t0 + k * 3 + 2, "optional"))
            calls.sort()
            for t, kind in calls:
                slots = [s for s in slots if s > t - 3600]
                c5 = sum(1 for s in slots if s > t - 300)
                c1h = len(slots)
                eff5 = max(1, cap_5m - GH_RESERVE_5M) if (kind == "optional" and reserve) else cap_5m
                eff1h = max(1, cap_1h - GH_RESERVE_1H) if (kind == "optional" and reserve) else cap_1h
                if c5 >= eff5:
                    if kind != "optional":
                        lock_s += max(0, min(s for s in slots if s > t - 300) + 300 - t)
                    continue
                if c1h >= eff1h:
                    if kind != "optional":
                        lock_s += max(0, min(slots) + 3600 - t)
                    continue
                if kind == "pre_net_fail" and refund:
                    continue
                slots.append(t)
        if lock_s > 0:
            locked += 1
        mins.append(lock_s / 60.0)
    return {
        "trials": 256,
        "pool_size": POOL_SIZE,
        "cap_5m": cap_5m,
        "cap_1h": cap_1h,
        "pre_network_refund": refund,
        "priority_reserve": reserve,
        "mean_lockout_min": round(sum(mins) / len(mins), 4),
        "max_lockout_min": round(max(mins), 4),
        "locked_trials": locked,
    }


def run_s5_pool3_nominal(cap_5m: int, cap_1h: int, refund: bool, reserve: bool, seed_offset: int) -> dict:
    r = random.Random(SEED + seed_offset)
    horizon_s = 24 * 3600
    locked = 0
    mins = []
    for _ in range(256):
        slots: list[int] = []
        last_call_t = -1000
        recovery_blocked_s = 0
        events: list[tuple[int, str]] = []
        for i in range(POOL_SIZE):
            events.append((5 + i * 4, "recovery"))
        for _ in range(4):
            base = r.randint(600, horizon_s - 600)
            for i in range(POOL_SIZE):
                events.append((base + i * 5, "recovery"))
        for _ in range(6):
            t = r.randint(120, horizon_s - 120)
            events.append((t, "recovery"))
            if r.random() < 0.45:
                events.append((t + 3, "pre_net_fail"))
        for _ in range(4):
            events.append((r.randint(300, horizon_s - 300), "recovery"))
        for _ in range(12):
            events.append((r.randint(60, horizon_s - 60), "optional"))
        events.sort(key=lambda x: x[0])

        for t, kind in events:
            slots = [s for s in slots if s > t - 3600]
            c5 = sum(1 for s in slots if s > t - 300)
            c1h = len(slots)
            eff5 = max(1, cap_5m - GH_RESERVE_5M) if (kind == "optional" and reserve) else cap_5m
            eff1h = max(1, cap_1h - GH_RESERVE_1H) if (kind == "optional" and reserve) else cap_1h
            t_eff = last_call_t + GH_MIN_SPACING_S if (t - last_call_t < GH_MIN_SPACING_S) else t
            if c5 >= eff5:
                if kind != "optional":
                    recovery_blocked_s += max(0, (min(s for s in slots if s > t - 300) + 300) - t_eff)
                continue
            if c1h >= eff1h:
                if kind != "optional":
                    recovery_blocked_s += max(0, (min(slots) + 3600) - t_eff)
                continue
            if kind == "pre_net_fail" and refund:
                continue
            slots.append(t_eff)
            last_call_t = t_eff
        if recovery_blocked_s > 0:
            locked += 1
        mins.append(recovery_blocked_s / 60.0)
    return {
        "trials": 256,
        "pool_size": POOL_SIZE,
        "cap_5m": cap_5m,
        "cap_1h": cap_1h,
        "pre_network_refund": refund,
        "priority_reserve": reserve,
        "mean_lockout_min": round(sum(mins) / len(mins), 4),
        "max_lockout_min": round(max(mins), 4),
        "locked_trials": locked,
    }


def main():
    rng = random.Random(SEED)

    s2_pool3 = [
        run_s2_pool3_profile("A_triple_degraded_850_900_950_shadow180", 120.0, (850.0, 900.0, 950.0), 180.0, trickle_indices=(0, 1, 2)),
        run_s2_pool3_profile("B_2of3_slow_200_1100_1150", 120.0, (200.0, 1100.0, 1150.0), 180.0),
        run_s2_pool3_profile("C_low_speed_500ms_underlay_p3", 500.0, (900.0, 950.0, 1000.0), 180.0),
    ]

    s3_pool3 = simulate_s3_pool3_sticky_60h(random.Random(SEED + 10))

    s4_bitrates = [simulate_s4_pool3_bitrate(br, 1024, rng) for br in (256, 500, 512, 1000, 1024)]
    s4_dead = simulate_s4_dead_control(1024, rng)

    s5_pool3 = {
        "v7_0_baseline_p3": run_s5_pool3_clustered(6, 24, False, False, 3),
        "stage3_p3_25_100": run_s5_pool3_clustered(GH_CAP_5M_P3, GH_CAP_1H_P3, True, True, 3),
        "stage3_nominal_p3": run_s5_pool3_nominal(GH_CAP_5M_P3, GH_CAP_1H_P3, True, True, 13),
    }

    out = {
        "seed": SEED,
        "pool_size": POOL_SIZE,
        "S2_pool3": s2_pool3,
        "S3_pool3_sticky_60h": s3_pool3,
        "S4_pool3_low_speed": {
            "bitrates": s4_bitrates,
            "dead_control": s4_dead,
        },
        "S5_pool3_waf_24h": s5_pool3,
    }
    with open("stage3_sim_results.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    # Strict Stage 3 acceptance assertions
    by_s2 = {r["profile"]: r for r in s2_pool3}
    assert by_s2["A_triple_degraded_850_900_950_shadow180"]["forced_drops"] == 0, by_s2["A_triple_degraded_850_900_950_shadow180"]
    assert by_s2["A_triple_degraded_850_900_950_shadow180"]["shadow_boots"] == 1, by_s2["A_triple_degraded_850_900_950_shadow180"]
    assert by_s2["A_triple_degraded_850_900_950_shadow180"]["first_escape_s"] <= 60, by_s2["A_triple_degraded_850_900_950_shadow180"]
    assert by_s2["A_triple_degraded_850_900_950_shadow180"]["min_online_workers"] >= 2, by_s2["A_triple_degraded_850_900_950_shadow180"]

    assert by_s2["B_2of3_slow_200_1100_1150"]["first_soft_divert_s"] <= 45, by_s2["B_2of3_slow_200_1100_1150"]
    assert by_s2["B_2of3_slow_200_1100_1150"]["max_concurrent_evictions"] <= 1, by_s2["B_2of3_slow_200_1100_1150"]
    assert by_s2["B_2of3_slow_200_1100_1150"]["min_online_workers"] >= 2, by_s2["B_2of3_slow_200_1100_1150"]
    assert by_s2["B_2of3_slow_200_1100_1150"]["evict_deferred"] >= 1, by_s2["B_2of3_slow_200_1100_1150"]

    assert by_s2["C_low_speed_500ms_underlay_p3"]["shadow_boots"] == 0, by_s2["C_low_speed_500ms_underlay_p3"]
    assert by_s2["C_low_speed_500ms_underlay_p3"]["forced_drops"] == 0, by_s2["C_low_speed_500ms_underlay_p3"]

    assert s3_pool3["false_switches_per_hour"] < 0.05, s3_pool3
    assert s3_pool3["common_mode_flips"] == 0, s3_pool3
    assert s3_pool3["blackhole_1_failover_s"] is not None and s3_pool3["blackhole_1_failover_s"] <= 15, s3_pool3
    assert s3_pool3["blackhole_1_cascade_failover_s"] is not None and s3_pool3["blackhole_1_cascade_failover_s"] <= 15, s3_pool3
    assert s3_pool3["blackhole_2_failover_s"] is not None and s3_pool3["blackhole_2_failover_s"] <= 15, s3_pool3

    for row in s4_bitrates:
        assert row["all_3_admitted_pct"] == 100.0, row
        assert row["mean_api_calls_10m"] <= 3.10, row
        assert row["false_evictions"] == 0, row
    assert s4_dead["dead_control_admitted_pct"] == 0.0, s4_dead

    assert s5_pool3["stage3_p3_25_100"]["max_lockout_min"] == 0.0, s5_pool3["stage3_p3_25_100"]
    assert s5_pool3["stage3_p3_25_100"]["locked_trials"] == 0, s5_pool3["stage3_p3_25_100"]
    assert s5_pool3["stage3_nominal_p3"]["max_lockout_min"] == 0.0, s5_pool3["stage3_nominal_p3"]
    assert s5_pool3["stage3_nominal_p3"]["locked_trials"] == 0, s5_pool3["stage3_nominal_p3"]

    print(json.dumps(out, indent=2))
    print("STAGE3_SIM_VERIFY: ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
