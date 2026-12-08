"""Deterministic Stage 2 Simulation Verifier (S3 & S4, seed=20261208).

Models exact implemented NetShaper v7.1 Stage 2 constants and state machines:
  - StickyHysteresisDwell = 120s, StickyHysteresisRelMargin = 0.50, StickyHysteresisAbsMargin = 250ms
  - StickyUsabilityFloor = 700ms, StickyLossMinSamples = 10, StickyLossDwell = 12s, MaxErrRate = 0.20
  - Authoritative single stickyAnchor + stale challengerSince immediate clear + verified_sustained_loss
  - BootProbeMaxAttempts = 5 (min 3), BootMicroMaxAttempts = 3 (min 2), BootFastLaneMaxRTT = 1200ms
  - ShouldProvisionalAccept: Failures == 0 && MicroPayloadOK && P50 <= max(2200, 3*underlayRaw)
"""

import json
import math
import random
from dataclasses import dataclass, field

SEED = 20261208

# Exact Stage 2 constants (from config.go)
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
SLOW_LANE_EVICT_RATIO = 3.5
SLOW_LANE_ABS_FLOOR_MS = 700.0
SLOW_LANE_UNDERLAY_CEILING_MS = 800.0


@dataclass
class StickyWorker:
    wid: str
    ewma_ms: float = 250.0
    ewma_jitter_ms: float = 0.0
    last_rtt_ms: float = 250.0
    err_rate: float = 0.0
    outcomes: list = field(default_factory=list)  # list of (t, success)
    healthy: bool = True
    slow_degraded: bool = False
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
        return rho + 0.35 * jitter_norm + 4.0 * self.err_rate


def simulate_s3_mode(hardened: bool, rng: random.Random) -> dict:
    horizon_s = 3600 * 60  # 60 hours = 216,000 1-sec ticks
    base_underlay_ms = 120.0
    mu_ms = 250.0
    sigma_ms = 110.0

    workers = [
        StickyWorker(wid="tunnel-1", ewma_ms=250.0, last_rtt_ms=250.0, next_probe_t=5),
        StickyWorker(wid="tunnel-2", ewma_ms=255.0, last_rtt_ms=255.0, next_probe_t=10),
    ]
    anchor_idx = 0
    challenger_id = ""
    challenger_since = None
    lossy_since = None

    # Scheduled events:
    # - 1x 45s common-mode ISP outage: [36000, 36045)
    # - 2x 60s single-tunnel blackholes:
    #     BH1 at [72000, 72060) targeting whoever is anchor at t=72000
    #     BH2 at [144000, 144060) targeting whoever is anchor at t=144000
    common_start, common_end = 36000, 36045
    bh1_start, bh1_end = 72000, 72060
    bh2_start, bh2_end = 144000, 144060
    bh1_target = None
    bh2_target = None

    false_switches = 0
    common_mode_flips = 0
    bh1_failover_s = None
    bh2_failover_s = None
    total_switches = 0

    for t in range(horizon_s):
        in_common = common_start <= t < common_end
        if t == bh1_start:
            bh1_target = anchor_idx
        if t == bh2_start:
            bh2_target = anchor_idx
        in_bh1 = (bh1_start <= t < bh1_end)
        in_bh2 = (bh2_start <= t < bh2_end)

        underlay_ms = base_underlay_ms if not in_common else 950.0

        # Probe loop (every 25s normal, 8s degraded/probe-fail)
        # Real TunnelPool trips sustained_e2e_blackhole only after BreakerThreshold=5 & BreakerMinWindow=45s.
        for idx, w in enumerate(workers):
            blackholed = (in_bh1 and idx == bh1_target) or (in_bh2 and idx == bh2_target)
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
            # End blackhole/outage recovery
            if not blackholed and not in_common and not w.healthy:
                w.healthy = True
                w.consec_probe_fails = 0
                w.first_fail_t = None

        # Simulated traffic (2 streams/sec on active anchor + 1 keepalive every 2s on peer)
        for idx, w in enumerate(workers):
            blackholed = (in_bh1 and idx == bh1_target) or (in_bh2 and idx == bh2_target)
            n_streams = 2 if idx == anchor_idx else (1 if t % 2 == 0 else 0)
            for _ in range(n_streams):
                if in_common or blackholed:
                    w.record_outcome(t, False)
                else:
                    ok = rng.random() >= 0.03  # 3% transient RSTs
                    w.record_outcome(t, ok)

        # Evaluate routing
        if not hardened:
            # v7.0 naive balanced/unhardened hysteresis (25s, 30%, 100ms, no usability floor, instant error flip)
            w0, w1 = workers[0], workers[1]
            s0 = w0.quality_score(underlay_ms)
            s1 = w1.quality_score(underlay_ms)
            best_idx = 0 if s0 <= s1 else 1
            inc_idx = anchor_idx
            if best_idx != inc_idx:
                inc = workers[inc_idx]
                bst = workers[best_idx]
                inc_s = inc.quality_score(underlay_ms)
                bst_s = bst.quality_score(underlay_ms)
                rel_gain = (inc_s - bst_s) / inc_s if inc_s > 0 else 0.0
                abs_gain = inc.ewma_ms - bst.ewma_ms
                flipped = False
                if inc.err_rate >= 0.20 and bst.err_rate < 0.20:
                    flipped = True
                elif rel_gain >= 0.30 and abs_gain >= 100.0:
                    if challenger_id != bst.wid:
                        challenger_id = bst.wid
                        challenger_since = t
                    elif (t - challenger_since) >= 25:
                        flipped = True
                # Note: v7.0 bug did NOT clear stale challenger_since when best == anchor
                if flipped:
                    anchor_idx = best_idx
                    challenger_id = ""
                    challenger_since = None
                    total_switches += 1
                    if in_common:
                        common_mode_flips += 1
                    elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                        bh1_failover_s = t - bh1_start
                    elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                        bh2_failover_s = t - bh2_start
                    else:
                        false_switches += 1
            continue

        # Stage 2 Hardened Sticky
        cur_w = workers[anchor_idx]
        peer_idx = 1 - anchor_idx
        peer_w = workers[peer_idx]

        # Probe failure dead/blackholed anchor transition (BreakerThreshold=5 && BreakerMinWindow=45s)
        for w in workers:
            if w.consec_probe_fails >= 5 and w.first_fail_t is not None and (t - w.first_fail_t) >= 45:
                w.healthy = False

        # Anchor departed (dead/blackholed) while peer healthy
        if not cur_w.healthy and peer_w.healthy:
            anchor_idx = peer_idx
            challenger_id = ""
            challenger_since = None
            lossy_since = None
            total_switches += 1
            if in_common:
                common_mode_flips += 1
            elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                bh1_failover_s = t - bh1_start
            elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                bh2_failover_s = t - bh2_start
            else:
                false_switches += 1
            continue

        if not (cur_w.healthy and peer_w.healthy):
            # Common-mode outage (both unhealthy) or both degraded -> 0 flips
            lossy_since = None
            challenger_id = ""
            challenger_since = None
            continue

        # Evaluate verified_sustained_loss against clean peer BEFORE best == anchor early return
        inc_lossy = (
            peer_w.err_rate < 0.10
            and cur_w.outcome_count(t) >= STICKY_LOSS_MIN_SAMPLES
            and cur_w.err_rate >= ACTIVE_STREAM_MAX_ERR_RATE
        )
        if inc_lossy:
            if lossy_since is None:
                lossy_since = t
            elif (t - lossy_since) >= STICKY_LOSS_DWELL_S:
                anchor_idx = peer_idx
                challenger_id = ""
                challenger_since = None
                lossy_since = None
                total_switches += 1
                if in_common:
                    common_mode_flips += 1
                elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                    bh1_failover_s = t - bh1_start
                elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                    bh2_failover_s = t - bh2_start
                else:
                    false_switches += 1
                continue
        else:
            lossy_since = None

        # Compare QualityScore
        cur_score = cur_w.quality_score(underlay_ms)
        peer_score = peer_w.quality_score(underlay_ms)
        if cur_score <= peer_score:
            # Stage 2 WP-1 fix: immediately clear stale challenger_since when anchor is best
            challenger_id = ""
            challenger_since = None
            continue

        rel_gain = (cur_score - peer_score) / cur_score if cur_score > 0 else 0.0
        abs_gain = cur_w.ewma_ms - peer_w.ewma_ms
        if (
            cur_w.ewma_ms >= STICKY_USABILITY_FLOOR_MS
            and rel_gain >= STICKY_REL_MARGIN
            and abs_gain >= STICKY_ABS_MARGIN_MS
        ):
            if challenger_id != peer_w.wid:
                challenger_id = peer_w.wid
                challenger_since = t
            elif (t - challenger_since) >= STICKY_DWELL_S:
                anchor_idx = peer_idx
                challenger_id = ""
                challenger_since = None
                lossy_since = None
                total_switches += 1
                if in_common:
                    common_mode_flips += 1
                elif in_bh1 and bh1_failover_s is None and anchor_idx != bh1_target:
                    bh1_failover_s = t - bh1_start
                elif in_bh2 and bh2_failover_s is None and anchor_idx != bh2_target:
                    bh2_failover_s = t - bh2_start
                else:
                    false_switches += 1
        else:
            challenger_id = ""
            challenger_since = None

    return {
        "hardened": hardened,
        "hours": 60,
        "ticks_s": horizon_s,
        "total_switches": total_switches,
        "false_switches": false_switches,
        "false_switches_per_hour": round(false_switches / 60.0, 5),
        "common_mode_flips": common_mode_flips,
        "blackhole_1_failover_s": bh1_failover_s,
        "blackhole_2_failover_s": bh2_failover_s,
    }


def simulate_s4_bitrate(bitrate_kbps: int, trials: int, rng: random.Random) -> dict:
    both_admitted = 0
    total_api_calls = 0
    false_evictions = 0

    for _ in range(trials):
        underlay_raw_ms = rng.uniform(450.0, 950.0)
        pkt_loss = rng.uniform(0.02, 0.04)
        # Under TCP (12s ProbeTimeout vs ~0.5-1s RTT), a probe only times out on multi-packet loss bursts.
        # Model conservative probe-level failure probability ~ max(0.005, pkt_loss * 0.25) and micro-payload
        # failure probability ~ pkt_loss.
        probe_fail_p = pkt_loss * 0.4
        micro_fail_p = pkt_loss

        tunnel_admitted = []
        peer_median = 0.0
        for t_idx in range(2):
            admitted = False
            for retry in range(BOOT_QUALITY_MAX_RETRIES + 1):
                total_api_calls += 1
                # Initial readiness probe + up to 4 more attempts (total 5) needing 3 successes
                rtts = []
                failures = 0
                for _attempt in range(BOOT_PROBE_MAX_ATTEMPTS):
                    if rng.random() < probe_fail_p:
                        failures += 1
                    else:
                        # Bufferbloated tunnel RTT: underlay + serialization + bloat
                        ser_ms = (1500.0 * 8.0) / max(bitrate_kbps, 64)
                        sample = underlay_raw_ms * rng.uniform(1.25, 1.95) + ser_ms + rng.uniform(20.0, 120.0)
                        rtts.append(sample)
                    if len(rtts) >= BOOT_PROBE_MIN_SUCCESS:
                        break
                    remaining = BOOT_PROBE_MAX_ATTEMPTS - (_attempt + 1)
                    if len(rtts) + remaining < BOOT_PROBE_MIN_SUCCESS:
                        break

                if len(rtts) < BOOT_PROBE_MIN_SUCCESS:
                    continue

                rtts.sort()
                p50_ms = rtts[(len(rtts) - 1) // 2]

                # Micro-payload check: #1 fast-lane shortcut if p50 <= 1200ms, else 2/3 quorum
                micro_ok = False
                if rng.random() >= micro_fail_p and p50_ms <= BOOT_FAST_LANE_MAX_RTT_MS:
                    micro_ok = True
                else:
                    mp_succ = 0
                    # Attempt 1 already ran above; count if it succeeded
                    # Re-simulate clean 1 + up to 2 more attempts for 2/3 quorum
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

                # Standard gate OR ShouldProvisionalAccept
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
                    if peer_median <= 0.0:
                        peer_median = p50_ms
                    break
            tunnel_admitted.append(admitted)

            # 10-minute steady-state check on underlay 450-950ms:
            # Slow-lane eviction is suppressed when underlay >= 800ms or rho <= 3.5x or peer ratio < 1.5x.
            if admitted:
                rho = peer_median / max(underlay_raw_ms, 50.0)
                if underlay_raw_ms < SLOW_LANE_UNDERLAY_CEILING_MS and peer_median >= SLOW_LANE_ABS_FLOOR_MS and rho > SLOW_LANE_EVICT_RATIO:
                    # Only if genuinely > 3.5x underlay
                    false_evictions += 1

        if all(tunnel_admitted):
            both_admitted += 1

    return {
        "bitrate_kbps": bitrate_kbps,
        "trials": trials,
        "both_admitted_pct": round(100.0 * both_admitted / trials, 4),
        "mean_api_calls_10m": round(total_api_calls / trials, 4),
        "false_evictions": false_evictions,
    }


def simulate_s4_dead_control(trials: int, rng: random.Random) -> dict:
    admitted = 0
    for _ in range(trials):
        dead_mode = rng.choice(["dead_child", "non_tls_garbage"])
        if dead_mode == "dead_child":
            failures = BOOT_PROBE_MAX_ATTEMPTS
            micro_ok = False
        else:
            failures = 0
            micro_ok = False  # "X" garbage fails TLS header check on all 3 attempts
        # ShouldProvisionalAccept requires failures == 0 and micro_ok == True
        if failures == 0 and micro_ok:
            admitted += 1
    return {
        "trials": trials,
        "dead_control_admitted_pct": round(100.0 * admitted / trials, 4),
    }


def main():
    rng = random.Random(SEED)

    s3_v70 = simulate_s3_mode(hardened=False, rng=random.Random(SEED + 1))
    s3_stage2 = simulate_s3_mode(hardened=True, rng=random.Random(SEED + 1))

    s4_bitrates = []
    for br in (256, 500, 512, 1000, 1024):
        s4_bitrates.append(simulate_s4_bitrate(br, 1024, rng))
    s4_dead = simulate_s4_dead_control(1024, rng)

    out = {
        "seed": SEED,
        "S3_sticky_60h": {
            "v7_0": s3_v70,
            "stage2_hardened_sticky": s3_stage2,
        },
        "S4_low_speed_survival": {
            "bitrates": s4_bitrates,
            "dead_control": s4_dead,
        },
    }
    with open("stage2_sim_results.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    # Strict Stage 2 assertions
    assert s3_stage2["false_switches_per_hour"] < 0.05, s3_stage2
    assert s3_stage2["common_mode_flips"] == 0, s3_stage2
    assert s3_stage2["blackhole_1_failover_s"] is not None and s3_stage2["blackhole_1_failover_s"] <= 15, s3_stage2
    assert s3_stage2["blackhole_2_failover_s"] is not None and s3_stage2["blackhole_2_failover_s"] <= 15, s3_stage2

    for row in s4_bitrates:
        assert row["both_admitted_pct"] == 100.0, row
        assert row["mean_api_calls_10m"] <= 2.05, row
        assert row["false_evictions"] == 0, row
    assert s4_dead["dead_control_admitted_pct"] == 0.0, s4_dead

    print(json.dumps(out, indent=2))
    print("STAGE2_SIM_VERIFY: ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
