#!/usr/bin/env python3
"""Run BBR3 helper regressions on the development host.

Read pinned upstream files with git show, apply the package patches in a
temporary directory, and compile the extracted helpers with kernel stubs.
Requires Git, patch and a host C compiler. See ../DEVELOPMENT.md for usage.
"""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "c5c557584175b5fed8939bf91ec249aed158597d"
ROOT = Path(__file__).resolve().parents[1]


def function(source, name):
    """Extract a definition using the pinned upstream source format."""
    match = re.search(r"^static [^\n]*\b" + re.escape(name) + r"\([^;{]*\)\s*(?:#endif\s*)?\{", source, re.M)
    if not match:
        raise AssertionError(f"missing function: {name}")
    brace = source.index("{", match.start())
    depth, end = 1, brace + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


def block(source, start):
    begin = source.index(start)
    return source[begin:source.index("\n};", begin) + 3]


PREFIX = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint8_t __u8;
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min_t(t, a, b) min((t)(a), (t)(b))
#define max_t(t, a, b) max((t)(a), (t)(b))
#define DIV_ROUND_UP(a, b) (((a) + (b) - 1) / (b))
#define div_u64(a, b) ((u64)(a) / (b))
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x, v) (*(volatile __typeof__(x) *)&(x) = (v))
#define BBR_SCALE 8
#define BBR_UNIT 256
#define unlikely(x) (x)
#define likely(x) (x)
#define noinline __attribute__((noinline))
#define HZ 1000
#define BW_SCALE 24
#define USEC_PER_SEC 1000000
#define TCP_CLOSE 7
#define TCP_LISTEN 10
#define before(a, b) ((int32_t)((u32)(a) - (u32)(b)) < 0)
#define bbr_rs_tx_in_flight(rs) ((rs)->prior_in_flight)
#define bbr_rs_lost(rs) ((rs)->losses)
#define bbr_rs_delivered_ce(rs) ((rs)->delivered_ce)
#define bbr_param(sk, p) (bbr_##p)
#define INET_DIAG_BBRINFO 16
#define INET_DIAG_VEGASINFO 3
struct tcp_plb_state {
    u32 pause_until;
};
struct sock;
struct rate_sample {
    u64 prior_mstamp;
    bool is_retrans;
    u32 acked_sacked, prior_in_flight, delivered_ce, prior_delivered;
    long interval_us, rtt_us;
    int delivered, losses;
    bool is_app_limited, is_ack_delayed;
};
static inline u32 tcp_stamp_us_delta(u64 now, u64 then)
{ return now > then ? (u32)(now - then) : 0; }
struct tcp_bbr_info {
    u32 bbr_bw_lo, bbr_bw_hi, bbr_min_rtt, bbr_pacing_gain, bbr_cwnd_gain;
};
union tcp_cc_info {
    struct tcp_bbr_info bbr;
};
"""
STUBS = r"""
static u32 tcp_jiffies32;
#define after(a, b) before((b), (a))
#define msecs_to_jiffies(ms) (ms)
#define WARN_ONCE(cond, ...) assert(!(cond))
#define tcp_packets_in_flight(tp) ((tp)->inflight)
struct tcp_sock {
    u64 tcp_mstamp;
    u32 delivered, mss_cache, inflight, app_limited;
};
struct sock {
    struct bbr *state;
    struct bbr_ca_priv priv;
    struct tcp_sock tp;
    int sk_state;
};
static struct tcp_sock *tcp_sk(struct sock *s) { return &s->tp; }
static struct bbr *bbr_ca(const struct sock *s) { return s->state; }
static struct bbr_ca_priv *bbr_priv(const struct sock *s)
{
    return (struct bbr_ca_priv *)&s->priv;
}
static struct bbr **bbr_ca_slot(struct sock *s) { return &s->priv.state; }
static unsigned rate_calls, init_calls;
static bool fail_init;
static struct bbr access_state;
static void access_init(struct sock *s)
{
    init_calls++;
    if (!fail_init) {
        memset(&access_state, 0, sizeof(access_state));
        access_state.sk = s;
        s->priv.state = &access_state;
    }
}
static u32 bbr_bdp(const struct sock *s, u32 bw, int gain) { return (u64)bw * gain / BBR_UNIT; }
static void bbr_save_cwnd(struct sock *s) {}
static void bbr_check_probe_rtt_done(struct sock *s) {}
static u64 bbr_rate_bytes_per_sec(struct sock *sk, u64 rate, int gain, int margin);
static u64 bbr_bw_bytes_per_sec(struct sock *s, u64 bw)
{
    rate_calls++;
    return bbr_rate_bytes_per_sec(s, bw, BBR_UNIT, 0);
}
static void bbr_check_drain(struct sock *s, const struct rate_sample *r, struct bbr_context *c)
{
    (void)s;
    (void)r;
    (void)c;
}
static void bbr_update_cycle_phase(struct sock *s, const struct rate_sample *r,
                                   struct bbr_context *c)
{
    (void)s;
    (void)r;
    (void)c;
}
static u32 bbr_target_inflight(struct sock *s)
{
    (void)s;
    return 1000;
}
static void bbr_start_bw_probe_down(struct sock *s) { s->state->cycle_idx = BBR_BW_PROBE_DOWN; }
static struct bbr b;
static struct sock sk;
static struct rate_sample rs;
static unsigned tests;
static void reset(void)
{
    memset(&b, 0, sizeof(b));
    memset(&sk, 0, sizeof(sk));
    memset(&rs, 0, sizeof(rs));
    sk.state = &b;
    sk.priv.state = &b;
    b.probe_rtt_min_us = 100000;
    b.min_rtt_us = 100000;
    b.mode = BBR_PROBE_BW;
    b.cycle_idx = BBR_BW_PROBE_CRUISE;
    b.inflight_hi = ~0U;
    b.inflight_lo = ~0U;
    rs.prior_in_flight = 1000;
    rs.interval_us = 100000;
    rs.rtt_us = 100000;
    tcp_jiffies32 = 100;
    rate_calls = 0;
    init_calls = 0;
    fail_init = false;
    b.sk = &sk;
    b.bw_hi[0] = 1000;
    b.bw_lo = ~0U;
    sk.tp.mss_cache = 1460;
    sk.sk_state = 1;
}
#define CHECK(expr)                                                                            \
    do {                                                                                       \
        assert(expr);                                                                          \
        tests++;                                                                               \
    } while (0)
"""
TESTS = r"""
int main(void)
{
    int attr;
    union tcp_cc_info out;
    struct bbr_context ctx = {0};
    bool update = true;

    /* Short retransmit ACK phases do not prove a second plateau. */
    reset();
    b.mode = BBR_STARTUP;
    b.round_start = 1;
    b.full_bw = 100;
    ctx.sample_bw = 110;
    rs.is_retrans = true;
    sk.tp.tcp_mstamp = (1ULL << 32) - 50000;
    rs.prior_mstamp = sk.tp.tcp_mstamp - 1000;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 1);
    sk.tp.tcp_mstamp += 99999;
    rs.prior_mstamp = sk.tp.tcp_mstamp - 1000;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 1);
    sk.tp.tcp_mstamp++;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 2);
    rs.prior_mstamp = sk.tp.tcp_mstamp - b.min_rtt_us;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_now && b.full_bw_reached);

    reset();
    b.mode = BBR_STARTUP;
    b.round_start = 1;
    b.full_bw = 100;
    b.full_bw_cnt = 1;
    sk.tp.tcp_mstamp = 5000;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 2); /* not a retransmit */
    rs.is_retrans = true;
    ctx.sample_bw = 125;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(!b.full_bw_cnt && b.full_bw == 125);
    ctx.sample_bw = 0;
    b.full_bw_cnt = 1;
    b.min_rtt_us = ~0U;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 2);

    reset();
    b.full_bw = 100;
    b.round_start = 1;
    b.full_bw_cnt = 1;
    rs.is_retrans = true;
    b.cycle_mstamp = 42;
    sk.tp.tcp_mstamp = 50;
    bbr_check_full_bw_reached(&sk, &rs, &ctx);
    CHECK(b.full_bw_cnt == 2 && b.cycle_mstamp == 42);


    reset();
    rs.prior_in_flight = 256;
    rs.losses = 5;
    CHECK(!bbr_is_inflight_too_high(&sk, &rs));
    rs.losses = 6;
    CHECK(bbr_is_inflight_too_high(&sk, &rs));
    rs.losses = 0;
    rs.delivered = 100;
    rs.delivered_ce = 51;
    b.ecn_eligible = 1;
    CHECK(bbr_is_inflight_too_high(&sk, &rs));

    reset();
    b.cycle_idx = BBR_BW_PROBE_UP;
    for (unsigned i = 0; i < 4; i++) {
        b.full_bw_cnt = i;
        bbr_update_gains(&sk);
        CHECK(b.pacing_gain == 256 + (64U >> i));
    }
    b.cycle_idx = BBR_BW_PROBE_CRUISE;
    bbr_update_gains(&sk);
    CHECK(b.pacing_gain == 256);
    b.rounds_since_probe = 3;
    CHECK(!bbr_is_reno_coexistence_probe_time(&sk));
    b.loss_in_cycle = 1;
    CHECK(bbr_is_reno_coexistence_probe_time(&sk));
    b.ecn_in_cycle = 1;
    CHECK(!bbr_is_reno_coexistence_probe_time(&sk));
    b.ecn_in_cycle = 0;
    b.rounds_since_probe = 2;
    CHECK(!bbr_is_reno_coexistence_probe_time(&sk));

    reset();
    rs.losses = 10;
    rs.prior_in_flight = 400;
    bbr_handle_inflight_too_high(&sk, &rs);
    CHECK(b.inflight_hi == 1000);
    rs.delivered_ce = 1;
    bbr_handle_inflight_too_high(&sk, &rs);
    CHECK(b.inflight_hi == 703);
    rs.delivered_ce = 0;
    b.ecn_in_cycle = 1;
    bbr_handle_inflight_too_high(&sk, &rs);
    CHECK(b.inflight_hi == 703);
    b.ecn_in_cycle = 0;
    b.min_rtt_us = ~0U;
    bbr_handle_inflight_too_high(&sk, &rs);
    CHECK(b.inflight_hi == 703);

    reset();
    b.probe_rtt_min_us = rs.rtt_us;
    rs.is_ack_delayed = true;
    bbr_update_min_rtt(&sk, &rs);
    CHECK(!b.probe_rtt_min_stamp);
    rs.is_ack_delayed = false;
    bbr_update_min_rtt(&sk, &rs);
    CHECK(b.probe_rtt_min_stamp == 100);
    b.probe_rtt_round_done = 1;
    CHECK(bbr_probe_rtt_cwnd(&sk) == 500);
    tcp_jiffies32 += bbr_probe_rtt_win_ms + 1;
    rs.rtt_us++;
    bbr_update_min_rtt(&sk, &rs);
    CHECK(b.mode == BBR_PROBE_RTT && b.probe_rtt_done_stamp);
    CHECK(!b.probe_rtt_round_done && bbr_probe_rtt_cwnd(&sk) == 500);
    b.round_start = 1;
    bbr_update_min_rtt(&sk, &rs);
    CHECK(b.probe_rtt_round_done && bbr_probe_rtt_cwnd(&sk) == 1000);

    /* New loss or CE bypasses the app-limited fast path. */
    reset();
    b.try_fast_path = 1;
    rs.is_app_limited = true;
    ctx.sample_bw = 0;
    update = true;
    CHECK(bbr_run_fast_path(&sk, &update, &rs, &ctx));
    rs.losses = 1;
    CHECK(!bbr_run_fast_path(&sk, &update, &rs, &ctx));
    rs.losses = 0;
    rs.delivered_ce = 1;
    CHECK(!bbr_run_fast_path(&sk, &update, &rs, &ctx));

    /* The inlined accessor preserves ownership, listener and retry behavior. */
    reset();
    CHECK(access_ca(&sk) == &b && init_calls == 0);
    sk.priv.state = NULL;
    fail_init = true;
    CHECK(access_ca(&sk) == NULL && init_calls == 1);
    fail_init = false;
    CHECK(access_ca(&sk) == &access_state && init_calls == 2);
    CHECK(access_ca(&sk) == &access_state && init_calls == 2);
    reset();
    struct bbr foreign = {0};
    foreign.sk = (void *)(uintptr_t)1;
    sk.priv.state = &foreign;
    CHECK(access_ca(&sk) == &access_state && init_calls == 1);
    CHECK(foreign.sk == (void *)(uintptr_t)1);
    reset();
    sk.priv.state = NULL;
    sk.sk_state = TCP_LISTEN;
    CHECK(!access_ca(&sk) && !init_calls);
    sk.sk_state = TCP_CLOSE;
    CHECK(!access_ca(&sk) && !init_calls);
    sk.priv.state = &foreign;
    CHECK(!access_ca(&sk) && !init_calls);
    sk.priv.state = &b;
    CHECK(access_ca(&sk) == &b && !init_calls);

    /* Diagnostic caching preserves all visible values, including MSS changes. */
    reset();
    CHECK(bbr_bw(&sk) == 1000);
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 1);
    struct tcp_bbr_info saved = sk.priv.diag;
    for (int i = 0; i < 100; i++)
        bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 1 && !memcmp(&saved, &sk.priv.diag, sizeof(saved)));
    b.min_rtt_us = 234567;
    b.pacing_gain = 300;
    b.cwnd_gain = 400;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 1 && sk.priv.diag.bbr_min_rtt == 234567 &&
          sk.priv.diag.bbr_pacing_gain == 300 && sk.priv.diag.bbr_cwnd_gain == 400);
    sk.tp.mss_cache = 1200;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 2 &&
          sk.priv.diag.bbr_bw_lo == (u32)((1000ULL * 1200 * 1000000) >> BW_SCALE));
    b.bw_hi[1] = 2000;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 3);
    b.bw_lo = 500;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 4 &&
          sk.priv.diag.bbr_bw_lo == (u32)((500ULL * 1200 * 1000000) >> BW_SCALE));
    b.bw_lo = 0;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 5 && sk.priv.diag.bbr_bw_lo == 1);
    sk.priv.diag_bw_valid = false;
    bbr_update_diag(&sk, &b);
    CHECK(rate_calls == 6);
    b.bw_hi[0] = 1000000;
    b.bw_hi[1] = 0;
    b.bw_lo = ~0U;
    sk.tp.mss_cache = 9000;
    bbr_update_diag(&sk, &b);
    u64 expected = (1000000ULL * 9000 * 1000000) >> BW_SCALE;
    CHECK(sk.priv.diag.bbr_bw_lo == (u32)expected &&
          sk.priv.diag.bbr_bw_hi == (expected >> 32));
    rate_calls = 0;
    bbr_update_diag(&sk, NULL);
    CHECK(!rate_calls);

    /* Diagnostic reads with a poisoned state pointer. */
    reset();
    b.min_rtt_us = 123456;
    b.pacing_gain = 320;
    b.cwnd_gain = 512;
    bbr_update_diag(&sk, &b);
    sk.state = (void *)(uintptr_t)1;
    sk.priv.state = (void *)(uintptr_t)1;
    CHECK(bbr_get_info(&sk, 1U << (INET_DIAG_BBRINFO - 1), &attr, &out) == sizeof(out.bbr));
    CHECK(attr == INET_DIAG_BBRINFO && out.bbr.bbr_min_rtt == 123456);
    CHECK(out.bbr.bbr_bw_lo == (u32)((1000ULL * 1460 * 1000000) >> BW_SCALE) &&
          out.bbr.bbr_pacing_gain == 320);
    CHECK(!bbr_get_info(&sk, 0, &attr, &out));
    printf("PASS: %u helper assertions (controlled kernel dependencies)\n", tests);
    return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    args = parser.parse_args()
    upstream = args.upstream.resolve()
    actual = subprocess.check_output(["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True).strip()
    if actual != PIN:
        parser.error(f"expected pinned upstream {PIN}, got {actual}")
    with tempfile.TemporaryDirectory(prefix="bbr3-regression-") as tmp:
        work = Path(tmp)
        # Read committed files, regardless of changes in the caller's checkout.
        for filename in ("Makefile", "tcp_bbr3.c", "bbr_compat.h"):
            contents = subprocess.check_output(["git", "-C", str(upstream), "show", f"{PIN}:{filename}"])
            (work / filename).write_bytes(contents)
        for patch in sorted((ROOT / "patches").glob("*.patch")):
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", str(patch)], cwd=work, check=True)
        source = (work / "tcp_bbr3.c").read_text()
        compat = (work / "bbr_compat.h").read_text()
        # Check diagnostic access and sample/reset ordering.
        reader = function(source, "bbr_get_info")
        assert "bbr_ca(" not in reader and "bbr_ca_slot(" not in reader and "->state" not in reader
        assert "sizeof(struct bbr_ca_priv) > ICSK_CA_PRIV_SIZE" in source
        mainfn = function(source, "bbr_main")
        assert mainfn.index("bbr_update_latest_delivery_signals") < mainfn.index("bbr_run_fast_path")
        assert mainfn.index("bbr_update_diag") > mainfn.index("bbr_set_cwnd")
        assert "!bbr_rs_lost(rs)" in function(source, "bbr_run_fast_path")
        assert "bbr_priv(sk)->diag_bw_valid = false;" in source
        helpers = [
            "bbr_reset_full_bw", "bbr_check_full_bw_reached",
            "bbr_max_bw", "bbr_bw", "bbr_rate_bytes_per_sec",
            "bbr_is_inflight_too_high", "bbr_handle_inflight_too_high",
            "bbr_update_gains", "bbr_probe_rtt_cwnd", "bbr_update_min_rtt",
            "bbr_is_reno_coexistence_probe_time",
            "bbr_run_fast_path", "bbr_update_diag", "bbr_get_info",
        ]
        names = set(re.findall(r"bbr_param\(sk, (\w+)\)", "\n".join(function(source, n) for n in helpers)))
        names.add("full_bw_cnt")
        constants = "\n".join(line for line in source.splitlines()
                              if re.match(r"^static const \w+ bbr_(\w+)\s*=", line)
                              and line.split()[3] in {"bbr_" + name for name in names})
        constants += "\n" + block(source, "static const int bbr_pacing_gain[] = {")
        generated = PREFIX + "\n" + constants + "\n"
        for name in ("enum bbr_mode {", "enum bbr_pacing_gain_phase {", "enum bbr_ack_phase {", "struct bbr {", "struct bbr_context {"):
            generated += block(source, name) + "\n"
        generated += block(compat, "struct bbr_ca_priv {") + "\n" + STUBS
        for name in ("bbr_ca_slow", "bbr_ca"):
            accessor = function(source, name)
            accessor = accessor.replace("bbr_ca_slow", "access_slow").replace("bbr_ca(", "access_ca(").replace("bbr_init(", "access_init(")
            generated += accessor + "\n"
        generated += "\n".join(function(source, name) for name in helpers)
        generated += TESTS
        (work / "probe.c").write_text(generated)
        compiler = os.environ.get("CC", "cc")
        subprocess.run([compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter",
                        "-Werror", str(work / "probe.c"), "-o", str(work / "probe")], check=True)
        subprocess.run([str(work / "probe")], check=True)
        print("PASS: exact pinned source, zero-fuzz patch series, diagnostic and call-order checks")


if __name__ == "__main__":
    main()
