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
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
typedef uint64_t u64; typedef uint8_t __u8;
#define min(a,b) ((a)<(b)?(a):(b))
#define max(a,b) ((a)>(b)?(a):(b))
#define min_t(t,a,b) min((t)(a),(t)(b))
#define max_t(t,a,b) max((t)(a),(t)(b))
#define DIV_ROUND_UP(a,b) (((a)+(b)-1)/(b))
#define div_u64(a,b) ((u64)(a)/(b))
#define div64_u64(a,b) ((u64)(a)/(b))
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x,v) (*(volatile __typeof__(x) *)&(x) = (v))
#define BBR_SCALE 8
#define BBR_UNIT 256
#define unlikely(x) (x)
#define likely(x) (x)
#define noinline __attribute__((noinline))
#define CONFIG_SYSCTL 1
#define HZ 1000
#define BW_SCALE 24
#define USEC_PER_SEC 1000000
#define TCP_CLOSE 7
#define TCP_LISTEN 10
#define before(a,b) ((int32_t)((u32)(a)-(u32)(b)) < 0)
#define bbr_rs_tx_in_flight(rs) ((rs)->prior_in_flight)
#define bbr_rs_lost(rs) ((rs)->losses)
#define bbr_rs_delivered_ce(rs) ((rs)->delivered_ce)
#define bbr_param(sk,p) (params.p)
#define INET_DIAG_BBRINFO 16
#define INET_DIAG_VEGASINFO 3
struct tcp_plb_state {u32 pause_until;};
struct sock;
struct rate_sample {u32 losses, acked_sacked, prior_in_flight, delivered_ce, prior_delivered;
    int interval_us, rtt_us, delivered;
    bool is_app_limited, is_ack_delayed;};
struct tcp_bbr_info {u32 bbr_bw_lo, bbr_bw_hi, bbr_min_rtt,
    bbr_pacing_gain, bbr_cwnd_gain;};
union tcp_cc_info {struct tcp_bbr_info bbr;};
"""
STUBS = r"""
static u32 tcp_jiffies32;
#define TCP_CA_Loss 4
#define tcp_plb_update_state_upon_rto(sk,p) ((void)0)
#define tcp_snd_cwnd(tp) ((tp)->cwnd)
#define tcp_snd_cwnd_set(tp,v) ((tp)->cwnd=(v))
#define __net_init
#define __net_exit
struct net {struct bbr_net bn;};
struct ctl_table {void *data;};
struct ctl_table_header {int id;};
static struct ctl_table table[2];
static struct ctl_table_header header;
static int fail_alloc, fail_register, frees, unregisters, warnings;
static int bbr_lfn_loss_thresh_pct=1, bbr_lfn_min_rtt_fresh_ms=15000;
#define net_generic(net,id) (&(net)->bn)
#define kmemdup(a,n,f) (fail_alloc ? NULL : table)
#define register_net_sysctl_sz(a,p,t,n) (fail_register ? NULL : &header)
#define kfree(t) do { if(t) frees++; } while(0)
#define unregister_net_sysctl_table(h) (unregisters++)
#define pr_warn_ratelimited(...) (warnings++)
struct tcp_sock {u32 delivered, mss_cache, cwnd;};
struct sock {struct bbr *state; struct bbr_ca_priv priv; struct tcp_sock tp; int sk_state;};
static struct tcp_sock *tcp_sk(struct sock *s) {return &s->tp;}
static int pct = 1;
static bool fresh = true;
static struct {u32 loss_thresh, ecn_thresh, fast_path, beta;} params = {5, 128, 1, 77};
static struct bbr *bbr_ca(const struct sock *s) {return s->state;}
static struct bbr_ca_priv *bbr_priv(const struct sock *s) {
    return (struct bbr_ca_priv *)&s->priv;
}
static struct bbr **bbr_ca_slot(struct sock *s) {return &s->priv.state;}
static int bbr_lfn_pct(const struct sock *s) {(void)s; return pct;}
static bool bbr_lfn_min_rtt_fresh(const struct sock *s) {(void)s; return fresh;}
static unsigned bdp_calls, rate_calls, init_calls;
static bool fail_init;
static struct bbr access_state;
static void access_init(struct sock *s) {
    init_calls++;
    if (!fail_init) {memset(&access_state,0,sizeof(access_state));
        access_state.sk=s;s->priv.state=&access_state;}
}
static u32 bbr_bdp(const struct sock *s, u32 bw, int gain) {
    (void)s; (void)gain; bdp_calls++; return bw;
}
static u64 bbr_rate_bytes_per_sec(struct sock *sk, u64 rate, int gain, int margin);
static u64 bbr_bw_bytes_per_sec(struct sock *s, u64 bw) {
    rate_calls++; return bbr_rate_bytes_per_sec(s,bw,BBR_UNIT,0);
}
static void bbr_check_drain(struct sock *s, const struct rate_sample *r, struct bbr_context *c) {(void)s;(void)r;(void)c;}
static void bbr_update_cycle_phase(struct sock *s, const struct rate_sample *r, struct bbr_context *c) {(void)s;(void)r;(void)c;}
static void bbr_update_min_rtt(struct sock *s, const struct rate_sample *r) {(void)s;(void)r;}
static u32 bbr_target_inflight(struct sock *s) {(void)s;return 1000;}
static void bbr_start_bw_probe_down(struct sock *s) {s->state->cycle_idx=BBR_BW_PROBE_DOWN;}
static void bbr_advance_max_bw_filter(struct sock *s) {(void)s;}
static void bbr_start_bw_probe_refill(struct sock *s, u32 n) {(void)n;s->state->cycle_idx=BBR_BW_PROBE_REFILL;}
static void bbr_probe_inflight_hi_upward(struct sock *s, const struct rate_sample *r) {(void)s;(void)r;}
static struct bbr b;
static struct sock sk;
static struct rate_sample rs;
static unsigned tests;
static void reset(void) {
    memset(&b, 0, sizeof(b)); memset(&sk, 0, sizeof(sk));
    memset(&rs, 0, sizeof(rs)); sk.state=&b; sk.priv.state=&b;
    b.min_rtt_us=100000; b.mode=BBR_PROBE_BW;
    b.cycle_idx=BBR_BW_PROBE_CRUISE; b.lfn_config_pct=1;
    b.inflight_hi=~0U; b.inflight_lo=~0U;
    rs.prior_in_flight=1000; rs.interval_us=100000; rs.rtt_us=100000;
    pct=1; fresh=true;bdp_calls=0;rate_calls=0;init_calls=0;fail_init=false;
    b.sk=&sk;b.bw_hi[0]=1000;b.bw_lo=~0U;sk.tp.mss_cache=1460;sk.sk_state=1;
}
static void learned(void) {
    b.lfn_floor=30; b.lfn_has_baseline=1; b.lfn_floor_stamp=tcp_jiffies32; b.lfn_cruise_rounds=4;
}
#define CHECK(expr) do { assert(expr); tests++; } while (0)
"""
TESTS = r"""
static void sample_round(int phase, u32 qd, u32 flight, u32 total, u32 lost) {
    b.cycle_idx=phase; rs.rtt_us=100000+qd; rs.prior_in_flight=flight;
    rs.acked_sacked=total-lost; rs.losses=lost;
    bbr_lfn_note_sample(&sk,&rs); b.loss_round_start=1;
    bbr_lfn_round_finish(&sk,b.mode,phase);
}
static void cruise(u32 qd, u32 lost) {
    sample_round(BBR_BW_PROBE_CRUISE,qd,1000,1000,lost);
}
static void train(void) {
    reset();
    for(int i=0;i<4;i++) cruise(1000,43);
    assert(b.lfn_floor==30 && b.lfn_p_probe==30 && b.lfn_cruise_rounds==4);
}
static void trip_slope(void) {
    train(); sample_round(BBR_BW_PROBE_UP,1000,1100,1000,80);
    assert(b.lfn_slope_bad && !b.lfn_cruise_rounds);
}
static void test_slope(void) {
    train();
    sample_round(BBR_BW_PROBE_UP,1000,8,8,1);
    CHECK(!b.lfn_slope_bad && b.lfn_p_probe==30);
    sample_round(BBR_BW_PROBE_UP,1000,499,1000,80);
    sample_round(BBR_BW_PROBE_UP,1000,1000,8,1);
    CHECK(!b.lfn_slope_bad && b.lfn_p_probe==30);
    fresh=false; sample_round(BBR_BW_PROBE_UP,1000,1000,1000,80);fresh=true;
    rs.delivered_ce=1;sample_round(BBR_BW_PROBE_UP,1000,1000,1000,80);rs.delivered_ce=0;
    rs.is_app_limited=true;bbr_lfn_note_sample(&sk,&rs);rs.is_app_limited=false;
    sample_round(BBR_BW_PROBE_UP,1000,1000,1000,80);
    CHECK(!b.lfn_slope_bad && b.lfn_p_probe==30);
    b.bw_lo=500;sample_round(BBR_BW_PROBE_UP,5000,250,250,20);
    CHECK(b.lfn_slope_bad && !b.lfn_cruise_rounds);
    train();b.bw_hi[0]=8;sample_round(BBR_BW_PROBE_UP,0,8,8,1);
    CHECK(!b.lfn_slope_bad);
    trip_slope();
    for(int i=0;i<7;i++) cruise(3000,30);
    CHECK(b.lfn_slope_bad && !bbr_lfn_thresh_tenths(&sk));
    cruise(5000,25);
    CHECK(!b.lfn_slope_bad && b.lfn_floor==30 && b.lfn_p_probe==30);
    CHECK(bbr_lfn_thresh_tenths(&sk)==40);
    trip_slope();
    for(int i=0;i<7;i++) cruise(3000,30);
    rs.delivered_ce=1;cruise(3000,30);rs.delivered_ce=0;cruise(3000,30);
    CHECK(b.lfn_slope_bad);
    for(int i=0;i<10;i++) cruise(3000,31);
    CHECK(b.lfn_slope_bad && b.lfn_floor==30);
    for(int i=0;i<10;i++) sample_round(BBR_BW_PROBE_CRUISE,3000,499,1000,0);
    CHECK(b.lfn_slope_bad);
    for(int i=0;i<3;i++) {cruise(2000,30);cruise(3000,30);}
    CHECK(b.lfn_slope_bad);cruise(2000,30);CHECK(!b.lfn_slope_bad);
    train();b.bw_hi[0]=100;
    sample_round(BBR_BW_PROBE_UP,1000,100,51,4);
    CHECK(!b.lfn_slope_bad && b.lfn_p_probe==30);
    sample_round(BBR_BW_PROBE_UP,1000,100,52,4);
    CHECK(b.lfn_slope_bad);
    trip_slope();
    for(int i=0;i<7;i++) cruise(3000,30);
    cruise(5001,0);CHECK(!b.lfn_slow_rounds && b.lfn_slope_bad);
    for(int i=0;i<7;i++) cruise(3000,30);
    fresh=false;cruise(3000,30);fresh=true;
    CHECK(!b.lfn_slow_rounds && b.lfn_slope_bad);
    for(int i=0;i<7;i++) cruise(3000,30);
    sample_round(BBR_BW_PROBE_CRUISE,3000,1051,1000,30);
    CHECK(!b.lfn_slow_rounds && b.lfn_slope_bad);
    reset();for(int i=0;i<10;i++) cruise(3000,30);
    CHECK(!b.lfn_floor && !b.lfn_cruise_rounds);
}
static void test_history(void) {
    tcp_jiffies32=~0U-5000;trip_slope();
    tcp_jiffies32+=59*HZ;
    for(int i=0;i<8;i++) cruise(3000,30);
    CHECK(b.lfn_floor==30 && !b.lfn_slope_bad);
    tcp_jiffies32+=HZ;rs.losses=30;rs.acked_sacked=970;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!b.lfn_floor && !b.lfn_cruise_rounds && b.lfn_round_invalid);
    CHECK(!bbr_lfn_round_exempt(&sk,&rs) && b.round_lost==30);
    tcp_jiffies32=0;train();tcp_jiffies32+=59*HZ;cruise(1000,30);
    tcp_jiffies32+=2*HZ;cruise(3000,30);CHECK(b.lfn_floor==30);
    train();rs.losses=100;rs.acked_sacked=900;bbr_lfn_note_sample(&sk,&rs);bbr_undo_cwnd(&sk);
    CHECK(b.lfn_round_invalid && b.lfn_floor==30 && b.round_lost==100);
    bbr_lfn_round_finish(&sk,b.mode,b.cycle_idx);
    CHECK(b.lfn_floor==30 && b.lfn_cruise_rounds==4 && !b.lfn_round_invalid);
    bbr_set_state(&sk,TCP_CA_Loss);bbr_set_state(&sk,0);bbr_undo_cwnd(&sk);
    CHECK(!b.lfn_floor && !b.lfn_p_probe && !b.lfn_cruise_rounds && b.lfn_round_invalid);
    cruise(1000,30);CHECK(!b.lfn_floor);cruise(1000,30);CHECK(b.lfn_cruise_rounds==1);
    trip_slope();tcp_jiffies32+=60*HZ;cruise(3000,30);
    CHECK(!b.lfn_slope_bad && !b.lfn_floor);
}
static void test_sysctl(void) {
    struct net ok={0}, nomem={0}, rejected={0};
    CHECK(!bbr_net_init(&ok) && ok.bn.hdr && table[0].data==&ok.bn.loss_thresh_pct);
    bbr_net_exit(&ok);CHECK(frees==1 && unregisters==1);
    fail_alloc=1;CHECK(!bbr_net_init(&nomem) && !nomem.bn.hdr && nomem.bn.loss_thresh_pct==1);
    bbr_net_exit(&nomem);CHECK(frees==1 && unregisters==1);
    fail_alloc=0;fail_register=1;
    CHECK(!bbr_net_init(&rejected) && !rejected.bn.table && rejected.bn.min_rtt_fresh_ms==15000);
    bbr_net_exit(&rejected);CHECK(frees==2 && unregisters==1 && warnings==2);
}
int main(void) {
    test_slope();test_history();test_sysctl();
    u32 rate; int attr; union tcp_cc_info out;
    struct bbr_context ctx={0};bool update=true;
    reset(); CHECK(!bbr_lfn_calc_rate(0, 7, &rate));
    CHECK(bbr_lfn_calc_rate(0, 8, &rate) && rate==0);
    CHECK(bbr_lfn_calc_rate(501, 9499, &rate) && rate==51);
    CHECK(bbr_lfn_calc_rate(~0U, ~0U, &rate) && rate==500);

    /* Queue growth revokes both loss exemptions. */
    reset(); learned(); rs.losses=30; rs.acked_sacked=970;
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(bbr_lfn_loss_tolerated(&sk,&rs));
    rs.losses=0; rs.acked_sacked=0; rs.rtt_us=120000;
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(b.lfn_round_has_rtt && b.lfn_round_max_qd==20000);
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    CHECK(!bbr_lfn_round_exempt(&sk,&rs));
    CHECK(b.lfn_cruise_rounds==0);

    /* STARTUP caps, disable switch and RTT freshness. */
    reset(); b.mode=BBR_STARTUP; pct=2; b.lfn_config_pct=2;
    rs.losses=40; rs.acked_sacked=960; bbr_lfn_note_sample(&sk,&rs);
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    pct=1; b.lfn_config_pct=1; CHECK(bbr_lfn_loss_tolerated(&sk,&rs));
    pct=0; CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    pct=1; fresh=false; CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    fresh=true; b.min_rtt_us=40000; CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    b.min_rtt_us=100000; b.lfn_round_max_qd=2001;
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));

    /* Missing RTT samples and rounds below the packet minimum. */
    reset(); learned(); b.round_lost=30; b.round_acked=970;
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    b.lfn_round_has_rtt=1; b.round_lost=1; b.round_acked=6;
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));

    /* An unfinished loss round must not stop PROBE_UP. */
    reset();b.cycle_idx=BBR_BW_PROBE_UP;b.bw_probe_samples=1;
    b.ack_phase=BBR_ACKS_PROBE_FEEDBACK;rs.prior_in_flight=200;
    rs.losses=1;rs.acked_sacked=20;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!b.loss_round_start && b.round_lost==1 && b.round_acked==20);
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    bbr_adapt_upper_bounds(&sk,&rs,&ctx);
    CHECK(b.cycle_idx==BBR_BW_PROBE_UP && b.bw_probe_samples);

    /* Even a learned LFN baseline cannot exempt 1/21, so timing matters. */
    learned();CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    rs.losses=0;rs.acked_sacked=179;bbr_lfn_note_sample(&sk,&rs);
    b.loss_round_start=1;
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    bbr_adapt_upper_bounds(&sk,&rs,&ctx);
    CHECK(b.cycle_idx==BBR_BW_PROBE_UP);

    /* Completed high-loss rounds still stop probing without new loss on the ACK. */
    reset();pct=0;b.lfn_config_pct=0;b.cycle_idx=BBR_BW_PROBE_UP;
    b.bw_probe_samples=1;b.ack_phase=BBR_ACKS_PROBE_FEEDBACK;
    rs.losses=6;rs.acked_sacked=194;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    rs.losses=0;b.loss_round_start=1;
    CHECK(bbr_is_inflight_too_high(&sk,&rs));
    bbr_adapt_upper_bounds(&sk,&rs,&ctx);
    CHECK(b.cycle_idx==BBR_BW_PROBE_DOWN && !b.bw_probe_samples);

    /* A completed small flight still uses its actual loss rate. */
    reset();pct=0;b.lfn_config_pct=0;b.round_lost=1;b.round_acked=20;
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    b.loss_round_start=1;CHECK(bbr_is_inflight_too_high(&sk,&rs));

    /* Drive the real delivery marker across a boundary before resetting counts. */
    reset();pct=0;b.lfn_config_pct=0;b.cycle_idx=BBR_BW_PROBE_UP;
    b.loss_round_delivered=100;sk.tp.delivered=120;rs.prior_delivered=99;
    rs.losses=1;rs.acked_sacked=20;
    bbr_update_latest_delivery_signals(&sk,&rs,&ctx);
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(!b.loss_round_start && !bbr_is_inflight_too_high(&sk,&rs));
    sk.tp.delivered=299;rs.prior_delivered=100;rs.losses=0;rs.acked_sacked=179;
    bbr_update_latest_delivery_signals(&sk,&rs,&ctx);
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(b.loss_round_start && b.round_lost==1 && b.round_acked==199);
    CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_UP);
    CHECK(!b.round_lost && !b.round_acked);
    sk.tp.delivered=300;rs.prior_delivered=298;rs.acked_sacked=1;
    bbr_update_latest_delivery_signals(&sk,&rs,&ctx);
    CHECK(!b.loss_round_start);

    /* ECN remains actionable before the round boundary. */
    reset();b.ecn_eligible=1;rs.delivered=10;rs.delivered_ce=6;
    CHECK(!b.loss_round_start && bbr_is_inflight_too_high(&sk,&rs));

    /* Round loss checks on an ACK with no newly marked loss. */
    reset(); pct=0; b.lfn_config_pct=0;
    for (int i=0;i<40;i++) {rs.losses=1;rs.acked_sacked=24;
        bbr_lfn_note_sample(&sk,&rs);}
    rs.losses=0; rs.acked_sacked=0;b.loss_round_start=1;
    CHECK(bbr_is_inflight_too_high(&sk,&rs));
    CHECK(b.loss_in_round);
    b.min_rtt_us=1000; CHECK(bbr_is_inflight_too_high(&sk,&rs));
    b.round_lost=5;b.round_acked=251;CHECK(!bbr_is_inflight_too_high(&sk,&rs));
    b.round_lost=6;b.round_acked=250;CHECK(bbr_is_inflight_too_high(&sk,&rs));
    bbr_lfn_round_reset(&b); CHECK(!bbr_is_inflight_too_high(&sk,&rs));

    /* App-limited phase, inflight, queue and CE observations. */
    reset(); learned(); rs.losses=30;rs.acked_sacked=970;
    bbr_lfn_note_sample(&sk,&rs); b.cycle_idx=BBR_BW_PROBE_UP;
    rs.losses=0;rs.acked_sacked=0;rs.is_app_limited=true;
    rs.prior_in_flight=2000;rs.rtt_us=120000;rs.delivered_ce=1;
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(b.lfn_round_probing && b.lfn_round_non_cruise);
    CHECK(b.round_max_tx==2000 && b.lfn_round_max_qd==20000);
    CHECK(b.lfn_round_ecn && !bbr_lfn_loss_tolerated(&sk,&rs));

    /* Configuration changes reset learning but preserve loss counts. */
    reset();learned();rs.losses=30;rs.acked_sacked=970;
    bbr_lfn_note_sample(&sk,&rs);pct=0;rs.losses=0;rs.acked_sacked=0;
    bbr_lfn_note_sample(&sk,&rs);
    CHECK(b.round_lost==30 && b.lfn_floor==0 && b.lfn_round_invalid);
    pct=1;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));

    /* Cruise learning and the four-round confidence threshold. */
    reset();rs.losses=30;rs.acked_sacked=970;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!bbr_lfn_round_exempt(&sk,&rs));
    for(int i=0;i<4;i++) {
        if(i) bbr_lfn_note_sample(&sk,&rs);
        b.loss_round_start=1;
        bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_CRUISE);
    }
    CHECK(b.lfn_cruise_rounds==4 && b.lfn_floor>20);
    bbr_lfn_note_sample(&sk,&rs);CHECK(bbr_lfn_round_exempt(&sk,&rs));
    b.lfn_slope_bad=1;pct=5;CHECK(!bbr_lfn_thresh_tenths(&sk));

    /* Queue-delay limits for recovery and learning. */
    reset();b.lfn_cut_by_queue=1;b.inflight_hi=500;b.inflight_lo=500;
    rs.acked_sacked=1000;bbr_lfn_note_sample(&sk,&rs);
    rs.acked_sacked=0;rs.rtt_us=120000;bbr_lfn_note_sample(&sk,&rs);
    b.loss_round_start=1;bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_CRUISE);
    CHECK(b.inflight_hi==500 && b.lfn_cruise_rounds==0);
    rs.rtt_us=100000;rs.acked_sacked=1000;bbr_lfn_note_sample(&sk,&rs);
    b.loss_round_start=1;bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_CRUISE);
    CHECK(b.inflight_hi==1000 && b.inflight_lo==1000 && !b.lfn_cut_by_queue);

    /* CE alone, delayed-only samples, exact delay boundaries, manual cap. */
    reset();learned();rs.losses=30;rs.acked_sacked=970;rs.delivered_ce=1;
    bbr_lfn_note_sample(&sk,&rs);CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    CHECK(!bbr_lfn_round_exempt(&sk,&rs));
    reset();learned();rs.losses=30;rs.acked_sacked=970;rs.is_ack_delayed=true;
    bbr_lfn_note_sample(&sk,&rs);CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    reset();learned();rs.losses=30;rs.acked_sacked=970;rs.is_app_limited=true;
    bbr_lfn_note_sample(&sk,&rs);CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    reset();pct=4;b.lfn_config_pct=4;rs.losses=30;rs.acked_sacked=970;
    rs.rtt_us=105000;bbr_lfn_note_sample(&sk,&rs);
    CHECK(bbr_lfn_loss_tolerated(&sk,&rs));
    rs.rtt_us=105001;rs.losses=0;rs.acked_sacked=0;bbr_lfn_note_sample(&sk,&rs);
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    reset();b.mode=BBR_STARTUP;b.round_lost=501;b.round_acked=9499;b.lfn_round_has_rtt=1;
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));
    b.round_lost=500;b.round_acked=9500;b.lfn_round_max_qd=2000;
    CHECK(bbr_lfn_loss_tolerated(&sk,&rs));

    /* Inflight limits include the round peak. */
    reset();pct=4;b.lfn_config_pct=4;rs.losses=30;rs.acked_sacked=970;
    rs.prior_in_flight=2000;bbr_lfn_note_sample(&sk,&rs);
    rs.losses=0;rs.acked_sacked=0;rs.prior_in_flight=1000;
    CHECK(!bbr_lfn_loss_tolerated(&sk,&rs));

    /* New loss or CE bypasses the app-limited fast path. */
    reset();b.try_fast_path=1;rs.is_app_limited=true;
    ctx.sample_bw=0;update=true;
    CHECK(bbr_run_fast_path(&sk,&update,&rs,&ctx));
    rs.losses=1;CHECK(!bbr_run_fast_path(&sk,&update,&rs,&ctx));
    rs.losses=0;rs.delivered_ce=1;CHECK(!bbr_run_fast_path(&sk,&update,&rs,&ctx));

    /* The inlined accessor preserves ownership, listener and retry behavior. */
    reset();CHECK(access_ca(&sk)==&b && init_calls==0);
    sk.priv.state=NULL;fail_init=true;
    CHECK(access_ca(&sk)==NULL && init_calls==1);
    fail_init=false;CHECK(access_ca(&sk)==&access_state && init_calls==2);
    CHECK(access_ca(&sk)==&access_state && init_calls==2);
    reset();struct bbr foreign={0};foreign.sk=(void *)(uintptr_t)1;
    sk.priv.state=&foreign;CHECK(access_ca(&sk)==&access_state && init_calls==1);
    CHECK(foreign.sk==(void *)(uintptr_t)1);
    reset();sk.priv.state=NULL;sk.sk_state=TCP_LISTEN;
    CHECK(!access_ca(&sk) && !init_calls);
    sk.sk_state=TCP_CLOSE;CHECK(!access_ca(&sk) && !init_calls);
    sk.priv.state=&foreign;CHECK(!access_ca(&sk) && !init_calls);
    sk.priv.state=&b;CHECK(access_ca(&sk)==&b && !init_calls);

    /* Diagnostic caching preserves all visible values, including MSS changes. */
    reset();CHECK(bbr_bw(&sk)==1000);bbr_update_diag(&sk,&b);CHECK(rate_calls==1);
    struct tcp_bbr_info saved=sk.priv.diag;
    for(int i=0;i<100;i++) bbr_update_diag(&sk,&b);
    CHECK(rate_calls==1 && !memcmp(&saved,&sk.priv.diag,sizeof(saved)));
    b.min_rtt_us=234567;b.pacing_gain=300;b.cwnd_gain=400;
    bbr_update_diag(&sk,&b);
    CHECK(rate_calls==1 && sk.priv.diag.bbr_min_rtt==234567 &&
        sk.priv.diag.bbr_pacing_gain==300 && sk.priv.diag.bbr_cwnd_gain==400);
    sk.tp.mss_cache=1200;bbr_update_diag(&sk,&b);
    CHECK(rate_calls==2 && sk.priv.diag.bbr_bw_lo==(u32)((1000ULL*1200*1000000)>>BW_SCALE));
    b.bw_hi[1]=2000;bbr_update_diag(&sk,&b);CHECK(rate_calls==3);
    b.bw_lo=500;bbr_update_diag(&sk,&b);
    CHECK(rate_calls==4 && sk.priv.diag.bbr_bw_lo==(u32)((500ULL*1200*1000000)>>BW_SCALE));
    b.bw_lo=0;bbr_update_diag(&sk,&b);CHECK(rate_calls==5 && sk.priv.diag.bbr_bw_lo==1);
    sk.priv.diag_bw_valid=false;bbr_update_diag(&sk,&b);CHECK(rate_calls==6);
    b.bw_hi[0]=1000000;b.bw_hi[1]=0;b.bw_lo=~0U;sk.tp.mss_cache=9000;
    bbr_update_diag(&sk,&b);
    u64 expected=(1000000ULL*9000*1000000)>>BW_SCALE;
    CHECK(sk.priv.diag.bbr_bw_lo==(u32)expected && sk.priv.diag.bbr_bw_hi==(expected>>32));
    rate_calls=0;bbr_update_diag(&sk,NULL);CHECK(!rate_calls);

    /* Equal bandwidth estimates share one BDP computation. */
    reset();rs.acked_sacked=1000;bbr_lfn_note_sample(&sk,&rs);
    b.loss_round_start=1;bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_CRUISE);
    CHECK(bdp_calls==1 && b.lfn_cruise_rounds==1);
    reset();b.bw_lo=500;rs.acked_sacked=1000;bbr_lfn_note_sample(&sk,&rs);
    b.loss_round_start=1;bbr_lfn_round_finish(&sk,BBR_PROBE_BW,BBR_BW_PROBE_CRUISE);
    CHECK(bdp_calls==2 && b.lfn_cruise_rounds==1);

    /* Diagnostic reads with a poisoned state pointer. */
    reset();b.min_rtt_us=123456;b.pacing_gain=320;b.cwnd_gain=512;
    bbr_update_diag(&sk,&b);
    sk.state=(void *)(uintptr_t)1;sk.priv.state=(void *)(uintptr_t)1;
    CHECK(bbr_get_info(&sk,1U<<(INET_DIAG_BBRINFO-1),&attr,&out)==sizeof(out.bbr));
    CHECK(attr==INET_DIAG_BBRINFO && out.bbr.bbr_min_rtt==123456);
    CHECK(out.bbr.bbr_bw_lo==(u32)((1000ULL*1460*1000000)>>BW_SCALE) &&
        out.bbr.bbr_pacing_gain==320);
    CHECK(!bbr_get_info(&sk,0,&attr,&out));
    printf("PASS: %u helper assertions (controlled kernel dependencies)\n",tests);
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
        assert mainfn.index("bbr_lfn_note_sample") < mainfn.index("bbr_run_fast_path")
        assert mainfn.index("bbr_lfn_round_finish") > mainfn.index("bbr_update_model")
        assert "!bbr_rs_lost(rs)" in function(source, "bbr_run_fast_path")
        assert "bbr_priv(sk)->diag_bw_valid = false;" in source
        helpers = [
            "bbr_reset_full_bw", "bbr_is_probing_bandwidth", "bbr_exit_loss_recovery",
            "bbr_net_init", "bbr_net_exit",
            "bbr_max_bw", "bbr_bw", "bbr_rate_bytes_per_sec",
            "bbr_lfn_class_cap", "bbr_lfn_class_margin", "bbr_lfn_class_roof",
            "bbr_lfn_roof_pkts", "bbr_lfn_bw_probing", "bbr_lfn_calc_rate",
            "bbr_lfn_round_measured", "bbr_lfn_running_rate", "bbr_lfn_ewma_step",
            "bbr_lfn_thresh_tenths", "bbr_lfn_active_thresh",
            "bbr_lfn_loss_tolerated", "bbr_lfn_round_exempt", "bbr_lfn_forget",
            "bbr_lfn_restore_confidence", "bbr_lfn_note_sample", "bbr_lfn_round_reset", "bbr_lfn_round_finish",
            "bbr_is_inflight_too_high", "bbr_handle_inflight_too_high",
            "bbr_adapt_upper_bounds", "bbr_update_latest_delivery_signals",
            "bbr_run_fast_path", "bbr_update_diag", "bbr_get_info",
        ]
        constants = "\n".join(line for line in source.splitlines() if line.startswith("#define BBR_LFN_"))
        generated = PREFIX + "\n" + constants + "\n"
        for name in ("enum bbr_mode {", "enum bbr_pacing_gain_phase {", "enum bbr_ack_phase {", "struct bbr {", "struct bbr_context {"):
            generated += block(source, name) + "\n"
        generated += block(source, "struct bbr_net {") + "\n"
        generated += block(compat, "struct bbr_ca_priv {") + "\n" + STUBS
        for name in ("bbr_ca_slow", "bbr_ca"):
            accessor = function(source, name)
            accessor = accessor.replace("bbr_ca_slow", "access_slow").replace("bbr_ca(", "access_ca(").replace("bbr_init(", "access_init(")
            generated += accessor + "\n"
        generated += "\n".join(function(source, name) for name in helpers)
        callbacks = source.replace("__bpf_kfunc static", "static")
        for name in ("bbr_undo_cwnd", "bbr_set_state"):
            generated += "\n" + function(callbacks, name)
        generated += TESTS
        (work / "probe.c").write_text(generated)
        compiler = os.environ.get("CC", "cc")
        subprocess.run([compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Wno-unused-parameter",
                        "-Werror", str(work / "probe.c"), "-o", str(work / "probe")], check=True)
        subprocess.run([str(work / "probe")], check=True)
        print("PASS: exact pinned source, zero-fuzz patch series, diagnostic and call-order checks")


if __name__ == "__main__":
    main()
