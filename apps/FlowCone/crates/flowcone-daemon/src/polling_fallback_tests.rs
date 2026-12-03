//! Deterministic fallback scheduling without sleeping or requiring netlink.
use super::{Duration, FallbackProbeTimer, Instant};

#[test]
fn healthy_interface_is_polled_on_schedule_despite_other_wakes() {
    let start = Instant::now();
    let mut timer = FallbackProbeTimer { last_probe: start };
    let deadline = start + Duration::from_secs(5);

    // GC and session events can wake the reactor repeatedly before polling is due.
    for millis in [0, 5, 500, 1_000, 3_000, 4_999] {
        let now = start + Duration::from_millis(millis);
        let remaining = timer.remaining(now, true);
        assert!(
            !remaining.is_zero(),
            "unrelated wakes must not trigger probes"
        );
        assert_eq!(
            now + remaining,
            deadline,
            "wakes must not move the deadline"
        );
    }
    assert!(timer.remaining(deadline, true).is_zero());
    assert!(
        timer
            .remaining(deadline + Duration::from_secs(1), true)
            .is_zero()
    );

    timer.record_probe(deadline);
    assert_eq!(timer.remaining(deadline, true), Duration::from_secs(5));
    assert!(
        timer
            .remaining(deadline + Duration::from_secs(5), true)
            .is_zero()
    );
}

#[test]
fn missing_address_polls_once_per_second_then_returns_to_healthy_cadence() {
    let start = Instant::now();
    let mut timer = FallbackProbeTimer { last_probe: start };
    let deadline = start + Duration::from_secs(1);

    for millis in [0, 5, 100, 500, 999] {
        let now = start + Duration::from_millis(millis);
        assert!(!timer.remaining(now, false).is_zero());
        assert_eq!(now + timer.remaining(now, false), deadline);
    }
    assert!(timer.remaining(deadline, false).is_zero());

    // A resync/retry probe also restarts the timer, and newly acquired addresses
    // select the slower cadence immediately after that probe.
    timer.record_probe(deadline);
    assert_eq!(timer.remaining(deadline, false), Duration::from_secs(1));
    assert_eq!(timer.remaining(deadline, true), Duration::from_secs(5));
    assert!(
        !timer
            .remaining(deadline + Duration::from_secs(1), true)
            .is_zero()
    );
}
