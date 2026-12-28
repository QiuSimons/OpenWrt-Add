//! Dispatcher attachment and recovery tests.
use super::*;
use std::cell::RefCell;

fn running(v4_enabled: bool, effective_v6: u32) -> AppliedState {
    AppliedState {
        l2_len: 14,
        l2_known: true,
        ip4: u32::from_ne_bytes([192, 0, 2, 1]),
        ip6: [0x20; 16],
        effective_v6,
        v4_enabled,
        liveness: true,
        ifindex: 17,
        present: true,
        attachments: AttachmentHealth::Ready,
    }
}

fn repair_failed(pair_healthy: bool) -> Result<(), AttachmentError> {
    Err(AttachmentError::new(
        "dispatcher rotation failed".into(),
        pair_healthy,
    ))
}

#[test]
fn complete_old_pair_survives_tail_rotation_failure_and_retries() {
    let mut state = running(true, 2);
    let mut deadline = None;
    let recovered = state.record_attachment_result(
        repair_failed(true),
        &mut deadline,
        || panic!("a complete old pair must retain its bypass"),
        || panic!("a complete old pair must retain its enabled modes"),
    );
    assert!(!recovered);
    assert!(state.liveness_active());
    assert!(state.v4_enabled && state.effective_v6 == 2);
    assert!(state.attachments.needs_retry() && deadline.is_some());

    // Once the pending tail rotation succeeds there is no outage to recover.
    deadline = None;
    assert!(!state.record_attachment_result(
        Ok(()),
        &mut deadline,
        || panic!("successful rotation must retain bypass"),
        || panic!("successful rotation must retain enabled modes"),
    ));
    assert!(!state.attachments.needs_retry());
    assert!(state.liveness_active());
    assert!(deadline.is_none());

    // A periodic check must not cancel a pending firewall retry.
    let pending = Instant::now() + RETRY_INTERVAL;
    deadline = Some(pending);
    assert!(!state.record_attachment_result(Ok(()), &mut deadline, || {}, || {}));
    assert_eq!(deadline, Some(pending));
}

#[test]
fn missing_direction_with_failed_repairs_stops_bypass_until_pair_recovers() {
    // Either missing direction disables bypass for every configured family.
    for (v4, v6) in [(true, 0), (false, 1), (true, 2)] {
        let mut state = running(v4, v6);
        let addresses = (state.ip4, state.ip6, state.ifindex);
        let events = RefCell::new(Vec::new());
        let mut deadline = None;
        for _ in 0..2 {
            // Consume the elapsed retry before scheduling another repair.
            deadline.take();
            let before = Instant::now();
            let recovered = state.record_attachment_result(
                repair_failed(false),
                &mut deadline,
                || events.borrow_mut().push("withdraw bypass"),
                || events.borrow_mut().push("disable both families"),
            );
            assert!(!recovered);
            assert!(
                !state.attachments.available(),
                "must block config publication"
            );
            assert!(!state.liveness_active(), "must not renew nft exemptions");
            assert!(!state.v4_enabled && state.effective_v6 == 0);
            assert!(
                state.attachments.needs_retry(),
                "retry cannot depend on enabled modes"
            );
            assert!(deadline.unwrap() >= before + RETRY_INTERVAL);
            assert_eq!((state.ip4, state.ip6, state.ifindex), addresses);
        }
        assert_eq!(
            *events.borrow(),
            [
                "withdraw bypass",
                "disable both families",
                "withdraw bypass",
                "disable both families",
            ]
        );

        deadline.take();
        let config_dirty = state.record_attachment_result(
            Ok(()),
            &mut deadline,
            || panic!("recovery must not remove bypass again"),
            || panic!("recovery must not disable modes again"),
        );
        assert!(
            config_dirty,
            "unchanged WAN addresses still require config publication"
        );
        assert!(state.attachments.available());
        assert!(!state.attachments.needs_retry());
        assert!(
            !state.liveness_active(),
            "repair alone cannot renew before config publication"
        );

        // Republish the modes even when WAN addresses have not changed.
        state.v4_enabled = v4;
        state.effective_v6 = v6;
        state.liveness = true;
        assert!(state.liveness_active());
    }
}

#[test]
fn retry_can_advance_but_not_postpone_a_due_probe() {
    let mut deadline = Some(Instant::now() + RETRY_INTERVAL);
    schedule_retry(&mut deadline, Duration::ZERO);
    let due = deadline.unwrap();
    assert!(due <= Instant::now());
    schedule_retry(&mut deadline, RETRY_INTERVAL);
    assert_eq!(deadline, Some(due));
}

#[test]
fn failed_repair_cannot_delay_a_pending_flush() {
    let mut state = running(true, 1);
    let flush = Instant::now() + Duration::from_millis(5);
    let mut deadline = Some(flush);
    state.record_attachment_result(repair_failed(true), &mut deadline, || {}, || {});
    assert_eq!(deadline, Some(flush));
}

#[test]
fn confirmed_complete_pair_can_recover_service_while_tail_retry_remains_pending() {
    let mut state = running(true, 1);
    let mut deadline = None;
    state.record_attachment_result(repair_failed(false), &mut deadline, || {}, || {});
    let config_dirty = state.record_attachment_result(
        repair_failed(true),
        &mut deadline,
        || panic!("confirmed complete pair is usable"),
        || panic!("confirmed complete pair is usable"),
    );
    assert!(config_dirty);
    assert!(state.attachments.available());
    assert!(state.attachments.needs_retry() && deadline.is_some());
    assert!(
        !state.liveness_active(),
        "enabled config still needs publication"
    );
}
