//! Payment-link expiry and cancellation boundaries (#839), driven by an explicit clock.
//!
//! `PaymentLink::status_at` and `is_closed_at` take `now` as a parameter, so these tests pin
//! time to exact instants instead of sleeping. No database is needed.

use chrono::{DateTime, Duration, TimeZone, Utc};
use octo_store::PaymentLink;
use uuid::Uuid;

/// Fixed merchant deadline used by every test.
fn deadline() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap()
}

/// Builds a link with the given deadline, cancellation time, and pause (`active`) toggle.
fn link(
    expires_at: Option<DateTime<Utc>>,
    cancelled_at: Option<DateTime<Utc>>,
    active: bool,
) -> PaymentLink {
    let now = deadline() - Duration::days(1);
    PaymentLink {
        id: Uuid::nil(),
        wallet_id: Uuid::nil(),
        address_id: Uuid::nil(),
        slug: "boundary-link".into(),
        name: "Boundary link".into(),
        description: None,
        image_url: None,
        redirect_url: None,
        amount_usdc_stroops: None,
        active,
        created_at: now,
        updated_at: now,
        expires_at,
        cancelled_at,
    }
}

#[test]
fn link_is_payable_one_microsecond_before_its_deadline() {
    // Postgres stores microseconds, so one microsecond is the finest boundary that survives storage.
    let link = link(Some(deadline()), None, true);
    let just_before = deadline() - Duration::microseconds(1);

    assert_eq!(link.status_at(just_before), "active");
    assert!(!link.is_closed_at(just_before));
}

#[test]
fn link_is_expired_exactly_at_its_deadline() {
    let link = link(Some(deadline()), None, true);

    assert_eq!(link.status_at(deadline()), "expired");
    assert!(link.is_closed_at(deadline()));
}

#[test]
fn link_stays_expired_after_its_deadline() {
    let link = link(Some(deadline()), None, true);
    let after = deadline() + Duration::microseconds(1);

    assert_eq!(link.status_at(after), "expired");
    assert!(link.is_closed_at(after));
}

#[test]
fn link_without_deadline_never_expires() {
    let link = link(None, None, true);
    let far_future = deadline() + Duration::days(36_500);

    assert_eq!(link.status_at(far_future), "active");
    assert!(!link.is_closed_at(far_future));
}

#[test]
fn cancelled_link_is_closed_before_its_deadline() {
    let cancelled_at = deadline() - Duration::hours(1);
    let link = link(Some(deadline()), Some(cancelled_at), true);
    let later = cancelled_at + Duration::minutes(1);

    assert_eq!(link.status_at(later), "cancelled");
    assert!(link.is_closed_at(later));
}

#[test]
fn cancellation_at_the_exact_deadline_reports_cancelled() {
    let link = link(Some(deadline()), Some(deadline()), true);

    assert_eq!(link.status_at(deadline()), "cancelled");
    assert!(link.is_closed_at(deadline()));
}

#[test]
fn cancelled_status_wins_over_expiry_after_the_deadline() {
    let cancelled_at = deadline() - Duration::hours(1);
    let link = link(Some(deadline()), Some(cancelled_at), true);
    let long_after = deadline() + Duration::days(30);

    assert_eq!(link.status_at(long_after), "cancelled");
}

#[test]
fn paused_link_past_its_deadline_reports_expired() {
    let link = link(Some(deadline()), None, false);

    assert_eq!(link.status_at(deadline()), "expired");
    assert!(link.is_closed_at(deadline()));
}

#[test]
fn paused_link_before_its_deadline_is_inactive_but_not_closed() {
    let link = link(Some(deadline()), None, false);
    let just_before = deadline() - Duration::microseconds(1);

    assert_eq!(link.status_at(just_before), "inactive");
    assert!(!link.is_closed_at(just_before));
}
