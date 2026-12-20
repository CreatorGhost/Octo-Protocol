//! Cardinality regression test for route metrics: a flood of distinct raw route values (wallet ids,
//! raw path parameters) must never produce an unbounded number of series.
//!
//! `HTTP_REQUEST_DURATION` is process-global and the cap collapses every *new* label set once it is
//! full, so this file deliberately contains a single test that runs its phases in order and shares a
//! process with nothing else. Label-shape checks live in `route_metrics_labels.rs`.

use octo_metrics::{render, HTTP_REQUEST_DURATION, MAX_SERIES};

const NAME: &str = "octo_http_request_duration_seconds";

/// Lines of the form `<NAME>_count{...} <n>` — one per series.
fn count_lines(rendered: &str) -> Vec<&str> {
    let prefix = format!("{NAME}_count{{");
    rendered.lines().filter(|l| l.starts_with(&prefix)).collect()
}

fn count_of<'a>(lines: &[&'a str], method: &str, route: &str, class: &str) -> Option<&'a str> {
    let prefix = format!("{NAME}_count{{method=\"{method}\",route=\"{route}\",status_class=\"{class}\"}} ");
    lines.iter().find_map(|l| l.strip_prefix(prefix.as_str()))
}

#[test]
fn a_flood_of_raw_wallet_id_routes_cannot_grow_the_series_count() {
    // Phase 1: the legitimate, template-labelled series that must survive the flood.
    let legit = [
        ("GET", "/v1/wallets/:id", "2xx"),
        ("POST", "/v1/wallets/:id/withdrawals", "2xx"),
        ("GET", "unmatched", "4xx"),
    ];
    for (method, route, class) in legit {
        HTTP_REQUEST_DURATION.observe(&[method, route, class], 0.01);
    }

    // Phase 2: the regression scenario — a caller bug labels requests with the raw path.
    let flood = MAX_SERIES * 5;
    let mut last_raw = String::new();
    for i in 0..flood {
        last_raw = format!("/v1/wallets/00000000-0000-4000-8000-{i:012}/deposits");
        HTTP_REQUEST_DURATION.observe(&["GET", &last_raw, "2xx"], 0.01);
    }

    // Phase 3: the series count is bounded and the overflow series absorbed the rest.
    let rendered = render();
    let lines = count_lines(&rendered);
    assert_eq!(
        lines.len(),
        MAX_SERIES + 1,
        "series must be capped at MAX_SERIES plus one overflow series"
    );
    let accepted_from_flood = MAX_SERIES - legit.len();
    assert_eq!(
        count_of(&lines, "overflow", "overflow", "overflow"),
        Some(format!("{}", flood - accepted_from_flood).as_str()),
        "everything past the cap must land in the overflow series"
    );
    assert!(
        !rendered.contains(&last_raw),
        "a raw id past the cap must never appear as a label value"
    );

    // Phase 4: legitimate series are neither evicted nor frozen once the cap is hit.
    for (method, route, class) in legit {
        assert_eq!(count_of(&lines, method, route, class), Some("1"), "{route} survived the flood");
        HTTP_REQUEST_DURATION.observe(&[method, route, class], 0.02);
    }
    let after = render();
    let after_lines = count_lines(&after);
    assert_eq!(after_lines.len(), MAX_SERIES + 1, "updating existing series must not add series");
    for (method, route, class) in legit {
        assert_eq!(count_of(&after_lines, method, route, class), Some("2"), "{route} keeps counting");
    }
}
