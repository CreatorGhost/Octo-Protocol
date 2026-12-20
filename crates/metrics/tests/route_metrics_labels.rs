//! Label-shape regression tests for route metrics: wallet ids and raw route parameters must never
//! become label values, and label values can never forge extra series or lines.
//!
//! Nothing here fills the series cap, so these tests can share a process; each uses route names no
//! other test uses.

use octo_metrics::{render, HTTP_REQUEST_DURATION};

const NAME: &str = "octo_http_request_duration_seconds";

fn series_lines_containing<'a>(rendered: &'a str, needle: &str) -> Vec<&'a str> {
    rendered
        .lines()
        .filter(|l| l.starts_with(NAME) && l.contains(needle))
        .collect()
}

#[test]
fn route_templates_are_exposed_verbatim_and_carry_no_identifier() {
    HTTP_REQUEST_DURATION.observe(&["GET", "/v1/labels-test/:wallet_id/deposits/:deposit_id", "2xx"], 0.02);

    let rendered = render();

    assert!(rendered.contains(
        "route=\"/v1/labels-test/:wallet_id/deposits/:deposit_id\""
    ));
    for line in series_lines_containing(&rendered, "/v1/labels-test/") {
        assert!(
            !line.contains("00000000-0000-4000-8000"),
            "template series must not contain an id: {line}"
        );
    }
}

#[test]
fn the_label_schema_is_exactly_method_route_and_status_class() {
    HTTP_REQUEST_DURATION.observe(&["POST", "/v1/labels-schema/:id", "5xx"], 0.5);

    let rendered = render();

    let line = series_lines_containing(&rendered, "/v1/labels-schema/:id")
        .into_iter()
        .find(|l| l.contains("_count{"))
        .expect("series is exposed");
    assert!(line.contains("{method=\"POST\",route=\"/v1/labels-schema/:id\",status_class=\"5xx\"}"), "{line}");
    assert!(!line.contains("wallet_id=") && !line.contains("path="), "no extra label names: {line}");
}

#[test]
fn extra_label_values_are_ignored_and_missing_ones_are_empty() {
    HTTP_REQUEST_DURATION.observe(
        &["GET", "/v1/labels-extra/:id", "2xx", "wallet-id-that-must-not-appear"],
        0.01,
    );
    HTTP_REQUEST_DURATION.observe(&["GET"], 0.01);

    let rendered = render();

    assert!(!rendered.contains("wallet-id-that-must-not-appear"), "values beyond the schema are dropped");
    assert!(
        rendered.contains(&format!("{NAME}_count{{method=\"GET\",route=\"\",status_class=\"\"}} ")),
        "a missing label value is the empty string, not a new label"
    );
}

#[test]
fn a_hostile_label_value_cannot_inject_labels_or_forge_a_metric_line() {
    let hostile = "/v1/labels-hostile\"} 1\nforged_metric{a=\"b";
    HTTP_REQUEST_DURATION.observe(&["GET", hostile, "2xx"], 0.01);

    let rendered = render();

    assert!(
        !rendered.lines().any(|l| l.starts_with("forged_metric")),
        "an unescaped newline would have forged a metric line"
    );
    assert!(
        rendered.contains("route=\"/v1/labels-hostile\\\"} 1\\nforged_metric{a=\\\"b\""),
        "quotes and newlines must be escaped inside the label value"
    );
}

#[test]
fn repeated_observations_of_one_template_add_samples_not_series() {
    for _ in 0..200 {
        HTTP_REQUEST_DURATION.observe(&["GET", "/v1/labels-repeat/:id", "2xx"], 0.03);
    }

    let rendered = render();

    let count_lines: Vec<_> = series_lines_containing(&rendered, "/v1/labels-repeat/:id")
        .into_iter()
        .filter(|l| l.contains("_count{"))
        .collect();
    assert_eq!(count_lines.len(), 1, "one template is one series");
    assert!(count_lines[0].ends_with(" 200"), "{}", count_lines[0]);
}

/// The only production writer of `HTTP_REQUEST_DURATION` is the API middleware. Guard that it keeps
/// labelling by the matched route *template* and never by the request's own path.
#[test]
fn the_api_middleware_labels_by_matched_path_never_the_raw_uri() {
    let api = include_str!("../../api/src/lib.rs");
    let start = api
        .find("async fn http_metrics_middleware")
        .expect("middleware exists");
    let body = &api[start..];
    let end = body[1..].find("\nasync fn ").map_or(body.len(), |i| i + 1);
    let middleware = &body[..end];

    assert!(middleware.contains("MatchedPath"), "route label must come from MatchedPath");
    assert!(
        !middleware.contains(".uri()") && !middleware.contains("path()"),
        "the raw request path must never reach a metric label:\n{middleware}"
    );
    assert!(middleware.contains("\"unmatched\""), "unrouted requests share one fixed label");
}
