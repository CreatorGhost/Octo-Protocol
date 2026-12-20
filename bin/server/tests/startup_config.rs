//! Startup behaviour of the real `octo-server` binary for malformed and incomplete configuration.
//!
//! Every test runs the compiled binary with a cleared environment and a scratch working directory
//! (so no `.env` is picked up). Configuration is read and validated *before* anything connects, so
//! the failures below need no database: the process must exit non-zero, name the offending variable,
//! and never print a secret or credential. Cases that do reach the database check point it at a
//! closed local port with a 1 s acquire timeout, so they fail fast and deterministically.
//!
//! Covered: missing secrets, malformed numbers/URLs/keys, the mainnet fail-closed guard, trusted
//! proxy CIDRs that do not parse, and redaction in the `--check-config` summary.

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

// Public test-only values (never real credentials). The keys are base64 of 32 ASCII bytes.
const MASTER_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const AUDIT_KEY: &str = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=";
const SHORT_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZg=="; // 16 bytes
const JWT_SECRET: &str = "jwt-test-secret-0123456789abcdef";
const DB_PASSWORD: &str = "s3cretdbpw";
const RESEND_KEY: &str = "re_live_0a1b2c3d4e5f";

static SCRATCH: AtomicU32 = AtomicU32::new(0);

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "octo-server-startup-{}-{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A complete, valid configuration whose database is an unreachable local port.
fn valid_env() -> Vec<(&'static str, String)> {
    vec![
        ("DATABASE_URL", format!("postgres://octo:{DB_PASSWORD}@127.0.0.1:1/octo")),
        ("DB_ACQUIRE_TIMEOUT_SECS", "1".into()),
        ("RESEND_API_KEY", RESEND_KEY.into()),
        ("EMAIL_FROM_ADDRESS", "octo@example.test".into()),
        ("MASTER_KEY", MASTER_KEY.into()),
        ("AUDIT_CHAIN_KEY", AUDIT_KEY.into()),
        ("JWT_SECRET", JWT_SECRET.into()),
    ]
}

/// Run the binary with exactly `env` (plus nothing inherited) and `args`.
fn run(args: &[&str], env: &[(&str, String)]) -> Output {
    let dir = scratch_dir();
    let output = Command::new(env!("CARGO_BIN_EXE_octo-server"))
        .args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .current_dir(&dir)
        .output()
        .expect("spawn octo-server");
    let _ = std::fs::remove_dir_all(dir);
    output
}

fn with(mut env: Vec<(&'static str, String)>, name: &'static str, value: &str) -> Vec<(&'static str, String)> {
    env.retain(|(k, _)| *k != name);
    env.push((name, value.to_string()));
    env
}

fn without(mut env: Vec<(&'static str, String)>, name: &str) -> Vec<(&'static str, String)> {
    env.retain(|(k, _)| *k != name);
    env
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_failed_naming(output: &Output, variable: &str, context: &str) {
    assert_eq!(output.status.code(), Some(1), "{context}: must exit 1\n{}", text(output));
    assert!(
        text(output).contains(variable),
        "{context}: the failure must name {variable}\n{}",
        text(output)
    );
}

fn assert_no_secrets(output: &Output, context: &str) {
    let all = text(output);
    for secret in [DB_PASSWORD, RESEND_KEY, MASTER_KEY, AUDIT_KEY, JWT_SECRET] {
        assert!(!all.contains(secret), "{context}: output leaked a secret:\n{all}");
    }
}

// ---------------------------------------------------------------------------
// Missing secrets and settings
// ---------------------------------------------------------------------------

#[test]
fn each_missing_required_variable_fails_startup_and_is_named() {
    for variable in [
        "DATABASE_URL",
        "RESEND_API_KEY",
        "EMAIL_FROM_ADDRESS",
        "MASTER_KEY",
        "AUDIT_CHAIN_KEY",
        "JWT_SECRET",
    ] {
        for args in [&["--check-config"][..], &[][..]] {
            let output = run(args, &without(valid_env(), variable));

            assert_failed_naming(&output, variable, &format!("missing {variable} with args {args:?}"));
            assert_no_secrets(&output, &format!("missing {variable}"));
        }
    }
}

#[test]
fn an_empty_environment_fails_on_the_first_missing_variable_without_panicking() {
    let output = run(&["--check-config"], &[]);

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(!text(&output).contains("panicked"), "{}", text(&output));
    assert!(text(&output).contains("DATABASE_URL"));
}

#[test]
fn migrate_only_needs_just_the_database_url() {
    let output = run(&["--migrate-only"], &[]);

    assert_failed_naming(&output, "DATABASE_URL", "--migrate-only without DATABASE_URL");
    assert!(
        !text(&output).contains("MASTER_KEY") && !text(&output).contains("JWT_SECRET"),
        "the migrator role must never be asked for application secrets:\n{}",
        text(&output)
    );
}

// ---------------------------------------------------------------------------
// Malformed secrets never echo their value
// ---------------------------------------------------------------------------

#[test]
fn malformed_keys_are_rejected_without_echoing_the_value() {
    for (variable, bad) in [
        ("MASTER_KEY", "not-base64-!!-leakcanary-master"),
        ("MASTER_KEY", SHORT_KEY),
        ("MASTER_KEY", ""),
        ("AUDIT_CHAIN_KEY", "not-base64-!!-leakcanary-audit"),
        ("AUDIT_CHAIN_KEY", SHORT_KEY),
        ("MASTER_KEY_NEXT", "not-base64-!!-leakcanary-next"),
        ("MASTER_KEY_NEXT", SHORT_KEY),
    ] {
        let output = run(&["--check-config"], &with(valid_env(), variable, bad));

        assert_failed_naming(&output, variable, &format!("{variable}={bad:?}"));
        if !bad.is_empty() {
            assert!(!text(&output).contains(bad), "{variable} value echoed:\n{}", text(&output));
        }
        assert_no_secrets(&output, variable);
    }
}

#[test]
fn a_jwt_secret_below_the_minimum_length_is_rejected_without_echoing_it() {
    for short in ["", "a", "fifteen-bytes!!"] {
        let output = run(&["--check-config"], &with(valid_env(), "JWT_SECRET", short));

        assert_failed_naming(&output, "JWT_SECRET", &format!("JWT_SECRET={short:?}"));
        if !short.is_empty() {
            assert!(!text(&output).contains(short), "{}", text(&output));
        }
    }
}

// ---------------------------------------------------------------------------
// Malformed numbers, enums and URLs
// ---------------------------------------------------------------------------

#[test]
fn malformed_or_out_of_range_settings_fail_startup_naming_the_variable() {
    for (variable, bad) in [
        ("INGEST_INTERVAL_SECS", "0"),
        ("INGEST_INTERVAL_SECS", "abc"),
        ("INGEST_INTERVAL_SECS", "-1"),
        ("INGEST_INTERVAL_SECS", "1.5"),
        ("INGEST_PAGE_LIMIT", "0"),
        ("INGEST_PAGE_LIMIT", "201"),
        ("INGEST_PAGE_LIMIT", "many"),
        ("INGEST_LOCK_RETRY_SECS", "0"),
        ("INGEST_LOCK_RETRY_SECS", "soon"),
        ("SHUTDOWN_DRAIN_TIMEOUT_SECS", "0"),
        ("SHUTDOWN_DRAIN_TIMEOUT_SECS", "forever"),
        ("RUN_MIGRATIONS", "maybe"),
        ("RUN_MIGRATIONS", "TRUE"),
        ("RATE_LIMIT_BACKEND", "redis"),
        ("RATE_LIMIT_BACKEND", ""),
        ("NETWORK", "nowhere"),
        ("DB_MAX_CONNECTIONS", "0"),
        ("DB_MAX_CONNECTIONS", "100000"),
        ("DB_ACQUIRE_TIMEOUT_SECS", "0"),
        ("DB_IDLE_TIMEOUT_SECS", "0"),
        ("DB_STATEMENT_TIMEOUT_SECS", "-5"),
        ("STELLAR_TX_MAX_AGE_SECS", "0"),
        ("STELLAR_TX_MAX_AGE_SECS", "86401"),
        ("STELLAR_FEE_PERCENTILE", "abc"),
        ("STELLAR_FEE_CEILING_STROOPS", "lots"),
        ("HORIZON_MAX_ATTEMPTS", "0"),
        ("HORIZON_MAX_ATTEMPTS", "abc"),
        ("ARGON2_MEMORY_KIB", "abc"),
    ] {
        let output = run(&["--check-config"], &with(valid_env(), variable, bad));

        // `HORIZON_*` and `ARGON2_*` failures are reported under their family name.
        let expected = if variable.starts_with("HORIZON_") {
            "HORIZON_"
        } else if variable.starts_with("ARGON2_") {
            "Argon2"
        } else {
            variable
        };
        assert_failed_naming(&output, expected, &format!("{variable}={bad:?}"));
        assert_no_secrets(&output, &format!("{variable}={bad:?}"));
    }
}

#[test]
fn a_malformed_metrics_listener_address_fails_startup() {
    let output = run(
        &["--check-config"],
        &with(valid_env(), "METRICS_BIND_ADDR", "not-an-address"),
    );

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains("METRICS_BIND_ADDR"), "{}", text(&output));
}

// ---------------------------------------------------------------------------
// Mainnet fail-closed guard
// ---------------------------------------------------------------------------

#[test]
fn serving_mainnet_with_placeholder_secrets_exits_before_touching_the_database() {
    let env = with(
        with(valid_env(), "NETWORK", "mainnet"),
        "JWT_SECRET",
        "changeme-changeme-changeme-changeme",
    );

    let output = run(&[], &env);

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(text(&output).contains("JWT_SECRET"), "names the unsafe variable:\n{}", text(&output));
    assert!(
        !text(&output).contains("changeme-changeme"),
        "never prints the unsafe value:\n{}",
        text(&output)
    );
    assert!(!text(&output).contains("cannot connect"), "no database access was attempted");
}

#[test]
fn check_config_reports_mainnet_safety_failures_by_variable_name_only() {
    let env = with(
        with(valid_env(), "NETWORK", "mainnet"),
        "RESEND_API_KEY",
        "re_test_dummy_key_for_ci",
    );

    let output = run(&["--check-config"], &env);

    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    let all = text(&output);
    assert!(all.contains("FAIL  network safety"), "{all}");
    assert!(all.contains("RESEND_API_KEY"), "{all}");
    assert!(!all.contains("re_test_dummy_key_for_ci"), "{all}");
}

#[test]
fn mainnet_refuses_the_local_webhook_override() {
    let env = with(
        with(valid_env(), "NETWORK", "mainnet"),
        "OCTO_ALLOW_LOCAL_WEBHOOKS",
        "1",
    );

    for args in [&["--check-config"][..], &[][..]] {
        let output = run(args, &env);

        assert_failed_naming(&output, "OCTO_ALLOW_LOCAL_WEBHOOKS", &format!("mainnet override, {args:?}"));
    }
}

// ---------------------------------------------------------------------------
// Trusted proxy CIDRs
// ---------------------------------------------------------------------------

#[test]
fn unparsable_trusted_proxy_cidrs_never_abort_or_change_startup() {
    let baseline = run(&["--check-config"], &valid_env());
    let malformed = run(
        &["--check-config"],
        &with(
            valid_env(),
            "TRUSTED_PROXY_CIDRS",
            "garbage, 10.0.0.0/33, ::/129, 1.2.3.4/-1, 999.1.1.1, ,/8",
        ),
    );

    // Entries that do not parse are ignored with a warning at request time, not fatal at startup:
    // the result must be byte-for-byte what an unset variable gives.
    assert_eq!(malformed.status.code(), baseline.status.code());
    assert_eq!(malformed.stdout, baseline.stdout);
    assert!(
        !text(&malformed).contains("panicked") && !String::from_utf8_lossy(&malformed.stderr).contains("TRUSTED_PROXY_CIDRS"),
        "{}",
        text(&malformed)
    );
}

// ---------------------------------------------------------------------------
// --check-config summary: redaction and graceful database failure
// ---------------------------------------------------------------------------

#[test]
fn check_config_redacts_urls_and_secrets_and_fails_gracefully_without_a_database() {
    let env = with(
        with(
            with(valid_env(), "HORIZON_URL", "https://horizon.example/?api_key=querycanary#frag"),
            "PUBLIC_APP_URL",
            "https://app.example.test/",
        ),
        "PUBLIC_API_URL",
        "https://user:urlcanary@api.example.test/v1?token=querycanary",
    );

    let output = run(&["--check-config"], &env);

    let all = text(&output);
    assert_eq!(output.status.code(), Some(1), "an unreachable database is a failed check:\n{all}");
    assert!(all.contains("octo-server configuration (secrets redacted)"), "{all}");
    assert!(all.contains("postgres://***@127.0.0.1:1/octo"), "credentials masked:\n{all}");
    assert!(all.contains("https://horizon.example"), "query and fragment dropped:\n{all}");
    assert!(all.contains("https://***@api.example.test/v1"), "userinfo masked:\n{all}");
    assert!(all.contains("FAIL  database"), "the database failure is reported, not a panic:\n{all}");
    assert!(!all.contains("panicked"), "{all}");
    for canary in ["querycanary", "urlcanary", "frag"] {
        assert!(!all.contains(canary), "{canary} leaked:\n{all}");
    }
    assert_no_secrets(&output, "check-config summary");
    for secret_var in ["RESEND_API_KEY", "MASTER_KEY ", "JWT_SECRET", "AUDIT_CHAIN_KEY"] {
        let line = all
            .lines()
            .find(|l| l.trim_start().starts_with(secret_var))
            .unwrap_or_else(|| panic!("{secret_var} missing from summary:\n{all}"));
        assert!(line.trim_end().ends_with("set"), "{secret_var} must read `set`, got: {line}");
    }
}

#[test]
fn check_config_prints_not_a_url_for_values_without_a_scheme() {
    let env = with(valid_env(), "PUBLIC_APP_URL", "not a url with secret-ish words");

    let output = run(&["--check-config"], &env);

    let all = text(&output);
    assert!(all.contains("[not a URL]"), "{all}");
    assert!(!all.contains("secret-ish"), "an unparsable URL must not be echoed:\n{all}");
}
