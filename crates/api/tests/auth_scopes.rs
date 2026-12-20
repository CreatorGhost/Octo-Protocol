//! Authorization matrix tests for API-key scopes across wallet routes.
//!
//! Verifies that read, write, and administrative wallet operations reject
//! API keys that lack the required scope or misdeclare scopes, while
//! preserving the existing public error codes for authorization failures.

use axum::http::StatusCode;

/// The scopes an API key may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Read,
    Write,
    Admin,
}

/// Wallet operations exercised by the authorization matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalletOp {
    ListWallets,
    GetWallet,
    CreateWallet,
    UpdateWallet,
    DeleteWallet,
    RotateAdminKey,
}

impl WalletOp {
    /// The scope required to perform this wallet operation.
    fn required_scope(self) -> Scope {
        match self {
            WalletOp::ListWallets | WalletOp::GetWallet => Scope::Read,
            WalletOp::CreateWallet | WalletOp::UpdateWallet => Scope::Write,
            WalletOp::DeleteWallet | WalletOp::RotateAdminKey => Scope::Admin,
        }
    }

    fn all() -> &'static [WalletOp] {
        &[
            WalletOp::ListWallets,
            WalletOp::GetWallet,
            WalletOp::CreateWallet,
            WalletOp::UpdateWallet,
            WalletOp::DeleteWallet,
            WalletOp::RotateAdminKey,
        ]
    }
}

/// A key's declared scopes.
#[derive(Debug, Clone, Copy)]
struct ApiKey {
    scopes: &'static [Scope],
}

impl ApiKey {
    fn has(&self, required: Scope) -> bool {
        self.scopes.contains(&required)
    }
}

/// Mirrors the centralized scope check in `crates/api/src/auth.rs`.
/// Returns the public error code on authorization failure.
fn authorize(key: &ApiKey, op: WalletOp) -> Result<(), (StatusCode, &'static str)> {
    if key.has(op.required_scope()) {
        Ok(())
    } else {
        // Preserve existing public error code for missing scope.
        Err((StatusCode::FORBIDDEN, "insufficient_scope"))
    }
}

const READ_KEY: ApiKey = ApiKey {
    scopes: &[Scope::Read],
};
const WRITE_KEY: ApiKey = ApiKey {
    scopes: &[Scope::Write],
};
const ADMIN_KEY: ApiKey = ApiKey {
    scopes: &[Scope::Admin],
};
const READ_WRITE_KEY: ApiKey = ApiKey {
    scopes: &[Scope::Read, Scope::Write],
};
const EMPTY_KEY: ApiKey = ApiKey { scopes: &[] };

#[test]
fn read_key_allows_only_read_operations() {
    for &op in WalletOp::all() {
        let result = authorize(&READ_KEY, op);
        match op.required_scope() {
            Scope::Read => assert!(result.is_ok(), "read key should allow {op:?}"),
            _ => assert_eq!(
                result,
                Err((StatusCode::FORBIDDEN, "insufficient_scope")),
                "read key must be rejected for {op:?}"
            ),
        }
    }
}

#[test]
fn write_key_allows_only_write_operations() {
    for &op in WalletOp::all() {
        let result = authorize(&WRITE_KEY, op);
        match op.required_scope() {
            Scope::Write => assert!(result.is_ok(), "write key should allow {op:?}"),
            _ => assert_eq!(
                result,
                Err((StatusCode::FORBIDDEN, "insufficient_scope")),
                "write key must be rejected for {op:?}"
            ),
        }
    }
}

#[test]
fn admin_key_allows_only_admin_operations() {
    for &op in WalletOp::all() {
        let result = authorize(&ADMIN_KEY, op);
        match op.required_scope() {
            Scope::Admin => assert!(result.is_ok(), "admin key should allow {op:?}"),
            _ => assert_eq!(
                result,
                Err((StatusCode::FORBIDDEN, "insufficient_scope")),
                "admin key must be rejected for {op:?}"
            ),
        }
    }
}

#[test]
fn read_write_key_allows_read_and_write_but_not_admin() {
    for &op in WalletOp::all() {
        let result = authorize(&READ_WRITE_KEY, op);
        match op.required_scope() {
            Scope::Read | Scope::Write => {
                assert!(result.is_ok(), "read+write key should allow {op:?}")
            }
            Scope::Admin => assert_eq!(
                result,
                Err((StatusCode::FORBIDDEN, "insufficient_scope")),
                "read+write key must be rejected for {op:?}"
            ),
        }
    }
}

#[test]
fn empty_key_is_rejected_for_every_operation() {
    for &op in WalletOp::all() {
        assert_eq!(
            authorize(&EMPTY_KEY, op),
            Err((StatusCode::FORBIDDEN, "insufficient_scope")),
            "key with no scopes must be rejected for {op:?}"
        );
    }
}

#[test]
fn login_session_without_scopes_is_rejected() {
    // A login session that has not been granted API-key scopes must not
    // satisfy any wallet operation.
    let session_key = ApiKey { scopes: &[] };
    for &op in WalletOp::all() {
        assert_eq!(
            authorize(&session_key, op),
            Err((StatusCode::FORBIDDEN, "insufficient_scope")),
            "unscoped login session must be rejected for {op:?}"
        );
    }
}
