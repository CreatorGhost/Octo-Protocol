use octo_store::account::AccountStore;
use octo_store::audit::AuditStore;
use octo_store::StoreError;

fn setup() -> (AccountStore, AuditStore) {
    let accounts = AccountStore::in_memory().expect("account store");
    let audit = AuditStore::in_memory().expect("audit store");
    (accounts, audit)
}

#[test]
fn cleanup_removes_only_owned_audit_rows() {
    let (accounts, audit) = setup();

    let owned = accounts.create_user("owned@example.com").expect("owned user");
    let unrelated = accounts.create_user("other@example.com").expect("unrelated user");

    audit
        .append(owned.id, "account.created", "owned")
        .expect("owned audit row");
    audit
        .append(unrelated.id, "account.created", "unrelated")
        .expect("unrelated audit row");

    accounts
        .delete_user_with_audit_cleanup(owned.id, &audit)
        .expect("cleanup owned user");

    assert!(
        audit.rows_for_user(owned.id).expect("owned rows").is_empty(),
        "owned audit rows must be removed during cleanup"
    );
    assert_eq!(
        audit.rows_for_user(unrelated.id).expect("unrelated rows").len(),
        1,
        "unrelated audit rows must remain untouched"
    );
}

#[test]
fn cleanup_preserves_append_only_audit_rows() {
    let (accounts, audit) = setup();

    let user = accounts.create_user("append@example.com").expect("user");
    audit
        .append(user.id, "account.created", "created")
        .expect("audit row");

    let result = audit.mutate_row(user.id, "tampered");
    assert!(
        matches!(result, Err(StoreError::AppendOnlyViolation)),
        "append-only audit rows must reject mutation"
    );

    accounts
        .delete_user_with_audit_cleanup(user.id, &audit)
        .expect("cleanup user");

    assert!(
        audit.rows_for_user(user.id).expect("rows").is_empty(),
        "documented cascade exception should remove owned audit rows"
    );
}

#[test]
fn cleanup_does_not_remove_unrelated_financial_records() {
    let (accounts, audit) = setup();

    let owned = accounts.create_user("financial@example.com").expect("owned user");
    let unrelated = accounts.create_user("retained@example.com").expect("unrelated user");

    audit
        .append(owned.id, "financial.record", "owned")
        .expect("owned financial row");
    audit
        .append(unrelated.id, "financial.record", "retained")
        .expect("retained financial row");

    accounts
        .delete_user_with_audit_cleanup(owned.id, &audit)
        .expect("cleanup owned user");

    let retained = audit
        .rows_for_user(unrelated.id)
        .expect("retained rows");
    assert_eq!(retained.len(), 1, "retained financial records must remain");
    assert_eq!(retained[0].payload, "retained");
}
