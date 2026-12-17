# Audit Retention and Account Cleanup

Audit rows are append-only. Normal application code must not update or delete
audit records, and retained financial records must remain immutable.

## Account cleanup exception

Account cleanup may remove only audit rows that are explicitly owned by the
account being deleted. It must not mutate or remove unrelated audit rows.

Cleanup must enforce only the documented cascade exception: user-owned audit
rows may be deleted as part of deleting that user. All other audit rows,
including retained financial records, remain append-only and immutable.

## Verification

Database triggers and cleanup tests should verify that:

- deleting an owned user removes only that user's owned audit rows;
- deleting an unrelated user does not affect other users' audit rows;
- retained financial records cannot be updated or deleted by cleanup.
