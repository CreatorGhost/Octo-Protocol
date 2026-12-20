# Email-Change Lifecycle

This document describes how an authenticated user changes the email address on
their account and how the verification code (OTP) is bound to the pending
address.

## Flow

1. **Request a change** — `POST /account/email/change` with the new address.
   The address is normalized (trimmed and lower-cased) to a canonical form
   before anything is stored or sent.
2. **Issue an OTP** — A verification code is generated and persisted together
   with the canonical pending address it was issued for. The code is sent to
   the pending address only.
3. **Verify the change** — `POST /account/email/verify` with the code. The
   server looks up the OTP record, compares the stored canonical pending
   address against the address being verified, and only then marks the change
   complete.

## Binding rules

- Every verification code is bound to the **exact normalized pending address**
  it was issued for.
- Verification compares the stored pending address byte-for-byte against the
  canonical address of the request. A mismatch is rejected.
- A code issued for address A can never verify a subsequently requested
  address B. Requesting a new address invalidates any outstanding code for a
  previous address.
- Codes expire after their configured lifetime; expired codes are rejected
  even if the address matches.
- Codes are single-use. A successfully consumed code cannot be replayed.

## Logging

Email addresses are treated as sensitive. They are never written to
secret-bearing logs (OTP values, tokens, or full request payloads). Only
non-identifying metadata (e.g. record ids, timestamps, outcome) may be logged.
