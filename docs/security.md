# Security

## Password reset privacy

Password-reset requests return the same public success envelope whether or not an account exists. The API does not expose account existence through response status, response body, or timing differences.

Server-side control flow may still distinguish known and unknown accounts internally, but that distinction is never reflected in public responses. SQL and email-delivery failures are handled without turning them into account-existence signals. Where appropriate, a bounded synthetic delay or the existing mail queue is used to keep timing behavior consistent.
