-- Forgot-password flow: a new OTP purpose.
--
-- The per-user session epoch this flow bumps is added by 0023_session_epoch.sql, which must run
-- first. (Both migrations originally carried the same version number and each added the column.)
ALTER TABLE email_otps DROP CONSTRAINT email_otps_purpose_check;
ALTER TABLE email_otps ADD CONSTRAINT email_otps_purpose_check
    CHECK (purpose IN ('signup', 'withdrawal', 'password_reset'));
