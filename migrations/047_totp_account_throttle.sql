-- 047 Account-level TOTP guessing budget.
--
-- The per-challenge `failed_attempts` bounds guessing on ONE challenge, but a
-- new challenge is only a fresh login away for whoever holds the password: the
-- budget reset itself every round. `totp_fail_count` accumulates across
-- challenges and `totp_fail_until` locks the TOTP verification (not the whole
-- account) once the accumulated budget is spent — the same shape as the login
-- lockout, applied to the second factor. A successful verification resets the
-- count, so a legitimate user typing one wrong code is not punished.

ALTER TABLE users
    ADD COLUMN totp_fail_count INT NOT NULL DEFAULT 0,
    ADD COLUMN totp_fail_until TIMESTAMPTZ;
