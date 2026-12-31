-- A pending (unconfirmed) TOTP secret is bound to what started it: the
-- SHA-256 of the session token (Settings) or of the Enroll challenge id
-- (enrolment at login). Only a confirm with the same binding turns it on.
ALTER TABLE user_totp ADD COLUMN pending_binding TEXT;
