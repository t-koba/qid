-- No prior delivery mailbox can be established from the current user.
-- NULL disables redemption but preserves issuance accounting and actual use times.
ALTER TABLE password_reset_tokens ADD COLUMN recipient_hash TEXT;
ALTER TABLE password_reset_tokens DROP COLUMN risk_json;
