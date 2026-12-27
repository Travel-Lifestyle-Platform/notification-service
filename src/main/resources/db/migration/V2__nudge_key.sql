-- A service may name a card (e.g. today's "time to buy" of a household): a newer nudge with the same key replaces it,
-- and one without text only takes it away (bought by someone else in the household).
ALTER TABLE notification.nudge ADD COLUMN nudge_key text CHECK (length(nudge_key) <= 200);
CREATE INDEX nudge_by_key ON notification.nudge (identity_id, nudge_key) WHERE nudge_key IS NOT NULL;
