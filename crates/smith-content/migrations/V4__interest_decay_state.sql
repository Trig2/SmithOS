ALTER TABLE content_interests ADD COLUMN last_decay_at TEXT;

UPDATE content_interests
SET last_decay_at = last_observed_at
WHERE last_decay_at IS NULL;
