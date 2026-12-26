ALTER TABLE content_sources
    ADD COLUMN failure_count INTEGER NOT NULL DEFAULT 0
    CHECK (failure_count >= 0);

ALTER TABLE content_sources
    ADD COLUMN last_error TEXT;

ALTER TABLE content_sources
    ADD COLUMN next_retry_at TEXT;

CREATE INDEX IF NOT EXISTS idx_content_sources_retry
    ON content_sources(status, next_retry_at, last_fetched_at);
