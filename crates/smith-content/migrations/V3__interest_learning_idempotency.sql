CREATE TABLE IF NOT EXISTS content_processed_learning_interactions (
    profile_id TEXT NOT NULL REFERENCES content_profiles(id) ON DELETE CASCADE,
    interaction_id TEXT NOT NULL,
    processed_at TEXT NOT NULL,
    PRIMARY KEY (profile_id, interaction_id)
);

CREATE INDEX IF NOT EXISTS idx_content_processed_learning_time
    ON content_processed_learning_interactions(processed_at DESC);
