CREATE TABLE IF NOT EXISTS content_sources (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    feed_url TEXT,
    provider TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'unreachable', 'disabled')),
    trusted INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0, 1)),
    created_at TEXT NOT NULL,
    last_fetched_at TEXT
);

CREATE TABLE IF NOT EXISTS content_items (
    id TEXT PRIMARY KEY NOT NULL,
    source_id TEXT NOT NULL REFERENCES content_sources(id) ON DELETE RESTRICT,
    external_id TEXT,
    canonical_url TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    description TEXT,
    body TEXT,
    content_type TEXT NOT NULL,
    language TEXT,
    published_at TEXT,
    discovered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('available', 'archived', 'unavailable', 'removed'))
);

CREATE INDEX IF NOT EXISTS idx_content_items_published_at
    ON content_items(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_content_items_discovered_at
    ON content_items(discovered_at DESC);
CREATE INDEX IF NOT EXISTS idx_content_items_source_id
    ON content_items(source_id);

-- One normalized item may be discovered through multiple feeds.
CREATE TABLE IF NOT EXISTS content_source_links (
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL REFERENCES content_sources(id) ON DELETE CASCADE,
    external_id TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (content_id, source_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_content_source_external_id
    ON content_source_links(source_id, external_id)
    WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS content_authors (
    id TEXT PRIMARY KEY NOT NULL,
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    profile_url TEXT,
    position INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_content_authors_content
    ON content_authors(content_id, position);

CREATE TABLE IF NOT EXISTS content_categories (
    id TEXT PRIMARY KEY NOT NULL,
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    confidence REAL,
    origin TEXT NOT NULL CHECK (origin IN ('provider', 'inferred', 'user')),
    position INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_content_categories_content
    ON content_categories(content_id, position);

CREATE TABLE IF NOT EXISTS content_media (
    id TEXT PRIMARY KEY NOT NULL,
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    url TEXT NOT NULL,
    alt_text TEXT,
    mime_type TEXT,
    position INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_content_media_content
    ON content_media(content_id, position);

CREATE TABLE IF NOT EXISTS content_interactions (
    id TEXT PRIMARY KEY NOT NULL,
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    duration_secs INTEGER,
    context TEXT
);
CREATE INDEX IF NOT EXISTS idx_content_interactions_content_time
    ON content_interactions(content_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_content_interactions_time
    ON content_interactions(occurred_at DESC);

CREATE TABLE IF NOT EXISTS content_profiles (
    id TEXT PRIMARY KEY NOT NULL,
    personalization_enabled INTEGER NOT NULL CHECK (personalization_enabled IN (0, 1)),
    exploration_enabled INTEGER NOT NULL CHECK (exploration_enabled IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS content_interests (
    id TEXT PRIMARY KEY NOT NULL,
    profile_id TEXT NOT NULL REFERENCES content_profiles(id) ON DELETE CASCADE,
    description TEXT NOT NULL,
    confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    origin_json TEXT NOT NULL,
    positive_evidence_count INTEGER NOT NULL,
    negative_evidence_count INTEGER NOT NULL,
    first_observed_at TEXT NOT NULL,
    last_observed_at TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_content_interests_profile
    ON content_interests(profile_id, active);

CREATE TABLE IF NOT EXISTS content_interest_signals (
    id TEXT PRIMARY KEY NOT NULL,
    interest_id TEXT NOT NULL REFERENCES content_interests(id) ON DELETE CASCADE,
    polarity TEXT NOT NULL CHECK (polarity IN ('positive', 'negative')),
    strength REAL NOT NULL CHECK (strength >= 0.0 AND strength <= 1.0),
    origin_json TEXT NOT NULL,
    evidence TEXT,
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_content_interest_signals_interest_time
    ON content_interest_signals(interest_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS content_recommendations (
    id TEXT PRIMARY KEY NOT NULL,
    content_id TEXT NOT NULL REFERENCES content_items(id) ON DELETE CASCADE,
    score REAL NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
    reasons_json TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_content_recommendations_generated
    ON content_recommendations(generated_at DESC);
