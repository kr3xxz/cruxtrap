-- Migration 012: Investigation redesign — enterprise investigation columns
-- Adds columns for investigation-centric campaign display

ALTER TABLE campaign_clusters
    ADD COLUMN IF NOT EXISTS investigation_id VARCHAR(30),
    ADD COLUMN IF NOT EXISTS last_activity TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS summary TEXT,
    ADD COLUMN IF NOT EXISTS objective VARCHAR(200),
    ADD COLUMN IF NOT EXISTS behavior_score DOUBLE PRECISION DEFAULT 0.0,
    ADD COLUMN IF NOT EXISTS risk_score DOUBLE PRECISION DEFAULT 0.0,
    ADD COLUMN IF NOT EXISTS change_feed JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS command_count INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS credential_count INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS file_count INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS payload_count INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS mitre_techniques JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS investigation_status VARCHAR(20) DEFAULT 'new';

CREATE INDEX IF NOT EXISTS ix_campaign_clusters_last_activity
    ON campaign_clusters (last_activity DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS ix_campaign_clusters_investigation_status
    ON campaign_clusters (investigation_status);

CREATE INDEX IF NOT EXISTS ix_campaign_clusters_risk_score
    ON campaign_clusters (risk_score DESC NULLS LAST);
