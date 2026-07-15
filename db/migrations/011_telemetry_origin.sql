-- Migration 011: Add telemetry origin column to session_replays
-- Tracks where each session's telemetry originated (attacker, healthcheck, demo, etc.)

BEGIN;

ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS origin VARCHAR(32) NOT NULL DEFAULT 'attacker';
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS behaviour_data JSONB;
ALTER TABLE campaign_clusters ALTER COLUMN clustered_at TYPE TIMESTAMPTZ USING clustered_at AT TIME ZONE 'UTC';
ALTER TABLE campaign_clusters ALTER COLUMN updated_at TYPE TIMESTAMPTZ USING updated_at AT TIME ZONE 'UTC';
ALTER TABLE attacker_profiles ALTER COLUMN id DROP DEFAULT;
ALTER TABLE attacker_profiles ALTER COLUMN id TYPE VARCHAR(36) USING id::text;
ALTER TABLE attacker_profiles ALTER COLUMN id SET DEFAULT gen_random_uuid()::text;

CREATE INDEX IF NOT EXISTS ix_session_replays_origin ON session_replays (origin);

COMMIT;
