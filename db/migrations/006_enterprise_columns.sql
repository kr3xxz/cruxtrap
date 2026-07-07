-- Migration 006: Enterprise analytics columns for session_replays + campaign_clusters

ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS intelligence_analyzed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS intelligence_data JSONB;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS cross_session_analyzed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS cross_session_data JSONB;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS campaign_clustered BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS campaign_cluster_id VARCHAR(36);
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS deception_analyzed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS deception_data JSONB;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS replay_data JSONB;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS cruxdr_synced BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS cruxdr_iocs_synced BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS cruxdr_rules_synced BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS attack_types JSONB;
ALTER TABLE session_replays ADD COLUMN IF NOT EXISTS tool_name VARCHAR(128);

ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS attacker_ips JSONB;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS primary_ip VARCHAR(45);
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS phases JSONB;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS ttp_evolution JSONB;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS coherence DOUBLE PRECISION DEFAULT 0.0;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS radius DOUBLE PRECISION DEFAULT 0.0;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS session_ids JSONB;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS timeline JSONB;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'active';
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS clustered_at TIMESTAMP;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS multi_ip_linked BOOLEAN DEFAULT FALSE;
ALTER TABLE campaign_clusters ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;

ALTER TABLE attack_events ADD COLUMN IF NOT EXISTS cruxdr_synced BOOLEAN NOT NULL DEFAULT FALSE;
