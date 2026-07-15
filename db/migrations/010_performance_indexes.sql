-- Migration 010: Performance indexes for CruxTrap
-- Run: psql -U cruxtrap -d cruxtrap -f db/migrations/010_performance_indexes.sql

-- attack_events: most queried table
CREATE INDEX IF NOT EXISTS ix_attack_events_src_ip_timestamp
    ON attack_events (src_ip, timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_attack_events_severity_timestamp
    ON attack_events (severity, timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_attack_events_attack_type_timestamp
    ON attack_events (attack_type, timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_attack_events_honeypot_timestamp
    ON attack_events (honeypot, timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_attack_events_country
    ON attack_events (country);

-- session_replays: common query patterns
CREATE INDEX IF NOT EXISTS ix_session_replays_src_ip
    ON session_replays (src_ip);
CREATE INDEX IF NOT EXISTS ix_session_replays_start_time
    ON session_replays (start_time DESC);
CREATE INDEX IF NOT EXISTS ix_session_replays_severity
    ON session_replays (severity);

-- attacker_profiles: frequent lookups
CREATE INDEX IF NOT EXISTS ix_attacker_profiles_reputation_score_desc
    ON attacker_profiles (reputation_score DESC);
CREATE INDEX IF NOT EXISTS ix_attacker_profiles_last_seen
    ON attacker_profiles (last_seen DESC NULLS LAST);

-- attacker_campaigns: active campaign queries
CREATE INDEX IF NOT EXISTS ix_attacker_campaigns_attacker_ip_active
    ON attacker_campaigns (attacker_ip) WHERE is_active = true;
CREATE INDEX IF NOT EXISTS ix_attacker_campaigns_updated_at
    ON attacker_campaigns (updated_at DESC);

-- campaign_clusters: dossier and correlation queries
CREATE INDEX IF NOT EXISTS ix_campaign_clusters_primary_ip
    ON campaign_clusters (primary_ip);
CREATE INDEX IF NOT EXISTS ix_campaign_clusters_start_time
    ON campaign_clusters (start_time DESC);
CREATE INDEX IF NOT EXISTS ix_campaign_clusters_severity
    ON campaign_clusters (severity);

-- blocked_ips: active block lookups
CREATE INDEX IF NOT EXISTS ix_blocked_ips_active
    ON blocked_ips (ip) WHERE is_active = true;