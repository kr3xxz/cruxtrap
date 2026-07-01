-- Session Recording System
-- Adds tables for per-action session recording, attacker profiles, and tool fingerprinting

BEGIN;

-- Drop and recreate session_replays with full schema
DROP TABLE IF EXISTS session_replays CASCADE;

CREATE TABLE session_replays (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id VARCHAR(64) UNIQUE NOT NULL,
    honeypot VARCHAR(20) NOT NULL,
    src_ip VARCHAR(45) NOT NULL,
    src_port INTEGER,
    start_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    end_time TIMESTAMPTZ,
    duration DOUBLE PRECISION,
    action_count INTEGER NOT NULL DEFAULT 0,
    command_count INTEGER NOT NULL DEFAULT 0,
    keystroke_count INTEGER NOT NULL DEFAULT 0,
    file_transfers INTEGER NOT NULL DEFAULT 0,
    credential_count INTEGER NOT NULL DEFAULT 0,
    actions_compressed BYTEA,
    commands_list JSONB DEFAULT '[]'::jsonb,
    credentials_captured JSONB DEFAULT '[]'::jsonb,
    urls_accessed JSONB DEFAULT '[]'::jsonb,
    files_accessed JSONB DEFAULT '[]'::jsonb,
    queries_executed JSONB DEFAULT '[]'::jsonb,
    tools_detected JSONB DEFAULT '[]'::jsonb,
    tags JSONB DEFAULT '[]'::jsonb,
    severity VARCHAR(20),
    is_malicious BOOLEAN NOT NULL DEFAULT FALSE,
    has_payloads BOOLEAN NOT NULL DEFAULT FALSE,
    has_c2_beacon BOOLEAN NOT NULL DEFAULT FALSE,
    country VARCHAR(5),
    city VARCHAR(100),
    is_tor BOOLEAN,
    is_proxy BOOLEAN,
    is_scanner BOOLEAN,
    abuse_confidence DOUBLE PRECISION,
    reputation_score DOUBLE PRECISION,
    reprocessed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_session_replays_session_id ON session_replays (session_id);
CREATE INDEX IF NOT EXISTS ix_session_replays_src_ip ON session_replays (src_ip);
CREATE INDEX IF NOT EXISTS ix_session_replays_honeypot ON session_replays (honeypot);
CREATE INDEX IF NOT EXISTS ix_session_replays_start_time ON session_replays (start_time DESC);
CREATE INDEX IF NOT EXISTS ix_session_replays_severity ON session_replays (severity);
CREATE INDEX IF NOT EXISTS ix_session_replays_malicious ON session_replays (is_malicious) WHERE is_malicious = TRUE;

-- Attacker Profiles table (per-IP dossier)
DROP TABLE IF EXISTS attacker_profiles CASCADE;

CREATE TABLE attacker_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip VARCHAR(45) UNIQUE NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ,
    total_sessions INTEGER NOT NULL DEFAULT 0,
    total_actions INTEGER NOT NULL DEFAULT 0,
    total_commands INTEGER NOT NULL DEFAULT 0,
    unique_honeypots JSONB DEFAULT '[]'::jsonb,
    countries JSONB DEFAULT '[]'::jsonb,
    tools_detected JSONB DEFAULT '[]'::jsonb,
    techniques_used JSONB DEFAULT '[]'::jsonb,
    is_tor BOOLEAN,
    is_proxy BOOLEAN,
    is_scanner BOOLEAN,
    is_automated BOOLEAN,
    is_human BOOLEAN,
    reputation_score DOUBLE PRECISION,
    reputation_level VARCHAR(20),
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    tags JSONB DEFAULT '[]'::jsonb,
    sessions JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_attacker_profiles_ip ON attacker_profiles (ip);
CREATE INDEX IF NOT EXISTS ix_attacker_profiles_score ON attacker_profiles (reputation_score);
CREATE INDEX IF NOT EXISTS ix_attacker_profiles_tor ON attacker_profiles (is_tor) WHERE is_tor = TRUE;
CREATE INDEX IF NOT EXISTS ix_attacker_profiles_scanner ON attacker_profiles (is_scanner) WHERE is_scanner = TRUE;

-- Cross-IP Correlations (payload hash → coordinated attack detection)
DROP TABLE IF EXISTS cross_ip_correlations CASCADE;

CREATE TABLE cross_ip_correlations (
    phash VARCHAR(16) PRIMARY KEY,
    ip_count INTEGER NOT NULL DEFAULT 0,
    unique_ips JSONB DEFAULT '[]'::jsonb,
    sample_events JSONB DEFAULT '[]'::jsonb,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_cross_ip_correlations_count ON cross_ip_correlations (ip_count DESC);
CREATE INDEX IF NOT EXISTS ix_cross_ip_correlations_last_seen ON cross_ip_correlations (last_seen DESC);

COMMIT;
