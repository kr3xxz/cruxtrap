CREATE TABLE IF NOT EXISTS attackers (
    id SERIAL PRIMARY KEY,
    src_ip VARCHAR(45) NOT NULL UNIQUE,
    username VARCHAR(255),
    total_connections INTEGER DEFAULT 0,
    total_commands INTEGER DEFAULT 0,
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(64) PRIMARY KEY,
    src_ip VARCHAR(45) NOT NULL,
    src_port INTEGER DEFAULT 0,
    username VARCHAR(255),
    honeypot VARCHAR(50) DEFAULT 'ssh',
    protocol VARCHAR(20) DEFAULT 'ssh',
    commands_count INTEGER DEFAULT 0,
    login_attempts INTEGER DEFAULT 0,
    login_success BOOLEAN DEFAULT FALSE,
    start_time TIMESTAMP WITH TIME ZONE,
    end_time TIMESTAMP WITH TIME ZONE,
    duration_seconds INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS session_actions (
    id SERIAL PRIMARY KEY,
    session_id VARCHAR(64) REFERENCES sessions(id) ON DELETE CASCADE,
    action_seq INTEGER NOT NULL,
    action_type VARCHAR(50) NOT NULL,
    command TEXT,
    username VARCHAR(255),
    password VARCHAR(255),
    rl_action VARCHAR(50),
    rl_pattern VARCHAR(50),
    is_malicious BOOLEAN DEFAULT FALSE,
    direction VARCHAR(20) DEFAULT 'inbound',
    timestamp TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_src_ip ON sessions(src_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_session_actions_session ON session_actions(session_id);
CREATE INDEX IF NOT EXISTS idx_attackers_last_seen ON attackers(last_seen DESC);

-- Multi-protocol support (idempotent for databases created by older versions)
ALTER TABLE attackers ADD COLUMN IF NOT EXISTS protocols TEXT[] DEFAULT '{}';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS malicious_count INTEGER DEFAULT 0;
ALTER TABLE session_actions ADD COLUMN IF NOT EXISTS details JSONB DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_sessions_protocol ON sessions(protocol);
CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON sessions(start_time DESC);
CREATE INDEX IF NOT EXISTS idx_session_actions_created ON session_actions(created_at DESC);

-- Fake-company realism, Q-learning control group and correlation engine
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS policy TEXT;           -- 'learning' or 'static' (control group)
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS profile TEXT;          -- 'bot' or 'human' as seen by the agent
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS fingerprint TEXT;      -- command-script fingerprint ('' = too short)
ALTER TABLE session_actions ADD COLUMN IF NOT EXISTS rl_state TEXT;
ALTER TABLE session_actions ADD COLUMN IF NOT EXISTS host TEXT;      -- company host the action ran on
ALTER TABLE session_actions ADD COLUMN IF NOT EXISTS mitre_technique TEXT;
ALTER TABLE session_actions ADD COLUMN IF NOT EXISTS mitre_tactic TEXT;
ALTER TABLE attackers ADD COLUMN IF NOT EXISTS labels TEXT[] DEFAULT '{}';
ALTER TABLE attackers ADD COLUMN IF NOT EXISTS kill_chain TEXT[] DEFAULT '{}';
ALTER TABLE attackers ADD COLUMN IF NOT EXISTS threat_level TEXT DEFAULT 'low';
ALTER TABLE attackers ADD COLUMN IF NOT EXISTS campaign_id TEXT;

CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITH TIME ZONE,
    severity VARCHAR(10) NOT NULL,
    kind VARCHAR(40) NOT NULL,
    title TEXT NOT NULL,
    src_ip VARCHAR(45),
    session_id VARCHAR(64),
    protocol VARCHAR(20),
    details JSONB DEFAULT '{}'::jsonb,
    hits INTEGER DEFAULT 1,
    dedup_key VARCHAR(300) UNIQUE
);

CREATE TABLE IF NOT EXISTS indicators (
    id SERIAL PRIMARY KEY,
    type VARCHAR(40) NOT NULL,
    value TEXT NOT NULL,
    src_ip VARCHAR(45) NOT NULL,
    session_id VARCHAR(64),
    protocol VARCHAR(20),
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    hits INTEGER DEFAULT 1,
    UNIQUE (type, value, src_ip)
);

CREATE TABLE IF NOT EXISTS campaigns (
    id VARCHAR(20) PRIMARY KEY,
    first_seen TIMESTAMP WITH TIME ZONE,
    last_seen TIMESTAMP WITH TIME ZONE,
    ip_count INTEGER DEFAULT 0,
    session_count INTEGER DEFAULT 0,
    protocols TEXT[] DEFAULT '{}',
    indicators JSONB DEFAULT '[]'::jsonb,
    updated_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(type, value);
CREATE INDEX IF NOT EXISTS idx_actions_technique ON session_actions(mitre_technique);
CREATE INDEX IF NOT EXISTS idx_attackers_campaign ON attackers(campaign_id);

-- Where each attacker's address is (GeoLite2), for the dashboard's Origins tab.
CREATE TABLE IF NOT EXISTS attacker_geo (
    src_ip VARCHAR(45) PRIMARY KEY,
    country VARCHAR(100),
    country_code CHAR(2),
    city VARCHAR(100),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    scope VARCHAR(16) NOT NULL DEFAULT 'public',   -- public | private | unknown
    looked_up_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_attacker_geo_country ON attacker_geo(country);
