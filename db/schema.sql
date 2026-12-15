CREATE TABLE IF NOT EXISTS attackers (
    id SERIAL PRIMARY KEY,
    src_ip VARCHAR(45) NOT NULL UNIQUE,
    username VARCHAR(255),
    country VARCHAR(100),
    city VARCHAR(100),
    asn VARCHAR(100),
    as_org VARCHAR(255),
    is_tor BOOLEAN DEFAULT FALSE,
    is_scanner BOOLEAN DEFAULT FALSE,
    is_proxy BOOLEAN DEFAULT FALSE,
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
    country VARCHAR(100),
    city VARCHAR(100),
    asn VARCHAR(100),
    as_org VARCHAR(255),
    is_tor BOOLEAN DEFAULT FALSE,
    is_scanner BOOLEAN DEFAULT FALSE,
    is_proxy BOOLEAN DEFAULT FALSE,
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
