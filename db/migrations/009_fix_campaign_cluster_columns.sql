-- Migration 009: Add missing columns to campaign_clusters and attacker_profiles
-- These columns were referenced by code but never created by any migration.

-- campaign_clusters: add cruxdr_synced, updated_at, multi_ip_linked
ALTER TABLE campaign_clusters
    ADD COLUMN IF NOT EXISTS cruxdr_synced BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS multi_ip_linked BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- attacker_profiles: add migration 008 columns that exist in SQL but may not in all environments
ALTER TABLE attacker_profiles
    ADD COLUMN IF NOT EXISTS score_history JSONB,
    ADD COLUMN IF NOT EXISTS total_events INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS unique_attack_types INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS campaign_participation INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS days_active DOUBLE PRECISION NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS severity_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0;

-- cross_ip_correlations: fix phash length consistency (VARCHAR(64))
ALTER TABLE cross_ip_correlations
    ALTER COLUMN phash TYPE VARCHAR(64);