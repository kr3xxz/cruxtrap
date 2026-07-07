-- Migration 008: Merge attacker_reputation fields into attacker_profiles
-- The attackers_reputation.py router now queries attacker_profiles.
-- attacker_reputation is kept for historical data but no longer actively written.

ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS score_history JSONB;
ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS total_events INTEGER DEFAULT 0;
ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS unique_attack_types INTEGER DEFAULT 0;
ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS campaign_participation INTEGER DEFAULT 0;
ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS days_active DOUBLE PRECISION DEFAULT 0;
ALTER TABLE attacker_profiles ADD COLUMN IF NOT EXISTS severity_multiplier DOUBLE PRECISION DEFAULT 1.0;

UPDATE attacker_profiles p
SET total_events = COALESCE(r.total_events, 0),
    unique_attack_types = COALESCE(r.unique_attack_types, 0),
    campaign_participation = COALESCE(r.campaign_participation, 0),
    is_tor = COALESCE(r.is_tor, p.is_tor),
    is_proxy = COALESCE(r.is_proxy, p.is_proxy),
    is_scanner = COALESCE(r.is_scanner, p.is_scanner),
    days_active = COALESCE(r.days_active, 0),
    severity_multiplier = COALESCE(r.severity_multiplier, 1.0),
    score_history = r.score_history
FROM attacker_reputation r
WHERE p.ip = r.ip;

COMMENT ON TABLE attacker_reputation IS 'DEPRECATED — use attacker_profiles instead';
