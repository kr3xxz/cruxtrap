-- Migration 005: Add attack_types and tools_detected to attacker_campaigns
-- Also add tool_name and severity to attack_events if not present

ALTER TABLE attacker_campaigns
  ADD COLUMN IF NOT EXISTS attack_types JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS tools_detected JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE attack_events
  ADD COLUMN IF NOT EXISTS tool_name VARCHAR(128);

ALTER TABLE session_replays
  ADD COLUMN IF NOT EXISTS attack_type VARCHAR(64),
  ADD COLUMN IF NOT EXISTS attack_types JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS tool_name VARCHAR(128);
