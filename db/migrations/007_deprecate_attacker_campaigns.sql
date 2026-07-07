-- Migration 007: Deprecate attacker_campaigns in favour of campaign_clusters
-- The correlation.py router now queries campaign_clusters directly.
-- The attacker_campaigns table is kept for historical reference but no longer
-- written to by the pipeline. It will be dropped in a future migration.

COMMENT ON TABLE attacker_campaigns IS 'DEPRECATED — use campaign_clusters instead';
