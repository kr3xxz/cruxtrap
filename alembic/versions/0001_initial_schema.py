"""initial_schema

Revision ID: 0001
Revises:
Create Date: 2026-07-06 00:00:00.000000
"""

from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "attack_events",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("timestamp", sa.DateTime(), nullable=False, index=True),
        sa.Column("honeypot", sa.String(20), nullable=False, index=True),
        sa.Column("event_type", sa.String(50), nullable=False, index=True),
        sa.Column("src_ip", sa.String(45), nullable=False, index=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("raw", sa.Text(), nullable=True),
        sa.Column("data", postgresql.JSONB(), nullable=True),
        sa.Column("country", sa.String(100), nullable=True),
        sa.Column("city", sa.String(100), nullable=True),
        sa.Column("latitude", sa.Float(), nullable=True),
        sa.Column("longitude", sa.Float(), nullable=True),
        sa.Column("asn", sa.String(50), nullable=True),
        sa.Column("as_org", sa.String(200), nullable=True),
        sa.Column(
            "is_tor", sa.Boolean(), nullable=True, server_default=sa.text("false")
        ),
        sa.Column(
            "is_scanner", sa.Boolean(), nullable=True, server_default=sa.text("false")
        ),
        sa.Column(
            "is_proxy", sa.Boolean(), nullable=True, server_default=sa.text("false")
        ),
        sa.Column("abuse_confidence", sa.Integer(), nullable=True),
        sa.Column("attack_type", sa.String(50), nullable=True, index=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("anomaly_score", sa.Float(), nullable=True),
        sa.Column("is_anomaly", sa.Boolean(), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True, index=True),
        sa.Column("mitre_technique_id", sa.String(20), nullable=True),
        sa.Column("mitre_technique_name", sa.String(200), nullable=True),
        sa.Column("mitre_tactic", sa.String(100), nullable=True),
        sa.Column("campaign_id", sa.String(36), nullable=True, index=True),
        sa.Column(
            "is_canary_trigger",
            sa.Boolean(),
            nullable=True,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "cruxdr_synced",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "attacker_campaigns",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("attacker_ip", sa.String(45), nullable=False, index=True),
        sa.Column("start_time", sa.DateTime(), nullable=False),
        sa.Column("end_time", sa.DateTime(), nullable=False),
        sa.Column(
            "honeypots_touched",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "event_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "techniques_used",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "mitre_techniques",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "severity_score", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "severity", sa.String(20), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column(
            "event_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "timeline",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column(
            "attack_types",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "tools_detected",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )

    op.create_table(
        "session_replays",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("session_id", sa.String(64), nullable=False, unique=True, index=True),
        sa.Column("honeypot", sa.String(20), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False, index=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("start_time", sa.DateTime(), nullable=False),
        sa.Column("end_time", sa.DateTime(), nullable=True),
        sa.Column("duration", sa.Float(), nullable=True),
        sa.Column(
            "action_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "command_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "keystroke_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "file_transfers", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "credential_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("actions_compressed", sa.LargeBinary(), nullable=True),
        sa.Column(
            "commands_list",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "credentials_captured",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "urls_accessed",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "files_accessed",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "queries_executed",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "tools_detected",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column(
            "is_malicious",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "has_payloads",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "has_c2_beacon",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("attack_type", sa.String(50), nullable=True),
        sa.Column(
            "attack_types",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("tool_name", sa.String(50), nullable=True),
        sa.Column("country", sa.String(5), nullable=True),
        sa.Column("city", sa.String(100), nullable=True),
        sa.Column("is_tor", sa.Boolean(), nullable=True),
        sa.Column("is_proxy", sa.Boolean(), nullable=True),
        sa.Column("is_scanner", sa.Boolean(), nullable=True),
        sa.Column("abuse_confidence", sa.Float(), nullable=True),
        sa.Column("reputation_score", sa.Float(), nullable=True),
        sa.Column(
            "reprocessed", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "intelligence_analyzed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("intelligence_data", postgresql.JSONB(), nullable=True),
        sa.Column(
            "cross_session_analyzed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("cross_session_data", postgresql.JSONB(), nullable=True),
        sa.Column(
            "campaign_clustered",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("campaign_cluster_id", sa.String(36), nullable=True, index=True),
        sa.Column(
            "deception_analyzed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("deception_data", postgresql.JSONB(), nullable=True),
        sa.Column("replay_data", postgresql.JSONB(), nullable=True),
        sa.Column(
            "cruxdr_synced",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "cruxdr_iocs_synced",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "cruxdr_rules_synced",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "attacker_profiles",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("ip", sa.String(45), nullable=False, unique=True, index=True),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column(
            "total_sessions", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "total_actions", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "total_commands", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "unique_honeypots",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "countries",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "tools_detected",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "techniques_used",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("is_tor", sa.Boolean(), nullable=True),
        sa.Column("is_proxy", sa.Boolean(), nullable=True),
        sa.Column("is_scanner", sa.Boolean(), nullable=True),
        sa.Column("is_automated", sa.Boolean(), nullable=True),
        sa.Column("is_human", sa.Boolean(), nullable=True),
        sa.Column("reputation_score", sa.Float(), nullable=True),
        sa.Column("reputation_level", sa.String(20), nullable=True),
        sa.Column(
            "confidence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "tags",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "sessions",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "created_at", sa.DateTime(), nullable=False, server_default=sa.text("NOW()")
        ),
    )
    op.create_index(
        "ix_attacker_profiles_score", "attacker_profiles", ["reputation_score"]
    )

    op.create_table(
        "blocked_ips",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("ip", sa.String(45), nullable=False, index=True),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column(
            "source", sa.String(50), nullable=False, server_default=sa.text("'ml'")
        ),
        sa.Column(
            "confidence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column("attack_type", sa.String(50), nullable=True),
        sa.Column("blocked_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("unblocked_at", sa.DateTime(), nullable=True),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("unblock_reason", sa.String(500), nullable=True),
        sa.Column(
            "event_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )

    op.create_table(
        "attacker_reputation",
        sa.Column("ip", sa.String(45), primary_key=True),
        sa.Column("score", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column(
            "level", sa.String(20), nullable=False, server_default=sa.text("'neutral'")
        ),
        sa.Column(
            "total_events", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "unique_attack_types",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "campaign_participation",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "is_tor", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "is_proxy", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "is_scanner", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        sa.Column(
            "days_active", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "severity_multiplier",
            sa.Float(),
            nullable=False,
            server_default=sa.text("1.0"),
        ),
        sa.Column(
            "anomaly_multiplier",
            sa.Float(),
            nullable=False,
            server_default=sa.text("1.0"),
        ),
        sa.Column("last_event_at", sa.DateTime(), nullable=False),
        sa.Column(
            "score_history",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "federation_peers",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("url", sa.String(500), nullable=False),
        sa.Column("api_key", sa.String(256), nullable=False),
        sa.Column(
            "is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")
        ),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column(
            "total_sightings_sent",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "total_sightings_received",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "sightings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("ip", sa.String(45), nullable=False, index=True),
        sa.Column("attack_type", sa.String(50), nullable=False),
        sa.Column("honeypot", sa.String(20), nullable=False),
        sa.Column(
            "severity", sa.String(20), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column("source_peer", sa.String(100), nullable=False),
        sa.Column(
            "confidence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "forecast_cache",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("forecast_hour", sa.DateTime(), nullable=False, index=True),
        sa.Column("predicted_count", sa.Integer(), nullable=False),
        sa.Column("lower_bound", sa.Integer(), nullable=False),
        sa.Column("upper_bound", sa.Integer(), nullable=False),
        sa.Column(
            "model_version",
            sa.String(20),
            nullable=False,
            server_default=sa.text("'arima_v1'"),
        ),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "payload_samples",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("event_id", sa.String(36), nullable=False),
        sa.Column("honeypot", sa.String(20), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("filename", sa.String(500), nullable=True),
        sa.Column("file_hash_sha256", sa.String(64), nullable=False),
        sa.Column("file_size", sa.Integer(), nullable=False),
        sa.Column("mime_type", sa.String(100), nullable=True),
        sa.Column("is_malicious", sa.Boolean(), nullable=True),
        sa.Column("scan_result", sa.String(50), nullable=True),
        sa.Column(
            "yara_matches",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "iocs",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("raw_path", sa.String(500), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["attack_events.id"],
        ),
    )

    op.create_table(
        "cross_ip_correlations",
        sa.Column("phash", sa.String(64), primary_key=True),
        sa.Column("ip_count", sa.Integer(), nullable=False),
        sa.Column(
            "unique_ips",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "sample_events",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("detected_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "canary_tokens",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("token", sa.String(100), nullable=False, unique=True, index=True),
        sa.Column("token_type", sa.String(50), nullable=False),
        sa.Column("honeypot", sa.String(20), nullable=False),
        sa.Column("location", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_triggered",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("triggered_at", sa.DateTime(), nullable=True),
        sa.Column("triggered_by_ip", sa.String(45), nullable=True),
        sa.Column("trigger_event_id", sa.String(36), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "waf_blocks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("src_ip", sa.String(45), nullable=False, index=True),
        sa.Column("rule_type", sa.String(50), nullable=False, index=True),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path", sa.String(500), nullable=False),
        sa.Column("headers", postgresql.JSONB(), nullable=True),
        sa.Column("blocked_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "session_correlations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("source_session_id", sa.String(64), nullable=False, index=True),
        sa.Column("target_session_id", sa.String(64), nullable=False, index=True),
        sa.Column("source_ip", sa.String(45), nullable=True),
        sa.Column("target_ip", sa.String(45), nullable=False),
        sa.Column("correlation_type", sa.String(30), nullable=False),
        sa.Column(
            "confidence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "similarity_scores",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("detected_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "campaign_clusters",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column(
            "attacker_ips",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("primary_ip", sa.String(45), nullable=True, index=True),
        sa.Column("start_time", sa.DateTime(), nullable=False),
        sa.Column("end_time", sa.DateTime(), nullable=False),
        sa.Column(
            "duration_hours", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "session_count", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "honeypots_touched",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "techniques_used",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "tools_detected",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "confidence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column(
            "severity", sa.String(20), nullable=False, server_default=sa.text("'info'")
        ),
        sa.Column(
            "phases",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "ttp_evolution",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "objectives",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "coherence", sa.Float(), nullable=False, server_default=sa.text("0.0")
        ),
        sa.Column("radius", sa.Float(), nullable=False, server_default=sa.text("0.0")),
        sa.Column(
            "session_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "timeline",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "status", sa.String(20), nullable=False, server_default=sa.text("'active'")
        ),
        sa.Column("clustered_at", sa.DateTime(), nullable=False),
    )

    op.create_table(
        "threat_intel_feeds",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("generated_at", sa.DateTime(), nullable=False, index=True),
        sa.Column(
            "lookback_hours", sa.Integer(), nullable=False, server_default=sa.text("24")
        ),
        sa.Column("feed_data", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )

    op.create_index(
        "ix_blocked_ips_active_ip",
        "blocked_ips",
        ["ip"],
        postgresql_where=sa.text("is_active = true"),
        unique=True,
    )

    # Convert attack_events to TimescaleDB hypertable
    op.execute(
        "SELECT create_hypertable('attack_events', 'timestamp', if_not_exists => TRUE)"
    )


def downgrade() -> None:
    op.drop_table("threat_intel_feeds")
    op.drop_table("campaign_clusters")
    op.drop_table("session_correlations")
    op.drop_table("waf_blocks")
    op.drop_table("canary_tokens")
    op.drop_table("cross_ip_correlations")
    op.drop_table("payload_samples")
    op.drop_table("forecast_cache")
    op.drop_table("sightings")
    op.drop_table("federation_peers")
    op.drop_table("attacker_reputation")
    op.drop_table("blocked_ips")
    op.drop_table("attacker_profiles")
    op.drop_table("session_replays")
    op.drop_table("attacker_campaigns")
    op.drop_table("attack_events")
