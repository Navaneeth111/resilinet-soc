"""Initial Milestone 2 schema for ingestion, OCSF events, errors, and audit.

Revision ID: 0001_initial_milestone2
Revises:
Create Date: 2026-12-03 17:15:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_milestone2"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "event_sources",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("origin_type", sa.String(length=64), nullable=False),
        sa.Column("adapter_name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_event_sources")),
        sa.UniqueConstraint("name", name=op.f("uq_event_sources_name")),
    )
    op.create_index(
        op.f("ix_event_sources_origin_type"), "event_sources", ["origin_type"], unique=False
    )

    op.create_table(
        "raw_event_payloads",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("source_record_id", sa.String(length=256), nullable=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("raw_format", sa.String(length=32), nullable=False),
        sa.Column("raw_payload", sa.JSON(), nullable=True),
        sa.Column("raw_text", sa.Text(), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["event_sources.id"],
            name=op.f("fk_raw_event_payloads_source_id_event_sources"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_raw_event_payloads")),
    )
    op.create_index(
        op.f("ix_raw_event_payloads_payload_sha256"),
        "raw_event_payloads",
        ["payload_sha256"],
        unique=False,
    )
    op.create_index(
        op.f("ix_raw_event_payloads_source_id"),
        "raw_event_payloads",
        ["source_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_raw_event_payloads_source_record_id"),
        "raw_event_payloads",
        ["source_record_id"],
        unique=False,
    )
    op.create_index(
        "ix_raw_payloads_source_sha",
        "raw_event_payloads",
        ["source_id", "payload_sha256"],
        unique=False,
    )

    op.create_table(
        "security_events",
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("raw_payload_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("source_record_id", sa.String(length=256), nullable=True),
        sa.Column("data_origin", sa.String(length=64), nullable=False),
        sa.Column("alert_type", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("source_port", sa.Integer(), nullable=True),
        sa.Column("dest_ip", sa.String(length=64), nullable=True),
        sa.Column("dest_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("raw_payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("ocsf_version", sa.String(length=32), nullable=False),
        sa.Column("ocsf_class_uid", sa.Integer(), nullable=False),
        sa.Column("ocsf_payload", sa.JSON(), nullable=False),
        sa.Column("evidence_ready_ref", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["raw_payload_id"],
            ["raw_event_payloads.id"],
            name=op.f("fk_security_events_raw_payload_id_raw_event_payloads"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["event_sources.id"],
            name=op.f("fk_security_events_source_id_event_sources"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("event_id", name=op.f("pk_security_events")),
        sa.UniqueConstraint("raw_payload_id", name="uq_security_events_raw_payload_id"),
    )
    op.create_index(
        op.f("ix_security_events_alert_type"), "security_events", ["alert_type"], unique=False
    )
    op.create_index(
        op.f("ix_security_events_correlation_id"),
        "security_events",
        ["correlation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_security_events_data_origin"), "security_events", ["data_origin"], unique=False
    )
    op.create_index(
        op.f("ix_security_events_dest_ip"), "security_events", ["dest_ip"], unique=False
    )
    op.create_index(
        "ix_security_events_occurred_at", "security_events", ["occurred_at"], unique=False
    )
    op.create_index(
        "ix_security_events_origin_severity",
        "security_events",
        ["data_origin", "severity"],
        unique=False,
    )
    op.create_index(
        op.f("ix_security_events_severity"), "security_events", ["severity"], unique=False
    )
    op.create_index(
        op.f("ix_security_events_source_id"), "security_events", ["source_id"], unique=False
    )
    op.create_index(
        op.f("ix_security_events_source_ip"), "security_events", ["source_ip"], unique=False
    )
    op.create_index(
        op.f("ix_security_events_source_record_id"),
        "security_events",
        ["source_record_id"],
        unique=False,
    )

    op.create_table(
        "ingestion_records",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("raw_payload_id", sa.String(length=128), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("kafka_topic", sa.String(length=255), nullable=True),
        sa.Column("kafka_partition", sa.Integer(), nullable=True),
        sa.Column("kafka_offset", sa.Integer(), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("ingested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["security_events.event_id"],
            name=op.f("fk_ingestion_records_event_id_security_events"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["raw_payload_id"],
            ["raw_event_payloads.id"],
            name=op.f("fk_ingestion_records_raw_payload_id_raw_event_payloads"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["event_sources.id"],
            name=op.f("fk_ingestion_records_source_id_event_sources"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ingestion_records")),
    )
    op.create_index(
        op.f("ix_ingestion_records_event_id"), "ingestion_records", ["event_id"], unique=False
    )
    op.create_index(
        "ix_ingestion_records_kafka_coord",
        "ingestion_records",
        ["kafka_topic", "kafka_partition", "kafka_offset"],
        unique=False,
    )
    op.create_index(
        op.f("ix_ingestion_records_raw_payload_id"),
        "ingestion_records",
        ["raw_payload_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_ingestion_records_source_id"), "ingestion_records", ["source_id"], unique=False
    )
    op.create_index(
        op.f("ix_ingestion_records_status"), "ingestion_records", ["status"], unique=False
    )

    op.create_table(
        "processing_errors",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("ingestion_record_id", sa.String(length=128), nullable=True),
        sa.Column("raw_payload_id", sa.String(length=128), nullable=False),
        sa.Column("source_id", sa.String(length=128), nullable=False),
        sa.Column("error_category", sa.String(length=64), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("dead_lettered", sa.Boolean(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["ingestion_record_id"],
            ["ingestion_records.id"],
            name=op.f("fk_processing_errors_ingestion_record_id_ingestion_records"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["raw_payload_id"],
            ["raw_event_payloads.id"],
            name=op.f("fk_processing_errors_raw_payload_id_raw_event_payloads"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["event_sources.id"],
            name=op.f("fk_processing_errors_source_id_event_sources"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_processing_errors")),
    )
    op.create_index(
        op.f("ix_processing_errors_error_category"),
        "processing_errors",
        ["error_category"],
        unique=False,
    )
    op.create_index(
        op.f("ix_processing_errors_ingestion_record_id"),
        "processing_errors",
        ["ingestion_record_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_processing_errors_occurred_at"),
        "processing_errors",
        ["occurred_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_processing_errors_raw_payload_id"),
        "processing_errors",
        ["raw_payload_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_processing_errors_source_id"), "processing_errors", ["source_id"], unique=False
    )

    op.create_table(
        "audit_chain_head",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("last_sequence_no", sa.Integer(), nullable=False),
        sa.Column("last_record_hash", sa.String(length=64), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_chain_head")),
    )

    op.create_table(
        "audit_records",
        sa.Column("audit_id", sa.String(length=128), nullable=False),
        sa.Column("sequence_no", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("actor", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=True),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("previous_record_hash", sa.String(length=64), nullable=False),
        sa.Column("record_hash", sa.String(length=64), nullable=False),
        sa.Column("access_scope", sa.String(length=32), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("audit_id", name=op.f("pk_audit_records")),
        sa.UniqueConstraint("record_hash", name=op.f("uq_audit_records_record_hash")),
        sa.UniqueConstraint("sequence_no", name=op.f("uq_audit_records_sequence_no")),
    )
    op.create_index(
        op.f("ix_audit_records_correlation_id"),
        "audit_records",
        ["correlation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_audit_records_entity_id"), "audit_records", ["entity_id"], unique=False
    )
    op.create_index(
        op.f("ix_audit_records_event_type"), "audit_records", ["event_type"], unique=False
    )
    op.create_index(
        op.f("ix_audit_records_incident_id"), "audit_records", ["incident_id"], unique=False
    )
    op.create_index(
        op.f("ix_audit_records_occurred_at"), "audit_records", ["occurred_at"], unique=False
    )
    op.create_index(
        op.f("ix_audit_records_sequence_no"), "audit_records", ["sequence_no"], unique=True
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_audit_record_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'audit_records is append-only; UPDATE and DELETE are forbidden';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_audit_records_append_only
            BEFORE UPDATE OR DELETE ON audit_records
            FOR EACH ROW EXECUTE FUNCTION prevent_audit_record_mutation();
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_records_append_only ON audit_records;")
        op.execute("DROP FUNCTION IF EXISTS prevent_audit_record_mutation();")

    op.drop_table("audit_records")
    op.drop_table("audit_chain_head")
    op.drop_table("processing_errors")
    op.drop_table("ingestion_records")
    op.drop_table("security_events")
    op.drop_table("raw_event_payloads")
    op.drop_table("event_sources")
