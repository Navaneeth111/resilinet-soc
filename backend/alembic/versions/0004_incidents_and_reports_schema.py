"""Milestone 6A schema: persistent incidents, evidence refs, history, and bilingual reports.

Revision ID: 0004_incidents_reports
Revises: 0003_containment_verification
Create Date: 2026-12-03 18:45:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_incidents_reports"
down_revision: str | Sequence[str] | None = "0003_containment_verification"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("data_origin", sa.String(length=64), nullable=False),
        sa.Column("access_scope", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("latest_workflow_run_id", sa.String(length=128), nullable=True),
        sa.Column("latest_workflow_status", sa.String(length=32), nullable=True),
        sa.Column("affected_asset_ids_json", sa.JSON(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("incident_id", name=op.f("pk_incidents")),
    )
    op.create_index(
        op.f("ix_incidents_access_scope"), "incidents", ["access_scope"], unique=False
    )
    op.create_index(
        op.f("ix_incidents_correlation_id"), "incidents", ["correlation_id"], unique=False
    )
    op.create_index(op.f("ix_incidents_created_at"), "incidents", ["created_at"], unique=False)
    op.create_index(op.f("ix_incidents_data_origin"), "incidents", ["data_origin"], unique=False)
    op.create_index(
        op.f("ix_incidents_first_seen_at"), "incidents", ["first_seen_at"], unique=False
    )
    op.create_index(
        "ix_incidents_first_last_seen",
        "incidents",
        ["first_seen_at", "last_seen_at"],
        unique=False,
    )
    op.create_index(op.f("ix_incidents_last_seen_at"), "incidents", ["last_seen_at"], unique=False)
    op.create_index(
        op.f("ix_incidents_latest_workflow_run_id"),
        "incidents",
        ["latest_workflow_run_id"],
        unique=False,
    )
    op.create_index(op.f("ix_incidents_severity"), "incidents", ["severity"], unique=False)
    op.create_index(
        "ix_incidents_severity_status", "incidents", ["severity", "status"], unique=False
    )
    op.create_index(op.f("ix_incidents_status"), "incidents", ["status"], unique=False)
    op.create_index(op.f("ix_incidents_updated_at"), "incidents", ["updated_at"], unique=False)

    op.create_table(
        "incident_events",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["security_events.event_id"],
            name=op.f("fk_incident_events_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.incident_id"],
            name=op.f("fk_incident_events_incident_id_incidents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_events")),
        sa.UniqueConstraint("incident_id", "event_id", name="uq_incident_events_pair"),
    )
    op.create_index(
        op.f("ix_incident_events_event_id"), "incident_events", ["event_id"], unique=False
    )
    op.create_index(
        op.f("ix_incident_events_incident_id"),
        "incident_events",
        ["incident_id"],
        unique=False,
    )

    op.create_table(
        "incident_evidence_refs",
        sa.Column("id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("evidence_id", sa.String(length=128), nullable=False),
        sa.Column("epistemic_role", sa.String(length=32), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("workflow_run_id", sa.String(length=128), nullable=True),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_items.evidence_id"],
            name=op.f("fk_incident_evidence_refs_evidence_id_evidence_items"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.incident_id"],
            name=op.f("fk_incident_evidence_refs_incident_id_incidents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incident_evidence_refs")),
        sa.UniqueConstraint("incident_id", "evidence_id", name="uq_incident_evidence_pair"),
    )
    op.create_index(
        op.f("ix_incident_evidence_refs_epistemic_role"),
        "incident_evidence_refs",
        ["epistemic_role"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_evidence_refs_evidence_id"),
        "incident_evidence_refs",
        ["evidence_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_evidence_refs_incident_id"),
        "incident_evidence_refs",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        "ix_inc_ev_refs_incident_role",
        "incident_evidence_refs",
        ["incident_id", "epistemic_role"],
        unique=False,
    )

    op.create_table(
        "incident_workflow_history",
        sa.Column("history_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("workflow_run_id", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("workflow_status", sa.String(length=32), nullable=False),
        sa.Column("warnings_json", sa.JSON(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.incident_id"],
            name=op.f("fk_incident_workflow_history_incident_id_incidents"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("history_id", name=op.f("pk_incident_workflow_history")),
    )
    op.create_index(
        op.f("ix_incident_workflow_history_incident_id"),
        "incident_workflow_history",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_workflow_history_recorded_at"),
        "incident_workflow_history",
        ["recorded_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_workflow_history_workflow_run_id"),
        "incident_workflow_history",
        ["workflow_run_id"],
        unique=False,
    )

    op.create_table(
        "incident_reports",
        sa.Column("report_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("workflow_run_id", sa.String(length=128), nullable=True),
        sa.Column("language", sa.String(length=8), nullable=False),
        sa.Column("audience", sa.String(length=32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("source_english_report_id", sa.String(length=128), nullable=True),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("executive_summary", sa.Text(), nullable=False),
        sa.Column("technical_report", sa.Text(), nullable=False),
        sa.Column("full_narrative", sa.Text(), nullable=False),
        sa.Column("word_count", sa.Integer(), nullable=False),
        sa.Column("timeline_json", sa.JSON(), nullable=False),
        sa.Column("recommendations_json", sa.JSON(), nullable=False),
        sa.Column("claims_json", sa.JSON(), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("citation_tags_json", sa.JSON(), nullable=False),
        sa.Column("preserved_identifiers_json", sa.JSON(), nullable=False),
        sa.Column("validation_status", sa.String(length=32), nullable=False),
        sa.Column("validation_metrics_json", sa.JSON(), nullable=False),
        sa.Column("parity_verified", sa.Boolean(), nullable=False),
        sa.Column("parity_details_json", sa.JSON(), nullable=False),
        sa.Column("regeneration_attempts", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.incident_id"],
            name=op.f("fk_incident_reports_incident_id_incidents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_english_report_id"],
            ["incident_reports.report_id"],
            name=op.f("fk_incident_reports_source_english_report_id_incident_reports"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("report_id", name=op.f("pk_incident_reports")),
        sa.UniqueConstraint(
            "incident_id",
            "language",
            "version",
            name="uq_incident_reports_inc_lang_ver",
        ),
    )
    op.create_index(
        "ix_incident_reports_inc_lang",
        "incident_reports",
        ["incident_id", "language"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_reports_created_at"), "incident_reports", ["created_at"], unique=False
    )
    op.create_index(
        op.f("ix_incident_reports_incident_id"),
        "incident_reports",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_reports_language"), "incident_reports", ["language"], unique=False
    )
    op.create_index(
        op.f("ix_incident_reports_source_english_report_id"),
        "incident_reports",
        ["source_english_report_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_reports_validation_status"),
        "incident_reports",
        ["validation_status"],
        unique=False,
    )
    op.create_index(
        op.f("ix_incident_reports_workflow_run_id"),
        "incident_reports",
        ["workflow_run_id"],
        unique=False,
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_incident_history_report_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Incident workflow history and reports are immutable';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        for tbl in ("incident_workflow_history", "incident_reports"):
            op.execute(
                f"""
                CREATE TRIGGER trg_{tbl}_immutable
                BEFORE UPDATE OR DELETE ON {tbl}
                FOR EACH ROW EXECUTE FUNCTION prevent_incident_history_report_mutation();
                """
            )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for tbl in ("incident_workflow_history", "incident_reports"):
            op.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON {tbl};")
        op.execute("DROP FUNCTION IF EXISTS prevent_incident_history_report_mutation();")

    op.drop_table("incident_reports")
    op.drop_table("incident_workflow_history")
    op.drop_table("incident_evidence_refs")
    op.drop_table("incident_events")
    op.drop_table("incidents")
