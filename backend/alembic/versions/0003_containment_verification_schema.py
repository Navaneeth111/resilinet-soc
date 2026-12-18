"""Milestone 5A schema: containment policy, approvals, simulations, and verification.

Revision ID: 0003_containment_verification
Revises: 0002_evidence_map
Create Date: 2026-12-03 18:02:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_containment_verification"
down_revision: str | Sequence[str] | None = "0002_evidence_map"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "containment_policy_decisions",
        sa.Column("policy_decision_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("risk_assessment_id", sa.String(length=128), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=128), nullable=False),
        sa.Column("execution_mode", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_tier", sa.String(length=32), nullable=False),
        sa.Column("allowlisted", sa.Boolean(), nullable=False),
        sa.Column("auto_execution_permitted", sa.Boolean(), nullable=False),
        sa.Column("requires_human_approval", sa.Boolean(), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("policy_reason", sa.Text(), nullable=False),
        sa.Column("reason_codes_json", sa.JSON(), nullable=False),
        sa.Column("evaluated_input_refs_json", sa.JSON(), nullable=False),
        sa.Column("source_graph_evidence_ids_json", sa.JSON(), nullable=False),
        sa.Column("advisory_recommendation_id", sa.String(length=128), nullable=True),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "policy_decision_id", name=op.f("pk_containment_policy_decisions")
        ),
    )
    op.create_index(
        op.f("ix_containment_policy_decisions_evaluated_at"),
        "containment_policy_decisions",
        ["evaluated_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_policy_decisions_incident_id"),
        "containment_policy_decisions",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_policy_decisions_outcome"),
        "containment_policy_decisions",
        ["outcome"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_policy_decisions_risk_assessment_id"),
        "containment_policy_decisions",
        ["risk_assessment_id"],
        unique=False,
    )
    op.create_index(
        "ix_policy_decisions_incident_risk",
        "containment_policy_decisions",
        ["incident_id", "risk_assessment_id"],
        unique=False,
    )

    op.create_table(
        "containment_action_requests",
        sa.Column("action_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=128), nullable=False),
        sa.Column("execution_mode", sa.String(length=32), nullable=False),
        sa.Column("risk_assessment_id", sa.String(length=128), nullable=False),
        sa.Column("policy_decision_id", sa.String(length=128), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("risk_tier", sa.String(length=32), nullable=False),
        sa.Column("requires_human_approval", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("approval_state", sa.String(length=32), nullable=False),
        sa.Column("binding_digest", sa.String(length=64), nullable=False),
        sa.Column("requested_by", sa.String(length=128), nullable=False),
        sa.Column("advisory_recommendation_id", sa.String(length=128), nullable=True),
        sa.Column("source_graph_evidence_ids_json", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["policy_decision_id"],
            ["containment_policy_decisions.policy_decision_id"],
            name=op.f(
                "fk_containment_action_requests_policy_decision_id_containment_policy_decisions"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("action_id", name=op.f("pk_containment_action_requests")),
        sa.UniqueConstraint(
            "idempotency_key", name="uq_containment_requests_idempotency_key"
        ),
    )
    op.create_index(
        op.f("ix_containment_action_requests_approval_state"),
        "containment_action_requests",
        ["approval_state"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_idempotency_key"),
        "containment_action_requests",
        ["idempotency_key"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_incident_id"),
        "containment_action_requests",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_policy_decision_id"),
        "containment_action_requests",
        ["policy_decision_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_requested_at"),
        "containment_action_requests",
        ["requested_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_risk_assessment_id"),
        "containment_action_requests",
        ["risk_assessment_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_action_requests_status"),
        "containment_action_requests",
        ["status"],
        unique=False,
    )
    op.create_index(
        "ix_containment_requests_incident_state",
        "containment_action_requests",
        ["incident_id", "approval_state"],
        unique=False,
    )

    op.create_table(
        "containment_approval_decisions",
        sa.Column("approval_id", sa.String(length=128), nullable=False),
        sa.Column("action_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("approver_id", sa.String(length=128), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=128), nullable=False),
        sa.Column("risk_assessment_id", sa.String(length=128), nullable=False),
        sa.Column("policy_decision_id", sa.String(length=128), nullable=False),
        sa.Column("binding_digest", sa.String(length=64), nullable=False),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["containment_action_requests.action_id"],
            name=op.f(
                "fk_containment_approval_decisions_action_id_containment_action_requests"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "approval_id", name=op.f("pk_containment_approval_decisions")
        ),
        sa.UniqueConstraint("action_id", name="uq_containment_approvals_action_id"),
    )
    op.create_index(
        op.f("ix_containment_approval_decisions_action_id"),
        "containment_approval_decisions",
        ["action_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_approval_decisions_decided_at"),
        "containment_approval_decisions",
        ["decided_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_approval_decisions_decision"),
        "containment_approval_decisions",
        ["decision"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_approval_decisions_incident_id"),
        "containment_approval_decisions",
        ["incident_id"],
        unique=False,
    )

    op.create_table(
        "containment_executions",
        sa.Column("execution_id", sa.String(length=128), nullable=False),
        sa.Column("action_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=128), nullable=False),
        sa.Column("risk_assessment_id", sa.String(length=128), nullable=False),
        sa.Column("policy_decision_id", sa.String(length=128), nullable=False),
        sa.Column("approval_id", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("execution_mode", sa.String(length=32), nullable=False),
        sa.Column("is_simulated", sa.Boolean(), nullable=False),
        sa.Column("rollback_supported", sa.Boolean(), nullable=False),
        sa.Column("rollback_reference", sa.String(length=128), nullable=True),
        sa.Column("simulated_outcome_json", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["containment_action_requests.action_id"],
            name=op.f("fk_containment_executions_action_id_containment_action_requests"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["containment_approval_decisions.approval_id"],
            name=op.f(
                "fk_containment_executions_approval_id_containment_approval_decisions"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("execution_id", name=op.f("pk_containment_executions")),
        sa.UniqueConstraint("action_id", name="uq_containment_executions_action_id"),
        sa.UniqueConstraint(
            "idempotency_key", name="uq_containment_executions_idempotency_key"
        ),
    )
    op.create_index(
        op.f("ix_containment_executions_action_id"),
        "containment_executions",
        ["action_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_executions_idempotency_key"),
        "containment_executions",
        ["idempotency_key"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_executions_incident_id"),
        "containment_executions",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_executions_started_at"),
        "containment_executions",
        ["started_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_containment_executions_status"),
        "containment_executions",
        ["status"],
        unique=False,
    )

    op.create_table(
        "response_verifications",
        sa.Column("verification_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=False),
        sa.Column("action_id", sa.String(length=128), nullable=False),
        sa.Column("approval_id", sa.String(length=128), nullable=True),
        sa.Column("execution_id", sa.String(length=128), nullable=False),
        sa.Column("requested_action", sa.String(length=64), nullable=False),
        sa.Column("target_asset_id", sa.String(length=128), nullable=False),
        sa.Column("risk_assessment_id", sa.String(length=128), nullable=False),
        sa.Column("policy_decision_id", sa.String(length=128), nullable=False),
        sa.Column("approval_decision", sa.String(length=32), nullable=False),
        sa.Column("execution_result", sa.String(length=32), nullable=False),
        sa.Column("verification_result", sa.String(length=32), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("checks_json", sa.JSON(), nullable=False),
        sa.Column("related_evidence_ids_json", sa.JSON(), nullable=False),
        sa.Column("source_graph_evidence_ids_json", sa.JSON(), nullable=False),
        sa.Column("evidence_id", sa.String(length=128), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["containment_action_requests.action_id"],
            name=op.f("fk_response_verifications_action_id_containment_action_requests"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["containment_approval_decisions.approval_id"],
            name=op.f(
                "fk_response_verifications_approval_id_containment_approval_decisions"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["containment_executions.execution_id"],
            name=op.f("fk_response_verifications_execution_id_containment_executions"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("verification_id", name=op.f("pk_response_verifications")),
        sa.UniqueConstraint("execution_id", name="uq_response_verifications_execution_id"),
    )
    op.create_index(
        op.f("ix_response_verifications_action_id"),
        "response_verifications",
        ["action_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_response_verifications_execution_id"),
        "response_verifications",
        ["execution_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_response_verifications_incident_id"),
        "response_verifications",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_response_verifications_verification_result"),
        "response_verifications",
        ["verification_result"],
        unique=False,
    )
    op.create_index(
        op.f("ix_response_verifications_verified_at"),
        "response_verifications",
        ["verified_at"],
        unique=False,
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_containment_record_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'Containment decision/verification records are immutable';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        for tbl in (
            "containment_policy_decisions",
            "containment_approval_decisions",
            "response_verifications",
        ):
            op.execute(
                f"""
                CREATE TRIGGER trg_{tbl}_immutable
                BEFORE UPDATE OR DELETE ON {tbl}
                FOR EACH ROW EXECUTE FUNCTION prevent_containment_record_mutation();
                """
            )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for tbl in (
            "containment_policy_decisions",
            "containment_approval_decisions",
            "response_verifications",
        ):
            op.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON {tbl};")
        op.execute("DROP FUNCTION IF EXISTS prevent_containment_record_mutation();")

    op.drop_table("response_verifications")
    op.drop_table("containment_executions")
    op.drop_table("containment_approval_decisions")
    op.drop_table("containment_action_requests")
    op.drop_table("containment_policy_decisions")
