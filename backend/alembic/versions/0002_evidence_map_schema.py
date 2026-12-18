"""Milestone 3 schema: persistent Evidence Map items, claims, and claim links.

Revision ID: 0002_evidence_map
Revises: 0001_initial_milestone2
Create Date: 2026-12-03 17:32:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_evidence_map"
down_revision: str | Sequence[str] | None = "0001_initial_milestone2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "evidence_items",
        sa.Column("evidence_id", sa.String(length=128), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_ref", sa.String(length=256), nullable=False),
        sa.Column("event_id", sa.String(length=128), nullable=True),
        sa.Column("raw_payload_id", sa.String(length=128), nullable=True),
        sa.Column("incident_id", sa.String(length=128), nullable=True),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("reliability", sa.Float(), nullable=False),
        sa.Column("provenance", sa.String(length=256), nullable=False),
        sa.Column("data_origin", sa.String(length=64), nullable=False),
        sa.Column("evidence_role", sa.String(length=32), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["security_events.event_id"],
            name=op.f("fk_evidence_items_event_id_security_events"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["raw_payload_id"],
            ["raw_event_payloads.id"],
            name=op.f("fk_evidence_items_raw_payload_id_raw_event_payloads"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("evidence_id", name=op.f("pk_evidence_items")),
    )
    op.create_index(
        op.f("ix_evidence_items_content_sha256"),
        "evidence_items",
        ["content_sha256"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_items_created_at"), "evidence_items", ["created_at"], unique=False
    )
    op.create_index(
        op.f("ix_evidence_items_data_origin"), "evidence_items", ["data_origin"], unique=False
    )
    op.create_index(
        op.f("ix_evidence_items_event_id"), "evidence_items", ["event_id"], unique=False
    )
    op.create_index(
        "ix_evidence_items_event_source_type",
        "evidence_items",
        ["event_id", "source_type"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_items_evidence_role"),
        "evidence_items",
        ["evidence_role"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_items_incident_id"), "evidence_items", ["incident_id"], unique=False
    )
    op.create_index(
        "ix_evidence_items_incident_source_type",
        "evidence_items",
        ["incident_id", "source_type"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_items_raw_payload_id"),
        "evidence_items",
        ["raw_payload_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_items_source_ref"), "evidence_items", ["source_ref"], unique=False
    )
    op.create_index(
        op.f("ix_evidence_items_source_type"), "evidence_items", ["source_type"], unique=False
    )

    op.create_table(
        "evidence_claims",
        sa.Column("claim_id", sa.String(length=128), nullable=False),
        sa.Column("incident_id", sa.String(length=128), nullable=True),
        sa.Column("event_id", sa.String(length=128), nullable=True),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("verification_status", sa.String(length=32), nullable=False),
        sa.Column("citation_tier", sa.String(length=32), nullable=True),
        sa.Column("validation_reason", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["security_events.event_id"],
            name=op.f("fk_evidence_claims_event_id_security_events"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("claim_id", name=op.f("pk_evidence_claims")),
    )
    op.create_index(
        op.f("ix_evidence_claims_created_at"), "evidence_claims", ["created_at"], unique=False
    )
    op.create_index(
        op.f("ix_evidence_claims_event_id"), "evidence_claims", ["event_id"], unique=False
    )
    op.create_index(
        op.f("ix_evidence_claims_incident_id"),
        "evidence_claims",
        ["incident_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_claims_verification_status"),
        "evidence_claims",
        ["verification_status"],
        unique=False,
    )

    op.create_table(
        "evidence_claim_links",
        sa.Column("link_id", sa.String(length=128), nullable=False),
        sa.Column("evidence_id", sa.String(length=128), nullable=False),
        sa.Column("claim_id", sa.String(length=128), nullable=False),
        sa.Column("citation_tag", sa.String(length=160), nullable=False),
        sa.Column("tier", sa.String(length=32), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["claim_id"],
            ["evidence_claims.claim_id"],
            name=op.f("fk_evidence_claim_links_claim_id_evidence_claims"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_items.evidence_id"],
            name=op.f("fk_evidence_claim_links_evidence_id_evidence_items"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("link_id", name=op.f("pk_evidence_claim_links")),
        sa.UniqueConstraint(
            "evidence_id",
            "claim_id",
            "citation_tag",
            name="uq_evidence_claim_links_triplet",
        ),
    )
    op.create_index(
        op.f("ix_evidence_claim_links_claim_id"),
        "evidence_claim_links",
        ["claim_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_evidence_claim_links_evidence_id"),
        "evidence_claim_links",
        ["evidence_id"],
        unique=False,
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE OR REPLACE FUNCTION prevent_evidence_item_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'evidence_items is immutable; UPDATE and DELETE are forbidden';
            END;
            $$ LANGUAGE plpgsql;
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_evidence_items_immutable
            BEFORE UPDATE OR DELETE ON evidence_items
            FOR EACH ROW EXECUTE FUNCTION prevent_evidence_item_mutation();
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_evidence_items_immutable ON evidence_items;")
        op.execute("DROP FUNCTION IF EXISTS prevent_evidence_item_mutation();")

    op.drop_table("evidence_claim_links")
    op.drop_table("evidence_claims")
    op.drop_table("evidence_items")
