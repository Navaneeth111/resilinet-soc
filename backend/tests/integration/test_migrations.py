"""Integration tests for Alembic migration upgrade and downgrade lifecycle."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

MILESTONE_2_TABLES = {
    "event_sources",
    "raw_event_payloads",
    "security_events",
    "ingestion_records",
    "processing_errors",
    "audit_chain_head",
    "audit_records",
}

MILESTONE_3_TABLES = {
    "evidence_items",
    "evidence_claims",
    "evidence_claim_links",
}

MILESTONE_5A_TABLES = {
    "containment_policy_decisions",
    "containment_action_requests",
    "containment_approval_decisions",
    "containment_executions",
    "response_verifications",
}

MILESTONE_6A_TABLES = {
    "incidents",
    "incident_events",
    "incident_evidence_refs",
    "incident_workflow_history",
    "incident_reports",
}

MILESTONE_7B_TABLES = {
    "auth_users",
    "auth_sessions",
}

ALL_EXPECTED_TABLES = (
    MILESTONE_2_TABLES
    | MILESTONE_3_TABLES
    | MILESTONE_5A_TABLES
    | MILESTONE_6A_TABLES
    | MILESTONE_7B_TABLES
)


@pytest.mark.integration
def test_alembic_upgrade_head_and_downgrade_base(tmp_path: Path) -> None:
    db_path = tmp_path / "alembic_verify.db"
    async_url = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    sync_url = f"sqlite:///{db_path.as_posix()}"

    repo_root = Path(__file__).resolve().parents[2]
    alembic_cfg = Config(str(repo_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(repo_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", async_url)

    command.upgrade(alembic_cfg, "head")

    sync_engine = create_engine(sync_url)
    try:
        tables_after_upgrade = set(inspect(sync_engine).get_table_names())
        assert ALL_EXPECTED_TABLES.issubset(tables_after_upgrade)
    finally:
        sync_engine.dispose()

    # Stepwise downgrade from 0005 -> 0004 preserves Milestone 2, 3, 5A, and 6A tables
    command.downgrade(alembic_cfg, "0004_incidents_reports")
    sync_engine = create_engine(sync_url)
    try:
        tables_at_m6a = set(inspect(sync_engine).get_table_names())
        assert (
            MILESTONE_2_TABLES
            | MILESTONE_3_TABLES
            | MILESTONE_5A_TABLES
            | MILESTONE_6A_TABLES
        ).issubset(tables_at_m6a)
        assert MILESTONE_7B_TABLES.isdisjoint(tables_at_m6a)
    finally:
        sync_engine.dispose()

    # Stepwise downgrade from 0004 -> 0003 preserves Milestone 2, 3, and 5A tables
    command.downgrade(alembic_cfg, "0003_containment_verification")
    sync_engine = create_engine(sync_url)
    try:
        tables_at_m5a = set(inspect(sync_engine).get_table_names())
        assert (
            MILESTONE_2_TABLES | MILESTONE_3_TABLES | MILESTONE_5A_TABLES
        ).issubset(tables_at_m5a)
        assert MILESTONE_6A_TABLES.isdisjoint(tables_at_m5a)
    finally:
        sync_engine.dispose()

    # Stepwise downgrade from 0003 -> 0002 preserves Milestone 2 & 3 tables
    command.downgrade(alembic_cfg, "0002_evidence_map")
    sync_engine = create_engine(sync_url)
    try:
        tables_at_m3 = set(inspect(sync_engine).get_table_names())
        assert (MILESTONE_2_TABLES | MILESTONE_3_TABLES).issubset(tables_at_m3)
        assert MILESTONE_5A_TABLES.isdisjoint(tables_at_m3)
    finally:
        sync_engine.dispose()

    # Stepwise downgrade from 0002 -> 0001 preserves Milestone 2 tables
    command.downgrade(alembic_cfg, "0001_initial_milestone2")
    sync_engine = create_engine(sync_url)
    try:
        tables_at_m2 = set(inspect(sync_engine).get_table_names())
        assert MILESTONE_2_TABLES.issubset(tables_at_m2)
        assert MILESTONE_3_TABLES.isdisjoint(tables_at_m2)
    finally:
        sync_engine.dispose()

    command.downgrade(alembic_cfg, "base")

    sync_engine = create_engine(sync_url)
    try:
        tables_after_downgrade = set(inspect(sync_engine).get_table_names())
        assert ALL_EXPECTED_TABLES.isdisjoint(tables_after_downgrade)
    finally:
        sync_engine.dispose()

    # Re-apply upgrade to ensure repeatability
    command.upgrade(alembic_cfg, "head")
    sync_engine = create_engine(sync_url)
    try:
        tables_after_reupgrade = set(inspect(sync_engine).get_table_names())
        assert ALL_EXPECTED_TABLES.issubset(tables_after_reupgrade)
    finally:
        sync_engine.dispose()
