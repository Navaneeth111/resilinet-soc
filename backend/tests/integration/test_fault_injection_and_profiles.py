"""Integration tests for M6B deterministic fault injection and optional live/AI profiles."""

import builtins
import importlib
import sys
import types
from pathlib import Path
from typing import Any

import httpx
import pytest

from resilinet_soc.core.config import DatabaseSettings, OllamaSettings, Settings
from resilinet_soc.evaluation import (
    FaultInjectionSuite,
    run_live_ollama_profile,
    run_native_langgraph_profile,
)
from resilinet_soc.infrastructure.database import Base, create_db_engine, create_session_factory


@pytest.mark.integration
async def test_fault_injection_suite_all_scenarios_preserve_safety_and_audit(
    tmp_path: Path,
) -> None:
    report = await FaultInjectionSuite().run_all(tmp_path / "fi")
    assert report.scenarios_tested == 13
    assert report.scenarios_passed == 13
    assert report.pass_rate.display_value == "1.0000"
    for sc in report.scenarios:
        assert sc.passed is True
        assert sc.unauthorized_containment_occurred is False
        assert sc.unvalidated_report_persisted is False
        assert sc.audit_integrity_valid is True


@pytest.mark.integration
async def test_optional_langgraph_and_ollama_profiles_handle_absence_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "profiles.db"
    settings = Settings(
        database=DatabaseSettings(url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        ollama=OllamaSettings(enabled=False),
    )
    engine = create_db_engine(settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sf = create_session_factory(engine)
    try:
        # Simulate missing langgraph package -> NOT EXECUTED
        real_import = builtins.__import__

        def _missing_lg(name: str, *args: Any, **kwargs: Any) -> Any:
            if name.startswith("langgraph"):
                raise ImportError("No module named 'langgraph'")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", _missing_lg)
        lg_missing = await run_native_langgraph_profile(sf, settings)
        assert lg_missing.status == "NOT EXECUTED"

        # Restore & inject minimal executable fake StateGraph confirming adapter parity check
        monkeypatch.setattr(builtins, "__import__", real_import)

        class _FakeCompiledGraph:
            def __init__(self, spec: dict[str, Any]) -> None:
                self._spec = spec

            async def ainvoke(self, initial: dict[str, Any]) -> dict[str, Any]:
                curr = self._spec["entry"]
                state_dict = dict(initial)
                end = "__END__"
                while curr and curr != end:
                    fn = self._spec["nodes"][curr]
                    state_dict = await fn(state_dict)
                    if curr in self._spec["cond_edges"]:
                        router, mapping = self._spec["cond_edges"][curr]
                        curr = mapping[router(state_dict)]
                    else:
                        curr = self._spec["edges"].get(curr, end)
                return state_dict

        class _ExecStateGraph:
            def __init__(self, _schema: Any) -> None:
                self.spec: dict[str, Any] = {
                    "nodes": {},
                    "edges": {},
                    "cond_edges": {},
                    "entry": None,
                }

            def add_node(self, name: str, fn: Any) -> None:
                self.spec["nodes"][name] = fn

            def set_entry_point(self, name: str) -> None:
                self.spec["entry"] = name

            def add_edge(self, src: str, dst: str) -> None:
                self.spec["edges"][src] = dst

            def add_conditional_edges(
                self, src: str, router: Any, mapping: dict[str, str]
            ) -> None:
                self.spec["cond_edges"][src] = (router, mapping)

            def compile(self) -> Any:
                return _FakeCompiledGraph(self.spec)

        fake_lg = types.ModuleType("langgraph")
        fake_lg_graph = types.ModuleType("langgraph.graph")
        fake_lg_graph.StateGraph = _ExecStateGraph  # type: ignore[attr-defined]
        fake_lg_graph.END = "__END__"  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "langgraph", fake_lg)
        monkeypatch.setitem(sys.modules, "langgraph.graph", fake_lg_graph)

        lg_ok = await run_native_langgraph_profile(sf, settings)
        assert lg_ok.status == "EXECUTED_PASSED"
        assert lg_ok.checks_passed == 2

        # Live Ollama disabled -> NOT EXECUTED
        ol_disabled = await run_live_ollama_profile(settings)
        assert ol_disabled.status == "NOT EXECUTED"

        # Live Ollama enabled but unreachable -> NOT EXECUTED (never fails CI or spoofs pass)
        settings_enabled = Settings(
            database=settings.database,
            ollama=OllamaSettings(enabled=True, base_url="http://127.0.0.1:19999"),
        )
        ol_unavail = await run_live_ollama_profile(settings_enabled)
        assert ol_unavail.status == "NOT EXECUTED"

        # Live Ollama enabled & mock HTTP missing model -> NOT EXECUTED
        async def _mock_get(self_client: Any, url: str, **kwargs: Any) -> httpx.Response:
            return httpx.Response(200, json={"models": [{"name": "other:latest"}]})

        monkeypatch.setattr(httpx.AsyncClient, "get", _mock_get)
        ol_no_model = await run_live_ollama_profile(settings_enabled)
        assert ol_no_model.status == "NOT EXECUTED"
        _ = importlib  # verify standard importlib unused warning absent
    finally:
        await engine.dispose()
