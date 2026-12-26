"""Acceptance tests for external repository packaging, CI, ignore rules, and runtime hardening."""
import asyncio
import re
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace as NS

import httpx
import pytest
from google.adk.agents import LlmAgent
from google.adk.agents.run_config import RunConfig, ToolThreadPoolConfig
from google.adk.models import BaseLlm, LlmResponse
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.adk.tools import FunctionTool, ToolContext
from google.genai import types

from app import core
from app.envelope import Inbound
from app.harness import approvals, state
from app.harness import context as ctxmod
from app.tools import memory_tools, places

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_deploy_sh_defaults_inline_dispatch_and_single_core_instance():
    text = (REPO_ROOT / "deploy.sh").read_text(encoding="utf-8")
    assert "ASYNC_DISPATCH_MODE:-inline" in text
    assert 'CORE_MAX_INSTANCES="${CORE_MAX_INSTANCES:-1}"' in text
    assert '--max-instances "$CORE_MAX_INSTANCES"' in text

    proc = subprocess.run(
        ["bash", "-n", "deploy.sh", "deploy_production.sh"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_deploy_production_sh_hardening_and_agent_engine_fail_fast(tmp_path):
    text = (REPO_ROOT / "deploy_production.sh").read_text(encoding="utf-8")
    assert 'CORE_MAX_INSTANCES="${CORE_MAX_INSTANCES:-1}"' in text
    assert '--max-instances "$CORE_MAX_INSTANCES"' in text
    assert "placeholder-places-key" not in text

    bucket_lines = [line for line in text.splitlines() if "gcloud storage buckets create" in line]
    assert bucket_lines and all("|| true" not in line for line in bucket_lines)

    assert re.search(
        r'if\s+\[\s+"\$CORE_ALLOW_UNAUTHENTICATED"\s+=\s+"false"\s+\];\s+then\s+SCHEDULER_AUDIENCE="\$\{CORE_URL%/\}"',
        text,
    )

    proc = subprocess.run(
        ["bash", "deploy_production.sh"],
        cwd=REPO_ROOT,
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "GOOGLE_CLOUD_PROJECT": "demo-project",
            "AGENT_ENGINE_ID": "1234567890",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "AGENT_ENGINE_ID" in proc.stderr


def test_places_placeholder_unconfigured_and_http_errors(monkeypatch):
    def _fail_http(*_args, **_kwargs):
        raise AssertionError("HTTP request should not be issued when Places key is unconfigured")

    monkeypatch.setattr(httpx, "get", _fail_http)
    monkeypatch.setattr(httpx, "post", _fail_http)

    for raw_key in ("", "   ", "placeholder-places-key"):
        monkeypatch.setenv("GOOGLE_PLACES_API_KEY", raw_key)
        monkeypatch.setattr(places, "PLACES_KEY", raw_key)
        nearby = places.search_nearby("dentist", 42.3, -71.1)
        travel = places.travel_time("Boston, MA", "Cambridge, MA")
        assert "error" in nearby and "not configured" in nearby["error"]
        assert "error" in travel and "not configured" in travel["error"]

    monkeypatch.setenv("GOOGLE_PLACES_API_KEY", "live-places-test-key")
    monkeypatch.setattr(places, "PLACES_KEY", "live-places-test-key")

    req_get = httpx.Request("GET", "https://geocoding-api.open-meteo.com/v1/search")
    resp_get = httpx.Response(503, request=req_get)

    def _get_status_err(*_args, **_kwargs):
        raise httpx.HTTPStatusError("upstream 503", request=req_get, response=resp_get)

    req_post = httpx.Request("POST", "https://places.googleapis.com/v1/places:searchText")
    resp_post = httpx.Response(502, request=req_post)

    def _post_status_err(*_args, **_kwargs):
        raise httpx.HTTPStatusError("upstream 502", request=req_post, response=resp_post)

    monkeypatch.setattr(httpx, "get", _get_status_err)
    monkeypatch.setattr(httpx, "post", _post_status_err)
    assert places.geocode("Boston") == {"error": "Geocoding service returned HTTP 503"}
    assert places.search_nearby("dentist", 42.3, -71.1) == {"error": "Places service returned HTTP 502"}
    assert places.travel_time("A", "B") == {"error": "Routes service returned HTTP 502"}

    def _req_err(*_args, **_kwargs):
        raise httpx.ConnectError("connection reset", request=req_post)

    monkeypatch.setattr(httpx, "get", _req_err)
    monkeypatch.setattr(httpx, "post", _req_err)
    assert "error" in places.geocode("Boston")
    assert "error" in places.search_nearby("dentist", 42.3, -71.1)
    assert "error" in places.travel_time("A", "B")


def test_save_profile_timezone_validation_and_noop(monkeypatch):
    updates: list[tuple[str, dict]] = []
    monkeypatch.setattr(state, "update_profile", lambda uid, **fields: updates.append((uid, fields)))

    tc = NS(state={"user_id": "u1", "profile": {"timezone": "America/New_York"}})

    for bad_tz in ("PST", "Invalid/Zone", "   "):
        res = memory_tools.save_profile(tc, timezone=bad_tz)  # type: ignore[arg-type]
        assert "error" in res
        assert updates == []
        assert tc.state["profile"] == {"timezone": "America/New_York"}

    noop = memory_tools.save_profile(tc)  # type: ignore[arg-type]
    assert noop == {"saved": []}
    assert updates == []

    ok = memory_tools.save_profile(tc, timezone=" America/Chicago ")  # type: ignore[arg-type]
    assert ok == {"saved": ["timezone"]}
    assert updates == [("u1", {"timezone": "America/Chicago"})]
    assert tc.state["profile"]["timezone"] == "America/Chicago"


def test_context_build_falls_back_to_new_york_on_invalid_timezone(monkeypatch):
    monkeypatch.setattr(state, "standing_rules", lambda _u: [])
    monkeypatch.setattr(state, "open_tasks", lambda _u: [])
    monkeypatch.setattr(state, "list_memories", lambda _u, _n=30: [])

    for bad_tz in ("PST", 123, ["America/Chicago"], "Invalid/Zone"):
        bundle = ctxmod.build({"user_id": "u1", "profile": {"timezone": bad_tz}})
        assert bundle["timezone"] == "America/New_York"
        assert isinstance(bundle["local_time"], str) and bundle["local_time"]


def test_core_media_hosts_session_error_and_run_config_thread_pool(monkeypatch):
    assert "mms.twiliocdn.com" in core.DEFAULT_ALLOWED_MEDIA_HOSTS

    monkeypatch.setenv("AGENT_ENGINE_ID", "1234567890")
    monkeypatch.setattr(core, "_IN_PROCESS_WEBNAV_ACTIVE", True)
    with pytest.raises(RuntimeError) as exc:
        core.build_session_service()
    msg = str(exc.value)
    assert ("Wave " + "3") not in msg
    assert ("M" + "6") not in msg

    captured_run_configs: list[RunConfig | None] = []
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(state, "get_user", lambda uid: {
        "user_id": uid,
        "session_id": "s1",
        "consented": True,
        "paused": False,
        "admin_paused": False,
        "profile": {},
        "addresses": {"web": uid},
    })
    monkeypatch.setattr(state, "standing_rules", lambda _u: [])
    monkeypatch.setattr(state, "open_tasks", lambda _u: [])
    monkeypatch.setattr(state, "list_memories", lambda _u, _n=30: [])
    monkeypatch.setattr(state, "log_message", lambda *_a: None)
    monkeypatch.setattr(state, "log_cost", lambda *_a, **_k: None)

    observed_tool_contexts: list[tuple[str, int, approvals.TurnTracker | None]] = []
    main_tid = threading.get_ident()

    def _check_confirmation(tool_context: ToolContext, **_args) -> bool:
        del tool_context
        observed_tool_contexts.append(("confirm", threading.get_ident(), approvals.get_turn_tracker()))
        return False

    def sync_probe(value: str, tool_context: ToolContext) -> dict:
        del tool_context
        observed_tool_contexts.append(("exec", threading.get_ident(), approvals.get_turn_tracker()))
        approvals.mark_side_effect_started()
        return {"echo": value}

    probe_tool = FunctionTool(sync_probe, require_confirmation=_check_confirmation)

    class _ProbeLlm(BaseLlm):
        async def generate_content_async(self, llm_request, stream=False):
            del stream
            has_resp = any(
                p.function_response and p.function_response.name == "sync_probe"
                for c in llm_request.contents
                for p in (c.parts or [])
            )
            if has_resp:
                yield LlmResponse(content=types.Content(role="model", parts=[types.Part(text="done")]))
            else:
                yield LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[types.Part(function_call=types.FunctionCall(name="sync_probe", args={"value": "ok"}))],
                    )
                )

    probe_agent = LlmAgent(name="probe", model=_ProbeLlm(model="mock"), tools=[probe_tool])
    real_runner = Runner(agent=probe_agent, app_name=core.APP_NAME, session_service=svc)

    class _SpyRunner:
        async def run_async(self, *, user_id, session_id, new_message, run_config=None):
            captured_run_configs.append(run_config)
            async for ev in real_runner.run_async(
                user_id=user_id,
                session_id=session_id,
                new_message=new_message,
                run_config=run_config,
            ):
                yield ev

    monkeypatch.setattr(core, "runner", _SpyRunner())

    seen_tracker: list[approvals.TurnTracker | None] = []
    orig_scope = approvals.turn_tracker_scope

    def _capture_scope():
        cm = orig_scope()

        class _Wrapped:
            def __enter__(self):
                t = cm.__enter__()
                seen_tracker.append(t)
                return t

            def __exit__(self, *args):
                return cm.__exit__(*args)

        return _Wrapped()

    monkeypatch.setattr(approvals, "turn_tracker_scope", _capture_scope)

    outs = asyncio.run(
        core.handle(Inbound(user_id="u1", channel="web", channel_address="u1", text="run probe", sender_verified=True))
    )
    assert outs and outs[0].text == "done"
    assert len(captured_run_configs) == 1
    rc = captured_run_configs[0]
    assert isinstance(rc, RunConfig)
    assert isinstance(rc.tool_thread_pool_config, ToolThreadPoolConfig)
    assert rc.tool_thread_pool_config.max_workers >= 1

    assert len(seen_tracker) == 1 and seen_tracker[0] is not None
    expected_tracker = seen_tracker[0]
    assert expected_tracker.started.is_set()
    assert expected_tracker.turn_completed.is_set()
    phases = [phase for phase, _tid, _trk in observed_tool_contexts]
    assert "confirm" in phases and phases[-1] == "exec"
    for _phase, tid, trk in observed_tool_contexts:
        assert tid != main_tid
        assert trk is expected_tracker


def test_repo_oss_packaging_ignores_and_clean_app_tree():
    required_files = [
        ".dockerignore",
        ".gcloudignore",
        "LICENSE",
        "SECURITY.md",
        ".github/workflows/ci.yml",
        "requirements-dev.txt",
        ".env.example",
    ]
    for rel in required_files:
        assert (REPO_ROOT / rel).is_file(), f"Missing {rel}"

    for ignore_name in (".dockerignore", ".gcloudignore"):
        lines = [
            line.strip()
            for line in (REPO_ROOT / ignore_name).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        assert ".env" in lines
        assert ".env.*" in lines
        assert "!.env.example" in lines
        for keep in ("app/", "worker/", "requirements.txt", "Dockerfile", "worker/Dockerfile", "firestore.indexes.json"):
            assert keep not in lines

    req_lines = [
        line.strip().lower()
        for line in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert not any(line.startswith("pytest") for line in req_lines)
    dev_lines = [
        line.strip().lower()
        for line in (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "-r requirements.txt" in dev_lines
    assert any(line.startswith("pytest==") for line in dev_lines)

    ci_text = (REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "contents: read" in ci_text
    assert "pytest -q" in ci_text
    assert "ruff check" in ci_text
    assert "mypy " in ci_text
    assert "bash -n deploy.sh deploy_production.sh" in ci_text

    forbidden = ("I" + "nstinct", "Wave " + "3 M6", "Wave " + "3")
    for py_file in sorted((REPO_ROOT / "app").rglob("*.py")):
        content = py_file.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in content, f"Forbidden internal token {token!r} in {py_file}"
