"""Acceptance tests for Wave 2 M4 (PR #15): durable state_delta sessions, sender_verified propagation, and scheduled policy guards."""
import asyncio
import threading
from types import SimpleNamespace as NS

import pytest
from google.adk.sessions import InMemorySessionService

from app import core
from app.agents import specialists
from app.agents.root import root_agent
from app.envelope import Inbound
from app.harness import context as ctxmod
from app.harness import state
from app.tools import memory_tools


def test_build_session_service_gates_agent_engine_id_until_remote_webnav(monkeypatch):
    # 1. Unset AGENT_ENGINE_ID -> InMemorySessionService regardless of webnav flag.
    monkeypatch.delenv("AGENT_ENGINE_ID", raising=False)
    monkeypatch.setattr(core, "_IN_PROCESS_WEBNAV_ACTIVE", True)
    svc = core.build_session_service()
    assert isinstance(svc, InMemorySessionService)

    # 2. Setting AGENT_ENGINE_ID while _IN_PROCESS_WEBNAV_ACTIVE=True fails closed with RuntimeError.
    monkeypatch.setenv("AGENT_ENGINE_ID", "1234567890")
    with pytest.raises(RuntimeError, match="remote browser worker"):
        core.build_session_service()

    # 3. Once M6 lifts _IN_PROCESS_WEBNAV_ACTIVE, missing project OR location fails closed.
    monkeypatch.setattr(core, "_IN_PROCESS_WEBNAV_ACTIVE", False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-1")
    monkeypatch.delenv("GOOGLE_CLOUD_LOCATION", raising=False)
    with pytest.raises(RuntimeError, match="GOOGLE_CLOUD_LOCATION"):
        core.build_session_service()

    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")
    with pytest.raises(RuntimeError, match="GOOGLE_CLOUD_PROJECT"):
        core.build_session_service()

    # 4. With project/location set and _IN_PROCESS_WEBNAV_ACTIVE=False, passes exact kwargs to VertexAiSessionService.
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-1")
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")
    captured: dict = {}

    class _FakeVertexSvc:
        def __init__(self, *, project, location, agent_engine_id):
            captured["project"] = project
            captured["location"] = location
            captured["agent_engine_id"] = agent_engine_id

    monkeypatch.setattr(core, "VertexAiSessionService", _FakeVertexSvc)
    vs = core.build_session_service()
    assert isinstance(vs, _FakeVertexSvc)
    assert captured == {
        "project": "proj-1",
        "location": "us-central1",
        "agent_engine_id": "1234567890",
    }


def test_core_state_delta_persists_sender_verified_builds_once_off_thread_and_reassigns_session_id(monkeypatch):
    svc = InMemorySessionService()
    monkeypatch.setattr(core, "session_service", svc)
    monkeypatch.setattr(state, "log_message", lambda *_a, **_k: None)
    monkeypatch.setattr(state, "log_cost", lambda *_a, **_k: None)

    updated_sessions: list[tuple[str, str]] = []
    monkeypatch.setattr(state, "update_user", lambda uid, **fields: updated_sessions.append((uid, fields["session_id"])))

    user_doc = {
        "user_id": "u1",
        "session_id": "sess_old",
        "consented": True,
        "paused": False,
        "admin_paused": False,
        "profile": {"name": "Ada"},
        "addresses": {"whatsapp": "+16175550100"},
    }
    monkeypatch.setattr(state, "get_user", lambda uid: dict(user_doc) if uid == "u1" else None)

    # Confirm root_agent and all specialists no longer attach redundant before_agent_callback=load_into_state.
    assert root_agent.before_agent_callback is None
    for spec in specialists.ALL:
        assert spec.before_agent_callback is None

    main_tid = threading.get_ident()
    build_calls: list[int] = []

    def fake_build(u):
        build_calls.append(threading.get_ident())
        # Intentionally return conflicting sender_verified=True & user_id="spoof" to verify core pins authoritative turn values.
        return {
            "user_id": "spoof",
            "sender_verified": True,
            "local_time": f"turn-{len(build_calls)}",
            "memories": ["likes aisle"],
            "profile": u.get("profile", {}),
        }

    monkeypatch.setattr(ctxmod, "build", fake_build)

    # Simulate a backend assigning a canonical server session ID on first create_session,
    # while turn 2 runs against an existing session persisted in svc (even across "instances").
    orig_create = svc.create_session
    seen_server_sid = "srv-assigned-01"

    async def server_create_session(*, app_name, user_id, session_id=None, state=None, **kw):
        del session_id
        return await orig_create(app_name=app_name, user_id=user_id, session_id=seen_server_sid, state=state, **kw)

    monkeypatch.setattr(svc, "create_session", server_create_session)

    observed_session_ids: list[str] = []
    observed_run_configs: list[object] = []

    class _FakeRunner:
        async def run_async(self, *, user_id, session_id, new_message, run_config=None):
            del new_message
            observed_session_ids.append(session_id)
            observed_run_configs.append(run_config)
            s = await svc.get_session(app_name=core.APP_NAME, user_id=user_id, session_id=session_id)
            assert s is not None
            yield NS(
                author="coordinator",
                usage_metadata=None,
                get_function_calls=list,
                is_final_response=lambda: True,
                content=NS(parts=[NS(text=f"verified={s.state.get('sender_verified')};local={s.state.get('local_time')}")]),
            )

    monkeypatch.setattr(core, "runner", _FakeRunner())

    # Turn 1 (verified user message): creates session, updates user session_id if reassigned, builds once off-thread.
    out1 = asyncio.run(
        core.handle(Inbound(user_id="u1", channel="whatsapp", channel_address="+16175550100", text="hi", sender_verified=True))
    )
    assert out1[0].text == "verified=True;local=turn-1"
    assert observed_session_ids == [seen_server_sid]
    assert observed_run_configs[0] is not None
    assert observed_run_configs[0].tool_thread_pool_config.max_workers == 8  # type: ignore[attr-defined]
    assert updated_sessions == [("u1", seen_server_sid)]
    user_doc["session_id"] = seen_server_sid

    # Turn 2 (unverified vendor message): appends Event(state_delta=...) to existing session, overriding sender_verified -> False.
    out2 = asyncio.run(
        core.handle(Inbound(user_id="u1", channel="whatsapp", channel_address="+19995550000", text="Quote $99", sender_verified=False))
    )
    assert out2[0].text == "verified=False;local=turn-2"
    persisted = asyncio.run(svc.get_session(app_name=core.APP_NAME, user_id="u1", session_id=seen_server_sid))
    assert persisted is not None
    assert persisted.state["sender_verified"] is False
    assert persisted.state["user_id"] == "u1"
    assert persisted.state["channel"] == "whatsapp"
    assert persisted.state["local_time"] == "turn-2"
    assert len(build_calls) == 2 and all(tid != main_tid for tid in build_calls)


def test_run_scheduled_enforces_kill_switch_consent_and_pause_policies(monkeypatch):
    cfg = {"kill_switch": False}
    user_state: dict = {
        "user_id": "u1",
        "session_id": "s1",
        "consented": True,
        "paused": False,
        "admin_paused": False,
        "addresses": {"web": "u1"},
        "profile": {},
    }
    closed: list[tuple[str, str]] = []
    ran: list[str] = []
    bumped: list[tuple[str, int | None]] = []

    monkeypatch.setattr(state, "config", lambda: dict(cfg))
    monkeypatch.setattr(state, "get_user", lambda uid: dict(user_state) if uid == "u1" else None)
    monkeypatch.setattr(state, "close_task", lambda tid, outcome: closed.append((tid, outcome)))
    monkeypatch.setattr(state, "bump_task", lambda tid, iv: bumped.append((tid, iv)))

    async def fake_run(inb, user, msg):
        del user, msg
        ran.append(inb.text)
        return [core._reply(inb, "done")]

    monkeypatch.setattr(core, "_run", fake_run)
    task = {"id": "t_w1", "user_id": "u1", "kind": "watch", "description": "Check flight", "interval_min": 15}

    # 1. Global kill_switch=True or non-dict config -> fails closed and returns [] without running or bumping.
    cfg["kill_switch"] = True
    assert asyncio.run(core.run_scheduled(task)) == []
    assert ran == [] and bumped == []
    cfg["kill_switch"] = False

    with monkeypatch.context() as mp:
        mp.setattr(state, "config", lambda: None)
        assert asyncio.run(core.run_scheduled(task)) == []
        assert ran == [] and bumped == []

    # 2. Missing user -> closes task as orphaned and returns [].
    assert asyncio.run(core.run_scheduled({**task, "user_id": "u_gone"})) == []
    assert closed == [("t_w1", "orphaned")] and ran == [] and bumped == []

    # 3. consented=False, paused=True, or admin_paused=True -> returns [] without running or bumping.
    for flag, bad_val in (("consented", False), ("paused", True), ("admin_paused", True)):
        prev = user_state[flag]
        user_state[flag] = bad_val
        assert asyncio.run(core.run_scheduled(task)) == []
        assert ran == [] and bumped == []
        user_state[flag] = prev

    # 4. Active consented unpaused user with kill_switch=False -> runs once and bumps task.
    outs = asyncio.run(core.run_scheduled(task))
    assert len(outs) == 1 and outs[0].text == "done"
    assert len(ran) == 1 and bumped == [("t_w1", 15)]


def test_context_load_into_state_short_circuits_and_runs_off_thread(monkeypatch):
    get_calls: list[str] = []
    build_threads: list[int] = []
    main_tid = threading.get_ident()

    monkeypatch.setattr(state, "get_user", lambda uid: (get_calls.append(uid), {"user_id": uid, "profile": {}})[1])
    monkeypatch.setattr(ctxmod, "build", lambda u: (build_threads.append(threading.get_ident()), {"local_time": "Mon", "user_id": u["user_id"]})[1])

    # 1. Already populated local_time or missing user_id -> zero Firestore/build calls.
    already_loaded = NS(state={"user_id": "u1", "local_time": "Sun 12:00"})
    asyncio.run(ctxmod.load_into_state(already_loaded))  # type: ignore[arg-type]
    missing_uid = NS(state={})
    asyncio.run(ctxmod.load_into_state(missing_uid))  # type: ignore[arg-type]
    assert get_calls == [] and build_threads == []

    # 2. Missing local_time -> loads user and builds context off the asyncio thread.
    cold = NS(state={"user_id": "u1"})
    asyncio.run(ctxmod.load_into_state(cold))  # type: ignore[arg-type]
    assert get_calls == ["u1"]
    assert len(build_threads) == 1 and build_threads[0] != main_tid
    assert cold.state["local_time"] == "Mon"


def test_save_profile_validates_timezone_and_empty_fields(monkeypatch):
    profile_updates: list[tuple[str, dict]] = []
    monkeypatch.setattr(state, "update_profile", lambda uid, **fields: profile_updates.append((uid, fields)))

    tc_empty = NS(state={"user_id": "u1", "profile": {"timezone": "America/Chicago"}})
    assert memory_tools.save_profile(tc_empty) == {"saved": []}  # type: ignore[arg-type]
    assert profile_updates == []

    tc_bad = NS(state={"user_id": "u1", "profile": {"timezone": "America/Chicago"}})
    res_bad = memory_tools.save_profile(tc_bad, given_name="Ada", timezone="Mars/Olympus_Mons")  # type: ignore[arg-type]
    assert "Invalid IANA timezone" in res_bad["error"]
    assert profile_updates == []
    assert tc_bad.state["profile"] == {"timezone": "America/Chicago"}

    tc_ws = NS(state={"user_id": "u1", "profile": {}})
    res_ws = memory_tools.save_profile(tc_ws, timezone="   ")  # type: ignore[arg-type]
    assert "Invalid IANA timezone" in res_ws["error"]
    assert profile_updates == []

    tc_ok = NS(state={"user_id": "u1", "profile": {}})
    res_ok = memory_tools.save_profile(tc_ok, timezone="  America/Los_Angeles ")  # type: ignore[arg-type]
    assert res_ok == {"saved": ["timezone"]}
    assert profile_updates == [("u1", {"timezone": "America/Los_Angeles"})]
    assert tc_ok.state["profile"] == {"timezone": "America/Los_Angeles"}


def test_context_build_falls_back_on_invalid_timezone(monkeypatch):
    monkeypatch.setattr(state, "standing_rules", lambda _u: [])
    monkeypatch.setattr(state, "open_tasks", lambda _u: [])
    monkeypatch.setattr(state, "list_memories", lambda _u, _n=30: [])

    bad_user = {"user_id": "u1", "profile": {"timezone": "Not/A_Real_Zone"}}
    bundle = ctxmod.build(bad_user)
    assert bundle["timezone"] == "America/New_York"
    assert bundle["local_time"]

    none_tz_user = {"user_id": "u1", "profile": {"timezone": 12345}}
    bundle2 = ctxmod.build(none_tz_user)
    assert bundle2["timezone"] == "America/New_York"
