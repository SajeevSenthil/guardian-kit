"""Guardian's agents on Google ADK (Agent Development Kit).

Every agent run is an ADK workflow:
  with tools:    SequentialAgent( investigator LlmAgent + read-only FunctionTools -> reporter LlmAgent, JSON schema )
  without tools: one LlmAgent with a JSON schema

What code (not the model) controls:
- the tool list: an agent can call only the functions passed in; each result is redacted and minted as evidence T<n>;
- the model: `FallbackGemini` moves to the next key or model when one is overloaded, rate limited or slow;
- limits: LLM calls per run, seconds per call, one wall-clock deadline per stage;
- failure: any problem gives status "skipped" plus the reason, and the caller uses its rule-based result.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel, ValidationError

from ..config import load as load_cfg
from ..env import gemini_keys
from ..evidence import EvidenceIndex, redact

KIT = Path(__file__).resolve().parents[2]
CACHE = KIT / ".cache" / "adk"
MAX_TOOL_RESULT = 6000
MAX_TOOL_CALLS = 6
_COOL: dict[tuple[str, int], float] = {}   # (model, key index) -> time before which it is not tried again
_NEXT = {"key": 0}
_LOCK = threading.Lock()


class AgentUnavailable(RuntimeError):
    pass


def available() -> tuple[bool, str]:
    try:
        import google.adk  # noqa: F401
    except ImportError:
        return False, "google-adk is not installed (pip install -r requirements.txt)"
    if not gemini_keys():
        return False, "no Gemini key configured (GEMINI_API_KEY_1.. in .env)"
    return True, ""


def models_for(role: str) -> list[str]:
    g = load_cfg().get("agents", {}).get("gemini", {})
    first = g.get(role) or g.get("default") or "gemini-3.7-flash"
    return list(dict.fromkeys([first, *(g.get("fallback") or [])]))


def _cooldown(err: Exception) -> float:
    s = str(err)
    if "404" in s or "401" in s or "403" in s or "API_KEY_INVALID" in s:
        return 3600
    if "429" in s:
        m = re.search(r"retry(?:Delay)?\D{0,12}(\d+)", s)
        return 3600 if re.search(r"PerDay|per day", s) else min(int(m.group(1)) + 1 if m else 30, 90)
    return 45


def make_model(role: str, deadline: float | None, on_note: Callable[[str], None], used: dict):
    """An ADK BaseLlm that tries (model, key) pairs in order and remembers which ones are cooling down."""
    from google.adk.models import BaseLlm, Gemini

    call_timeout = float(load_cfg().get("agents", {}).get("call_timeout_s", 45))

    class FallbackGemini(BaseLlm):
        async def generate_content_async(self, llm_request, stream: bool = False):
            keys, last = gemini_keys(), "no model could be reached"
            for round_ in range(3):
                for model in models_for(role):
                    with _LOCK:
                        start = _NEXT["key"]
                        _NEXT["key"] += 1
                    for j in range(len(keys)):
                        k = (start + j) % len(keys)
                        if _COOL.get((model, k), 0) > time.monotonic():
                            continue
                        left = None if deadline is None else deadline - time.monotonic()
                        if left is not None and left < 3:
                            raise AgentUnavailable("stage time budget used up")
                        llm_request.model = model
                        inner = Gemini(model=model, client_kwargs={"api_key": keys[k]})

                        async def collect(inner=inner):
                            return [r async for r in inner.generate_content_async(llm_request, stream=False)]
                        try:
                            res = await asyncio.wait_for(collect(), call_timeout if left is None else min(call_timeout, left))
                        except Exception as e:  # noqa: BLE001 - quota, overload, timeout: try the next pair
                            _COOL[(model, k)] = time.monotonic() + _cooldown(e)
                            code = re.search(r"\b(4\d\d|5\d\d)\b", str(e))
                            last = f"{model}: {'HTTP ' + code.group(1) if code else type(e).__name__}"
                            on_note(f"{last}; trying the next key or model")
                            if code and code.group(1) in ("401", "403", "429"):
                                continue  # this key is the problem: same model, next key
                            if not isinstance(e, OSError) or isinstance(e, TimeoutError):
                                for n in range(len(keys)):  # overloaded or slow model: it is the same on every key
                                    _COOL[(model, n)] = max(_COOL.get((model, n), 0), time.monotonic() + 45)
                            break
                        used["model"] = model
                        for r in res:
                            used["tokens"] = used.get("tokens", 0) + ((r.usage_metadata.total_token_count or 0) if r.usage_metadata else 0)
                            yield r
                        return
                waits = [t - time.monotonic() for t in _COOL.values() if t > time.monotonic()]
                wait = max(1.0, min(waits, default=1.0))
                if round_ == 2 or wait > 60 or (deadline is not None and time.monotonic() + wait + 5 > deadline):
                    break
                await asyncio.sleep(wait)
            raise AgentUnavailable(f"every Gemini key and model is busy ({last})")

    return FallbackGemini(model=models_for(role)[0])


def _tool(fn: Callable, index: EvidenceIndex, calls: list, emit: Callable):
    """Wrap a read-only function: redact, mint evidence, log. Keeps the signature so ADK can describe it."""
    @functools.wraps(fn)
    def wrapped(**kw):
        if len(calls) >= MAX_TOOL_CALLS:  # ends the loop politely instead of hitting ADK's hard call limit
            return {"error": "tool budget used up: write your notes now from what you have; say unknown where it is not enough"}
        try:
            out = str(fn(**kw))
        except Exception as e:  # noqa: BLE001 - a tool failure is data for the model
            out = json.dumps({"error": f"{type(e).__name__}: {e}"})
        out = redact(out)[:MAX_TOOL_RESULT]
        eid = index.add_tool_output(fn.__name__, kw, out)
        calls.append({"tool": fn.__name__, "args": kw, "evidence_id": eid, "result": out})
        emit("tool", f"{fn.__name__}({', '.join(str(v) for v in kw.values())})", tool=fn.__name__, evidence_id=eid)
        return {"evidence_id": eid, "content": out}
    wrapped.__signature__ = inspect.signature(fn)
    return wrapped


async def _drive(agent, text: str, max_calls: int) -> str:
    from google.adk.agents.run_config import RunConfig
    from google.adk.runners import InMemoryRunner
    from google.genai import types
    runner = InMemoryRunner(agent=agent, app_name="guardian")
    s = await runner.session_service.create_session(app_name="guardian", user_id="guardian")
    final = ""
    async for ev in runner.run_async(user_id="guardian", session_id=s.id, run_config=RunConfig(max_llm_calls=max_calls),
                                     new_message=types.Content(role="user", parts=[types.Part(text=text)])):
        if getattr(ev, "error_message", None):
            raise AgentUnavailable(str(ev.error_message)[:200])
        if ev.content and ev.content.parts and ev.is_final_response():
            final = "".join(p.text or "" for p in ev.content.parts if not getattr(p, "thought", False)) or final
    return final


def run(*, role: str, instruction: str, payload: str, schema: type[BaseModel], tools: list[Callable] = (),
        index: EvidenceIndex | None = None, deadline: float | None = None, max_calls: int = 14,
        emit: Callable | None = None, cache: bool = True, runner: Callable | None = None) -> dict:
    """Run one agent. Returns {status: ok|skipped, result, reason, model, tokens, seconds, tool_calls}.
    `emit(kind, text, **fields)` streams progress to the UI. `runner` replaces the model call in tests."""
    emit = emit or (lambda *a, **k: None)
    index = index or EvidenceIndex()
    payload, t0 = redact(payload), time.monotonic()
    if runner is None:
        ok, why = available()
        if not ok:
            emit("skipped", why)
            return {"status": "skipped", "result": None, "reason": why, "model": None, "tokens": 0, "seconds": 0, "tool_calls": []}
    ck = hashlib.sha256(json.dumps([role, instruction, payload, schema.model_json_schema(), [t.__name__ for t in tools]],
                                   sort_keys=True).encode()).hexdigest()[:28]
    cpath = CACHE / f"{role}-{ck}.json"
    if cache and runner is None and cpath.exists():
        rec = json.loads(cpath.read_text(encoding="utf-8"))
        ids = {t["evidence_id"]: index.add_tool_output(t["tool"], t["args"], t["result"]) for t in rec["tool_calls"]}
        rec = json.loads(re.sub(r'"(T\d+)"', lambda m: f'"{ids.get(m.group(1), m.group(1))}"', json.dumps(rec)))
        emit("done", "answer reused from the local cache", model=rec["model"])
        return {**rec, "cached": True}

    calls, used = [], {}
    emit("start", "started")

    def build_and_run(extra: str) -> str:
        if runner is not None:
            return runner(payload + extra)
        from google.adk.agents import LlmAgent, SequentialAgent
        from google.genai import types
        llm = make_model(role, deadline, lambda s: emit("note", s), used)
        conf = types.GenerateContentConfig(temperature=0, max_output_tokens=8192)
        if not tools:
            agent = LlmAgent(name=role, model=llm, instruction=lambda ctx: instruction, output_schema=schema, generate_content_config=conf)
        else:
            investigate = LlmAgent(
                name=f"{role}_investigator", model=llm, tools=[_tool(t, index, calls, emit) for t in tools], generate_content_config=conf,
                instruction=lambda ctx: instruction + "\n\nInvestigate with the tools (at most 5 calls), then write short notes that cite "
                                                      "evidence ids such as T3 and copy the exact text you rely on.")
            report = LlmAgent(
                name=f"{role}_reporter", model=llm, output_schema=schema, generate_content_config=conf,
                instruction=lambda ctx: instruction + "\n\nThe investigation above is finished. Return the JSON answer. Cite only evidence ids "
                                                      "that appear above; copy quotes character for character from tool content.")
            agent = SequentialAgent(name=role, sub_agents=[investigate, report])
        return asyncio.run(_drive(agent, payload + extra, max_calls))

    err, extra = "no answer", ""
    for _ in range(2):
        try:
            text = build_and_run(extra)
            m = re.search(r"\{[\s\S]*\}", text or "")
            result = schema.model_validate_json(m.group(0) if m else "").model_dump()
        except ValidationError as e:
            err = "the answer did not match the required JSON schema"
            extra = f"\n\nYour previous answer was not valid: {str(e)[:400]}. Return only valid JSON."
            continue
        except Exception as e:  # noqa: BLE001 - ADK wraps errors; every failure becomes "skipped"
            err = redact(str(e) or type(e).__name__)[:240]
            break
        rec = {"status": "ok", "result": result, "reason": None, "model": used.get("model"), "tokens": used.get("tokens", 0),
               "seconds": round(time.monotonic() - t0, 1), "tool_calls": calls}
        if runner is None:
            CACHE.mkdir(parents=True, exist_ok=True)
            cpath.write_text(json.dumps(rec, default=str), encoding="utf-8")
        emit("done", f"finished in {rec['seconds']}s", model=rec["model"], tokens=rec["tokens"])
        return rec
    emit("skipped", err)
    return {"status": "skipped", "result": None, "reason": err, "model": used.get("model"), "tokens": used.get("tokens", 0),
            "seconds": round(time.monotonic() - t0, 1), "tool_calls": calls}
