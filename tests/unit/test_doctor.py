"""`guardian doctor`: list-valued model settings and tools that are only in tools/bin."""

from __future__ import annotations

import io
import json
import shutil
from types import SimpleNamespace

from guardian import cli, config, env
from guardian.v2 import tools


def test_doctor_lists_fallback_models_and_finds_tools_in_tools_bin(tmp_path, monkeypatch, capsys):
    (tmp_path / "syft.exe").write_bytes(b"")
    monkeypatch.setattr(tools, "BIN", tmp_path)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(env, "gemini_keys", lambda: ["test-key"])
    monkeypatch.setattr(config, "load", lambda: {"agents": {"gemini": {"default": "gemini-a", "fallback": ["gemini-b", "gemini-c"]}}})
    monkeypatch.delenv("GUARDIAN_OFFLINE", raising=False)
    answer = {"models": [{"name": f"models/gemini-{x}", "supportedGenerationMethods": ["generateContent"]} for x in "ab"]}
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: io.BytesIO(json.dumps(answer).encode()))

    assert cli.cmd_doctor(SimpleNamespace()) == 0

    lines = {tuple(x.split()) for x in capsys.readouterr().out.splitlines()}
    assert ("syft", "found") in lines
    assert ("grype", "MISSING") in lines
    assert ("fallback", "gemini-b", "available") in lines
    assert ("fallback", "gemini-c", "NOT", "AVAILABLE") in lines
