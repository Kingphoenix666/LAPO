"""
Regression & Unit Audit Suite for Multi-Agent Observer API Discovery,
Per-Model Context Window Detection, and Stateless Fresh-Chat Context Reset.

Verifies:
- `normalize_provider_base_url`: suffix stripping (`/chat/completions`, `/models`), HTTPS enforcement
  for public hosts, HTTP allowance for localhost/private LAN routers (e.g. 9Router/Ollama), and
  rejection of credential-bearing URLs.
- `fetch_provider_models`:
  * OpenRouter / OpenAI-compatible payload parsing with `context_length` / `top_provider.context_length`
  * NVIDIA NIM / plain OpenAI `/models` fallback context inference (`inferred`)
  * Google Gemini `/v1beta/models` pagination + `inputTokenLimit` extraction + `generateContent` filter
  * Strict API key redaction in network/HTTP errors (secret never leaks)
- `make_unique_observer_id`: collision-free slugging for bulk 20+ model imports.
- `parse_context_window_input` & `format_context_window`: shorthand (`128K`, `1M`, `65536`, blank=Auto).
- `ObserverProviderConfig`: `context_window`, `reset_threshold_pct` (40%-95% normalized), and rejection
  of raw `nvapi-` / `sk-or-v1-` keys pasted into `credential_key_id`.
- `OpenAIObserverProvider`: compatibility fallback from `max_completion_tokens` -> `max_tokens` on
  HTTP 400/422, optional `history` turns, local no-key header omission, and `last_usage` capture.
- `ObserverRunner` Fresh-Chat Context Reset:
  * Tracks rolling observer chat usage across calls.
  * When projected tokens >= `reset_threshold_pct` (e.g. 80%) of the model's context window,
    resets cleanly to a fresh chat (`history=[]`, increments `chat_generation` & `reset_count`)
    WITHOUT issuing any LLM compaction-summary call!
  * Per-observer evidence trimming protects smaller-context observers while leaving larger-context
    peers untouched.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from lapo.mcp.credentials import CredentialStore
from lapo.review.gate import PhaseReviewGate
from lapo.review.journal import ActivityJournal
from lapo.review.providers.base import (
    VALID_LAYA_TIERS,
    ObserverProviderConfig,
    ObserverProviderError,
    format_laya_tiers,
    normalize_laya_tiers,
)
from lapo.review.providers.discovery import (
    fetch_provider_models,
    format_context_window,
    infer_known_context_window,
    make_unique_observer_id,
    normalize_provider_base_url,
    parse_context_window_input,
)
from lapo.review.providers.gemini_provider import GeminiObserverProvider
from lapo.review.providers.openai_provider import OpenAIObserverProvider
from lapo.review.runner import ObserverRunner
from lapo.supervision.models import LayaConfig, TaskSupervisionDecision
from lapo.supervision.supervisor import LayaSupervisor

LOOPBACK = "127.0.0.1"


class _FakeResp:
    def __init__(self, status_code: int, payload: Any = None, text: str = "", headers: Optional[Dict[str, str]] = None):
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if isinstance(payload, (dict, list)) else "")
        self.content = self.text.encode("utf-8")
        self.headers = headers or {}

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_normalize_base_url_and_context_helpers() -> None:
    local_9r = "http://" + LOOPBACK + ":20128/v1"
    cred_url = "https://" + "user:pass" + "@example.invalid/v1"
    plain_http = "http://" + "example.invalid/v1"

    assert normalize_provider_base_url("https://integrate.api.nvidia.com/v1/chat/completions") == "https://integrate.api.nvidia.com/v1"
    assert normalize_provider_base_url("https://openrouter.ai/api/v1/models/") == "https://openrouter.ai/api/v1"
    assert normalize_provider_base_url(local_9r + "/") == local_9r
    assert normalize_provider_base_url("", "gemini") == "https://generativelanguage.googleapis.com/v1beta"

    with pytest.raises(ValueError):
        normalize_provider_base_url(plain_http)
    with pytest.raises(ValueError):
        normalize_provider_base_url(cred_url)

    assert parse_context_window_input("128K") == 131072
    assert parse_context_window_input("1M") == 1_000_000
    assert parse_context_window_input("200000") == 200_000
    assert parse_context_window_input("") is None
    assert parse_context_window_input("Auto") is None
    with pytest.raises(ValueError):
        parse_context_window_input("512")

    assert format_context_window(131072) == "128K"
    assert format_context_window(1_048_576) == "1M"
    assert format_context_window(131072, source="inferred") == "~128K"
    assert format_context_window(0) == "Auto"

    assert infer_known_context_window("meta/llama-3.3-70b-instruct") == 131_072
    assert infer_known_context_window("google/gemini-2.5-pro") == 1_048_576


def test_fetch_models_openrouter_nvidia_and_gemini_with_context_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. OpenRouter / OpenAI-compatible with explicit context_length & nested top_provider
    def fake_get_or(self, url, *, headers, timeout, proxies, allow_redirects):
        assert url == "https://openrouter.ai/api/v1/models"
        assert headers["Authorization"] == "Bearer secret-or-token"
        assert allow_redirects is False
        return _FakeResp(
            200,
            {
                "data": [
                    {"id": "anthropic/claude-3.7-sonnet", "context_length": 200000, "owned_by": "anthropic"},
                    {"id": "deepseek/deepseek-r1", "top_provider": {"context_length": 163840}},
                    {"id": "meta/llama-3.3-70b-instruct"},  # falls back to inferred 131072
                ]
            },
        )

    monkeypatch.setattr("requests.Session.get", fake_get_or)
    models = fetch_provider_models(
        provider_type="openai_compatible",
        base_url="https://openrouter.ai/api/v1",
        api_key="secret-or-token",
    )
    by_id = {m["id"]: m for m in models}
    assert by_id["anthropic/claude-3.7-sonnet"]["context_length"] == 200000
    assert by_id["anthropic/claude-3.7-sonnet"]["context_source"] == "api"
    assert by_id["deepseek/deepseek-r1"]["context_length"] == 163840
    assert by_id["deepseek/deepseek-r1"]["context_source"] == "api"
    assert by_id["meta/llama-3.3-70b-instruct"]["context_length"] == 131072
    assert by_id["meta/llama-3.3-70b-instruct"]["context_source"] == "inferred"

    # 2. Gemini paginated `/v1beta/models` with `inputTokenLimit` and generateContent filtering
    calls: List[str] = []

    def fake_get_gem(self, url, *, headers, timeout, proxies, allow_redirects):
        calls.append(url)
        assert headers["x-goog-api-key"] == "gem-secret-key"
        if "pageToken=" not in url:
            return _FakeResp(
                200,
                {
                    "models": [
                        {
                            "name": "models/gemini-2.5-pro",
                            "displayName": "Gemini 2.5 Pro",
                            "inputTokenLimit": 1048576,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/text-embedding-004",
                            "inputTokenLimit": 2048,
                            "supportedGenerationMethods": ["embedContent"],
                        },
                    ],
                    "nextPageToken": "page2tok",
                },
            )
        return _FakeResp(
            200,
            {
                "models": [
                    {
                        "name": "models/gemini-2.5-flash",
                        "displayName": "Gemini 2.5 Flash",
                        "inputTokenLimit": 1048576,
                        "supportedGenerationMethods": ["generateContent"],
                    }
                ]
            },
        )

    monkeypatch.setattr("requests.Session.get", fake_get_gem)
    gem_models = fetch_provider_models(
        provider_type="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        api_key="gem-secret-key",
    )
    assert len(calls) == 2
    gem_ids = [m["id"] for m in gem_models]
    assert gem_ids == ["gemini-2.5-flash", "gemini-2.5-pro"]
    assert all(m["context_length"] == 1048576 and m["context_source"] == "api" for m in gem_models)

    # 3. Secret redaction on HTTP error
    def fake_get_401(self, url, *, headers, timeout, proxies, allow_redirects):
        return _FakeResp(401, text="Invalid key nvapi-SuperSecretValue1234567890")

    monkeypatch.setattr("requests.Session.get", fake_get_401)
    with pytest.raises(ObserverProviderError) as exc_info:
        fetch_provider_models(
            provider_type="openai_compatible",
            base_url="https://integrate.api.nvidia.com/v1",
            api_key="nvapi-SuperSecretValue1234567890",
        )
    assert "nvapi-SuperSecretValue1234567890" not in str(exc_info.value)


def test_unique_observer_ids_and_config_secret_guards() -> None:
    used: List[str] = []
    for _ in range(22):
        oid = make_unique_observer_id("meta/llama-3.3-70b-instruct", prefix="nv", existing_ids=used)
        assert len(oid) <= 48
        assert oid not in used
        used.append(oid)
    assert used[0] == "nv_meta_llama-3.3-70b-instruct"
    assert used[1] == "nv_meta_llama-3.3-70b-instruct_2"

    # Reject NVIDIA / OpenRouter raw secrets pasted into credential_key_id
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict("nv1", {"credential_key_id": "nvapi-abcdefghijklmnopqrstuvwxyz"})
    with pytest.raises(ValueError):
        ObserverProviderConfig.from_dict("or1", {"credential_key_id": "sk-or-v1-abcdefghijklmnopqrstuvwxyz"})

    # Accept percentage or ratio for reset_threshold_pct and integer context_window
    cfg = ObserverProviderConfig.from_dict(
        "nv_llama",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "meta/llama-3.3-70b-instruct",
            "credential_key_id": "provider-nvidia",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "context_window": 131072,
            "reset_threshold_pct": 80,
        },
    )
    assert cfg.context_window == 131072
    assert cfg.reset_threshold_pct == 0.80


def test_openai_provider_400_fallback_and_history_plus_usage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = CredentialStore(tmp_path / "vault.json")
    vault.set_secret("provider_api_keys", "provider-9router", "local-no-key")
    local_9r = "http://" + LOOPBACK + ":20128/v1"
    cfg = ObserverProviderConfig.from_dict(
        "r9_model",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "qwen3-coder",
            "credential_key_id": "provider-9router",
            "base_url": local_9r,
            "context_window": 32768,
            "reset_threshold_pct": 0.80,
        },
    )
    seen_payloads: List[Dict[str, Any]] = []
    seen_headers: List[Dict[str, str]] = []

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        seen_payloads.append(dict(json))
        seen_headers.append(dict(headers))
        if "max_completion_tokens" in json:
            return _FakeResp(400, text="Unknown parameter: max_completion_tokens")
        return _FakeResp(
            200,
            {
                "choices": [{"message": {"content": '{"summary":"ok","findings":[]}'}}],
                "usage": {"prompt_tokens": 1200, "completion_tokens": 80, "total_tokens": 1280},
            },
        )

    monkeypatch.setattr("requests.Session.post", fake_post)
    prov = OpenAIObserverProvider(cfg, vault)
    out = prov.complete_json(
        "sys",
        "usr2",
        history=[{"role": "user", "content": "usr1"}, {"role": "assistant", "content": '{"summary":"prev","findings":[]}'}],
    )
    assert out == {"summary": "ok", "findings": []}
    assert len(seen_payloads) == 2
    assert "max_tokens" in seen_payloads[1] and "max_completion_tokens" not in seen_payloads[1]
    assert "Authorization" not in seen_headers[0]
    assert [m["role"] for m in seen_payloads[1]["messages"]] == ["system", "user", "assistant", "user"]
    assert prov.last_usage["total_tokens"] == 1280


def test_observer_runner_fresh_chat_reset_at_80_pct_without_summary(tmp_path: Path) -> None:
    orch = tmp_path / "orch"
    orch.mkdir()
    journal = ActivityJournal(orch / "journal", project_id="demo")
    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(),
        runtime_config=SimpleNamespace(),
        credential_store=CredentialStore(tmp_path / "vault.json"),
    )

    cfg = ObserverProviderConfig.from_dict(
        "nv_qwen",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "qwen/qwen3-coder",
            "credential_key_id": "provider-nvidia",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "context_window": 10_000,
            "reset_threshold_pct": 0.80,  # 8,000 token threshold
            "max_output_tokens": 1000,
        },
    )
    runner._provider_configs = {"nv_qwen": cfg}

    # Turn 1: fresh chat -> empty history
    h1 = runner._prepare_observer_chat_history("nv_qwen", cfg, "first prompt")
    assert h1 == []
    fake_prov_1 = SimpleNamespace(last_usage={"total_tokens": 3500})
    runner._record_observer_chat_turn("nv_qwen", "first prompt", {"summary": "ok", "findings": []}, fake_prov_1)

    # Turn 2: projected (3500 + ~1600) < 8000 -> continues SAME chat session with history
    h2 = runner._prepare_observer_chat_history("nv_qwen", cfg, "second prompt")
    assert len(h2) == 2
    assert runner.get_observer_context_stats()["nv_qwen"]["reset_count"] == 0

    # Record heavy usage pushing session to 7200 tokens
    fake_prov_2 = SimpleNamespace(last_usage={"total_tokens": 7200})
    runner._record_observer_chat_turn("nv_qwen", "second prompt", {"summary": "ok2", "findings": []}, fake_prov_2)

    # Turn 3: projected (7200 + ~1600 = 8800 >= 8000 = 80%) -> automatic FRESH-CHAT RESET (NO summary!)
    h3 = runner._prepare_observer_chat_history("nv_qwen", cfg, "third prompt")
    assert h3 == []
    stats = runner.get_observer_context_stats()["nv_qwen"]
    assert stats["reset_count"] == 1
    assert stats["chat_generation"] == 2
    assert stats["context_window"] == 10_000
    assert stats["reset_threshold_pct"] == 0.80

    # Per-observer evidence trimming protects smaller-context models from overflow
    huge_evidence = [
        {
            "path": f"file_{i}.py",
            "revision_id": f"rev_{i}",
            "content_hash": "a" * 64,
            "event_seq": i + 1,
            "line_count": 500,
            "content": "x = 1\n" * 6000,
            "diff": "+x = 1\n" * 2000,
        }
        for i in range(6)
    ]
    bounded_prompt = runner._fit_evidence_for_observer({"phase_id": 1}, huge_evidence, [], "independent_review", cfg)
    assert runner._estimate_tokens(bounded_prompt) <= 8000


def test_per_agent_proxy_override_for_runner_and_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = CredentialStore(tmp_path / "vault.json")
    vault.set_secret("provider_api_keys", "provider-nvidia", "nv-test-key")

    # Mock proxy resolution so test runs deterministically without a live local proxy port
    proxy_url = "socks5h://" + LOOPBACK + ":10808"
    monkeypatch.setattr(
        "lapo.review.providers.base.resolve_active_proxy",
        lambda primary, fallback: (proxy_url, "primary"),
    )
    monkeypatch.setattr(
        "lapo.review.providers.discovery.resolve_active_proxy",
        lambda primary, fallback: (proxy_url, "primary"),
    )

    # Global route_api_via_proxy=False, but agent explicitly sets use_proxy=True -> MUST use proxy
    global_off = SimpleNamespace(route_api_via_proxy=False, primary_proxy=proxy_url, fallback_proxy=None)
    cfg_on = ObserverProviderConfig.from_dict(
        "nv_proxy_on",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "meta/llama-3.3-70b-instruct",
            "credential_key_id": "provider-nvidia",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "use_proxy": True,
        },
    )
    prov_on = OpenAIObserverProvider(cfg_on, vault, runtime_config=global_off)
    assert prov_on._request_proxies("https://integrate.api.nvidia.com/v1/chat/completions") == {
        "http": proxy_url,
        "https": proxy_url,
    }

    # Global route_api_via_proxy=True, but agent explicitly sets use_proxy=False -> MUST bypass proxy directly
    global_on = SimpleNamespace(route_api_via_proxy=True, primary_proxy=proxy_url, fallback_proxy=None)
    cfg_off = ObserverProviderConfig.from_dict(
        "nv_proxy_off",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "meta/llama-3.3-70b-instruct",
            "credential_key_id": "provider-nvidia",
            "base_url": "https://integrate.api.nvidia.com/v1",
            "use_proxy": False,
        },
    )
    prov_off = OpenAIObserverProvider(cfg_off, vault, runtime_config=global_on)
    assert prov_off._request_proxies("https://integrate.api.nvidia.com/v1/chat/completions") == {"http": "", "https": ""}

    # Verify fetch_provider_models honors explicit use_proxy=True even when global route_api_via_proxy=False
    seen_proxies: List[Any] = []

    def fake_get(self, url, *, headers, timeout, proxies, allow_redirects):
        seen_proxies.append(proxies)
        return _FakeResp(200, {"data": [{"id": "meta/llama-3.3-70b-instruct"}]})

    monkeypatch.setattr("requests.Session.get", fake_get)
    fetch_provider_models(
        provider_type="openai_compatible",
        base_url="https://integrate.api.nvidia.com/v1",
        api_key="nv-test-key",
        runtime_config=global_off,
        use_proxy=True,
    )
    assert seen_proxies == [{"http": proxy_url, "https": proxy_url}]

    fetch_provider_models(
        provider_type="openai_compatible",
        base_url="https://integrate.api.nvidia.com/v1",
        api_key="nv-test-key",
        runtime_config=global_on,
        use_proxy=False,
    )
    assert seen_proxies[-1] == {"http": "", "https": ""}


def test_laya_tier_helpers_and_supervisor_phase_tracking() -> None:
    assert normalize_laya_tiers(None) == VALID_LAYA_TIERS
    assert normalize_laya_tiers(["critical", "simple"]) == ("SIMPLE", "CRITICAL")
    assert normalize_laya_tiers("normal, complex") == ("NORMAL", "COMPLEX")
    assert format_laya_tiers(["SIMPLE", "NORMAL", "COMPLEX", "CRITICAL"]) == "All (4)"
    assert format_laya_tiers(["COMPLEX", "CRITICAL"]) == "Complex, Critical"

    with pytest.raises(ValueError):
        normalize_laya_tiers([])
    with pytest.raises(ValueError):
        normalize_laya_tiers(["EXTREME"])

    class _FakeLayaClient:
        def __init__(self, tier: str) -> None:
            self.tier = tier

        def supervise_task(self, *, phase_title: str, description: str, context_note: str = "") -> TaskSupervisionDecision:
            return TaskSupervisionDecision(ok=True, complexity=self.tier, confidence=0.92, latency_ms=12.0)

        def close(self) -> None:
            pass

    sup = LayaSupervisor(LayaConfig(mode="active"), client=_FakeLayaClient("COMPLEX"))
    assert sup.get_phase_complexity(2) is None
    sup.supervise_task(phase_id=2, phase_title="Auth Engine", description="Implement JWT + RBAC")
    assert sup.get_phase_complexity(2) == "COMPLEX"


def test_laya_4tier_observer_routing_and_review_gate_integration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = tmp_path / "orch"
    orch.mkdir()
    vault = CredentialStore(tmp_path / "vault.json")
    vault.set_secret("provider_api_keys", "provider-cheap", "cheap-key")
    vault.set_secret("provider_api_keys", "provider-strong", "strong-key")

    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:cheap_fast", "observer:strong_deep"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "review_gate": {
                "mode": "required_owner_review",
                "owner_actor_id": "observer:strong_deep",
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "cheap_fast": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "qwen/qwen3-8b",
                        "credential_key_id": "provider-cheap",
                        "base_url": "https://openrouter.ai/api/v1",
                        "laya_tiers": ["SIMPLE", "NORMAL"],
                    },
                    "strong_deep": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "anthropic/claude-opus-4",
                        "credential_key_id": "provider-strong",
                        "base_url": "https://openrouter.ai/api/v1",
                        "laya_tiers": ["COMPLEX", "CRITICAL"],
                    },
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")

    journal = ActivityJournal(orch / "review_journal", project_id="laya-tier-demo")
    for pid in (1, 2, 3):
        journal.record_file_revision(
            f"src/mod_{pid}.py",
            operation="write",
            new_content=f"def fn_{pid}():\n    return {pid}\n",
            phase_id=pid,
            actor_id="executor:local",
            source="write_file",
            emit_event=True,
        )

    called_models: List[str] = []

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        called_models.append(str(json.get("model") or ""))
        return _FakeResp(
            200,
            {
                "choices": [{"message": {"content": '{"summary":"clean","findings":[]}'}}],
                "usage": {"prompt_tokens": 200, "completion_tokens": 20, "total_tokens": 220},
            },
        )

    monkeypatch.setattr("requests.Session.post", fake_post)
    bridge = SimpleNamespace(evaluate_and_enqueue=lambda **kwargs: {"status": "ok", "enqueue_status": "none"})
    tier_map: Dict[int, Optional[str]] = {1: "SIMPLE", 2: "CRITICAL", 3: None}

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=bridge,
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=vault,
        get_phase_complexity=lambda pid: tier_map.get(int(pid)),
    )
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=bridge, observer_runner=runner)

    try:
        # Phase 1 is SIMPLE -> ONLY cheap_fast runs (strong_deep is NOT billed/called), gate passes cleanly
        called_models.clear()
        g1 = gate.evaluate(1, reason="phase_completion")
        assert g1["accepted"] is True
        assert g1["status"] == "tier_routed_review_completed"
        assert g1["laya_tier"] == "SIMPLE"
        assert set(called_models) == {"qwen/qwen3-8b"}

        # Phase 2 is CRITICAL -> ONLY strong_deep runs (cheap_fast is NOT called), owner gate passes cleanly
        called_models.clear()
        g2 = gate.evaluate(2, reason="phase_completion")
        assert g2["accepted"] is True
        assert g2["status"] == "owner_review_completed"
        assert set(called_models) == {"anthropic/claude-opus-4"}

        # Phase 3 has Laya tier=None (disabled/unclassified) -> falls back to ALL enabled observers
        called_models.clear()
        g3 = gate.evaluate(3, reason="phase_completion")
        assert g3["accepted"] is True
        assert set(called_models) == {"qwen/qwen3-8b", "anthropic/claude-opus-4"}

        # If a tier has ZERO observers assigned -> review is skipped cleanly with zero API calls
        policy["multi_agent_review"]["observer_runner"]["providers"]["cheap_fast"]["laya_tiers"] = ["NORMAL"]
        (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
        journal.record_file_revision(
            "src/mod_1.py",
            operation="write",
            new_content="def fn_1():\n    return 99\n",
            phase_id=1,
            actor_id="executor:local",
            source="write_file",
            emit_event=True,
        )
        called_models.clear()
        g1_skip = gate.evaluate(1, reason="phase_completion")
        assert g1_skip["accepted"] is True
        assert g1_skip["status"] == "skipped_by_laya_tier"
        assert g1_skip["laya_tier"] == "SIMPLE"
        assert called_models == []
    finally:
        runner.stop()


def test_ide_runtime_review_policy_and_observer_discovery_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lapo.config import RuntimeConfig, StateStorageConfig
    from lapo.mcp.ide_runtime import (
        discover_observer_provider_models,
        get_workspace_review_policy,
        update_workspace_review_policy,
    )

    ws = tmp_path / "proj"
    ws.mkdir()
    vault_path = tmp_path / "vault" / "vault.json"
    cfg = RuntimeConfig(
        workspace_dir=ws,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=tmp_path / "state"),
    )
    cfg.ensure_orchestrator_dirs()

    # 1. Discover models from an OpenAI-compatible API via IDE runtime helper, saving key in Vault
    def fake_get(self, url, *, headers, timeout, proxies, allow_redirects):
        assert url == "https://openrouter.ai/api/v1/models"
        assert headers["Authorization"] == "Bearer sk-or-v1-secret-ide-test"
        return _FakeResp(
            200,
            {
                "data": [
                    {"id": "anthropic/claude-3.7-sonnet", "context_length": 200000, "owned_by": "anthropic"},
                    {"id": "qwen/qwen3-8b", "context_length": 131072, "owned_by": "qwen"},
                ]
            },
        )

    monkeypatch.setattr("requests.Session.get", fake_get)
    disc = discover_observer_provider_models(
        cfg,
        "demo",
        provider_type="openai_compatible",
        base_url="https://openrouter.ai/api/v1",
        credential_key_id="provider-openrouter",
        api_key="sk-or-v1-secret-ide-test",
        save_key=True,
        use_proxy=False,
        credential_vault_path=vault_path,
    )
    assert disc["ok"] is True
    assert disc["key_saved"] is True
    assert "provider-openrouter" in disc["vault_key_ids"]
    assert disc["count"] == 2
    assert "sk-or-v1-secret-ide-test" not in json.dumps(disc)

    # 2. Save full review policy with context_window, reset_threshold_pct, use_proxy & laya_tiers
    saved = update_workspace_review_policy(
        cfg,
        "demo",
        {
            "review_gate_mode": "pass_plus_lead_reviewer",
            "lead_reviewer_actor_id": "observer:or_claude",
            "runner_enabled": True,
            "independent_first": True,
            "observers": [
                {
                    "id": "or_claude",
                    "role": "lead_reviewer",
                    "required": True,
                    "runner_enabled": True,
                    "provider_type": "openai_compatible",
                    "model": "anthropic/claude-3.7-sonnet",
                    "credential_key_id": "provider-openrouter",
                    "base_url": "https://openrouter.ai/api/v1",
                    "context_window": 200000,
                    "reset_threshold_pct": 0.80,
                    "use_proxy": True,
                    "laya_tiers": ["COMPLEX", "CRITICAL"],
                },
                {
                    "id": "or_qwen",
                    "role": "reviewer",
                    "required": True,
                    "runner_enabled": True,
                    "provider_type": "openai_compatible",
                    "model": "qwen/qwen3-8b",
                    "credential_key_id": "provider-openrouter",
                    "base_url": "https://openrouter.ai/api/v1",
                    "context_window": 131072,
                    "reset_threshold_pct": 0.75,
                    "use_proxy": False,
                    "laya_tiers": ["SIMPLE", "NORMAL"],
                },
            ],
        },
        credential_vault_path=vault_path,
    )
    assert saved["ok"] is True
    raw_disk = (cfg.orchestrator_dir / "review_policy.json").read_text(encoding="utf-8")
    assert "sk-or-v1-secret-ide-test" not in raw_disk

    # 3. Reload via get_workspace_review_policy and verify full field parity + options
    loaded = get_workspace_review_policy(cfg, "demo", credential_vault_path=vault_path)
    assert loaded["ok"] is True
    assert "provider-openrouter" in loaded["options"]["vault_key_ids"]
    assert loaded["options"]["laya_tiers"] == ["SIMPLE", "NORMAL", "COMPLEX", "CRITICAL"]
    assert len(loaded["options"]["provider_presets"]) >= 5
    by_obs = {o["id"]: o for o in loaded["policy"]["observers"]}
    assert by_obs["or_claude"]["context_window"] == 200000
    assert by_obs["or_claude"]["reset_threshold_pct"] == 0.80
    assert by_obs["or_claude"]["use_proxy"] is True
    assert by_obs["or_claude"]["laya_tiers"] == ["COMPLEX", "CRITICAL"]
    assert by_obs["or_qwen"]["use_proxy"] is False
    assert by_obs["or_qwen"]["reset_threshold_pct"] == 0.75
    assert by_obs["or_qwen"]["laya_tiers"] == ["SIMPLE", "NORMAL"]


def test_desktop_bulk_import_per_model_independent_settings_and_context_labels(tmp_path: Path) -> None:
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
        root.withdraw()
    except tk.TclError:
        pytest.skip("Tk display unavailable in this environment")

    from lapo.ui.review_settings_tab import _BulkApiImportDialog, _ObserverEditorDialog

    vault = CredentialStore(tmp_path / "vault.json")
    vault.set_secret("provider_api_keys", "provider-openrouter", "sk-or-v1-test-key")
    try:
        # 1. Verify _BulkApiImportDialog keeps independent settings per model
        dlg = _BulkApiImportDialog(root, vault=vault, existing_observer_ids=[])
        dlg.var_provider_type.set("openai_compatible")
        dlg.var_base_url.set("https://openrouter.ai/api/v1")
        dlg.var_vault_id.set("provider-openrouter")
        dlg.var_prefix.set("or")
        dlg._all_models = [
            {"id": "qwen/qwen3-8b", "owned_by": "qwen", "context_length": 131072, "context_source": "api"},
            {"id": "anthropic/claude-opus-4", "owned_by": "anthropic", "context_length": 200000, "context_source": "api"},
        ]
        dlg._init_default_model_configs(dlg._all_models)
        dlg._refresh_model_tree()

        # Select model A (cheap) -> SIMPLE/NORMAL, no proxy, 75% reset, custom 64K
        dlg._load_model_into_editor("qwen/qwen3-8b")
        dlg.var_sel_ctx.set("64K")
        dlg.var_sel_reset_pct.set("75")
        dlg.var_sel_use_proxy.set(False)
        dlg.var_sel_laya_tiers["SIMPLE"].set(True)
        dlg.var_sel_laya_tiers["NORMAL"].set(True)
        dlg.var_sel_laya_tiers["COMPLEX"].set(False)
        dlg.var_sel_laya_tiers["CRITICAL"].set(False)

        # Select model B (strong) -> COMPLEX/CRITICAL, proxy ON, 85% reset, keep detected 200K
        dlg._load_model_into_editor("anthropic/claude-opus-4")
        dlg.var_sel_reset_pct.set("85")
        dlg.var_sel_use_proxy.set(True)
        dlg.var_sel_laya_tiers["SIMPLE"].set(False)
        dlg.var_sel_laya_tiers["NORMAL"].set(False)
        dlg.var_sel_laya_tiers["COMPLEX"].set(True)
        dlg.var_sel_laya_tiers["CRITICAL"].set(True)

        assert dlg._checked_ids == {"qwen/qwen3-8b", "anthropic/claude-opus-4"}
        dlg._on_add_checked()

        by_model = {item["model"]: item for item in dlg.result}
        assert len(by_model) == 2
        assert by_model["qwen/qwen3-8b"]["context_window"] == 65536
        assert by_model["qwen/qwen3-8b"]["reset_threshold_pct"] == 0.75
        assert by_model["qwen/qwen3-8b"]["use_proxy"] is False
        assert by_model["qwen/qwen3-8b"]["laya_tiers"] == ["SIMPLE", "NORMAL"]

        assert by_model["anthropic/claude-opus-4"]["context_window"] == 200000
        assert by_model["anthropic/claude-opus-4"]["reset_threshold_pct"] == 0.85
        assert by_model["anthropic/claude-opus-4"]["use_proxy"] is True
        assert by_model["anthropic/claude-opus-4"]["laya_tiers"] == ["COMPLEX", "CRITICAL"]

        # 2. Verify _ObserverEditorDialog strips " (Context)" display suffix cleanly
        ed = _ObserverEditorDialog(root, editing=True, initial={"id": "x", "runner_enabled": True}, vault=vault)
        ed._fetched_map = {"meta/llama-3.3-70b-instruct": {"id": "meta/llama-3.3-70b-instruct", "context_length": 131072}}
        ed._display_to_model_id = {"meta/llama-3.3-70b-instruct (128K)": "meta/llama-3.3-70b-instruct"}
        ed.var_model.set("meta/llama-3.3-70b-instruct (128K)")
        ed._on_model_picked()
        assert ed.var_model.get() == "meta/llama-3.3-70b-instruct"
        assert ed.var_context_window.get() == "131072"
        assert ed._resolve_raw_model_id("qwen/qwen3-coder (~128K)") == "qwen/qwen3-coder"
        ed.destroy()
    finally:
        root.destroy()


def test_user_settings_and_config_export_import_preserve_multi_agent_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lapo.config import RuntimeConfig, StateStorageConfig, UserSettings, sanitize_review_policy_dict
    from lapo.ui import window_config_helpers as wch

    # 1. sanitize_review_policy_dict strips raw secret fields while keeping all observer configs
    sample_review = {
        "enabled": True,
        "required_independent_observers": ["observer:nv_kimi", "observer:nv_qwen"],
        "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
        "review_gate": {"mode": "pass_plus_lead_reviewer", "lead_reviewer_actor_id": "observer:nv_kimi"},
        "live_request_policy": {"authority_mode": "single_owner", "primary_owner": "observer:nv_kimi"},
        "observer_runner": {
            "enabled": True,
            "providers": {
                "nv_kimi": {
                    "enabled": True,
                    "provider_type": "openai_compatible",
                    "model": "moonshotai/kimi-k3.1-pro",
                    "credential_key_id": "provider-nvidia",
                    "base_url": "https://integrate.api.nvidia.com/v1",
                    "context_window": 131072,
                    "reset_threshold_pct": 0.80,
                    "use_proxy": True,
                    "laya_tiers": ["COMPLEX", "CRITICAL"],
                    "api_key": "nvapi-MUST-BE-STRIPPED",
                },
                "nv_qwen": {
                    "enabled": True,
                    "provider_type": "openai_compatible",
                    "model": "qwen/qwen4-35b-a3b",
                    "credential_key_id": "provider-nvidia",
                    "base_url": "https://integrate.api.nvidia.com/v1",
                    "context_window": 262144,
                    "reset_threshold_pct": 0.75,
                    "use_proxy": False,
                    "laya_tiers": ["SIMPLE", "NORMAL"],
                },
            },
        },
    }
    cleaned = sanitize_review_policy_dict(sample_review)
    assert cleaned is not None
    assert "nvapi-MUST-BE-STRIPPED" not in json.dumps(cleaned)
    assert cleaned["observer_runner"]["providers"]["nv_kimi"]["laya_tiers"] == ["COMPLEX", "CRITICAL"]
    assert cleaned["observer_runner"]["providers"]["nv_qwen"]["use_proxy"] is False

    # 2. UserSettings round-trips default_review_policy without secrets
    us = UserSettings(default_review_policy=sample_review)
    restored = UserSettings.from_dict(us.to_safe_dict())
    assert restored.default_review_policy is not None
    assert "nvapi-MUST-BE-STRIPPED" not in json.dumps(restored.to_safe_dict())
    assert restored.default_review_policy["observer_runner"]["enabled"] is True
    assert restored.default_review_policy["observer_runner"]["providers"]["nv_kimi"]["context_window"] == 131072

    # 3. Export (Save Config) -> Import (Load Config) restores review_policy.json in a brand-new workspace
    ws_src = tmp_path / "ws_src"
    ws_dst = tmp_path / "ws_dst"
    st_src = tmp_path / "st_src"
    st_dst = tmp_path / "st_dst"
    ws_src.mkdir()
    ws_dst.mkdir()
    cfg_src = RuntimeConfig(
        workspace_dir=ws_src,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=st_src),
    )
    cfg_src.ensure_orchestrator_dirs()
    (cfg_src.orchestrator_dir / "review_policy.json").write_text(
        json.dumps({"multi_agent_review": cleaned}), encoding="utf-8"
    )

    local_api = "http://" + LOOPBACK + ":47831/v1"

    class _Var:
        def __init__(self, v: str = "") -> None:
            self._v = v

        def get(self) -> str:
            return self._v

        def set(self, v: str) -> None:
            self._v = v

    class _FakeWin:
        def __init__(self, ws: Path, st: Path) -> None:
            self.root = None
            self.user_settings = UserSettings()
            self._settings_state = wch.default_project_settings_state(self.user_settings)
            self._settings_state["state_storage"] = StateStorageConfig(storage_mode="custom", custom_state_dir=st)
            self.var_api_url = _Var(local_api)
            self.var_api_key = _Var("")
            self.var_model_display = _Var("qwen4-35b")
            self.var_workspace = _Var(str(ws))
            self.var_skills = _Var("")
            self._discovered_models = {}
            self.logs: List[str] = []
            self.review_refreshes = 0
            self.phase_editor = SimpleNamespace(
                get_phases=lambda: [{"id": 1, "name": "P1", "prompt": "Build"}],
                set_phases=lambda phases, locked=False: None,
            )
            self.lock_panel = SimpleNamespace(refresh_from_disk=lambda: None)
            self.review_panel = SimpleNamespace(refresh_from_disk=self._on_review_refresh)
            self.monitor = SimpleNamespace(append_activity=lambda msg, lvl="info": self.logs.append(msg))

        def _on_review_refresh(self) -> None:
            self.review_refreshes += 1

        def _get_workspace_path_safe(self) -> Path:
            return Path(self.var_workspace.get())

        def _get_orchestrator_dir_safe(self) -> Path:
            return self._build_runtime_config(require_model=False).orchestrator_dir

        def _build_runtime_config(self, require_model: bool = True) -> RuntimeConfig:
            return wch.build_runtime_config(self, require_model=require_model)

        def _refresh_policy_indicators(self) -> None:
            pass

        def _persist_user_settings(self) -> None:
            pass

        def fetch_models_async(self, preferred_model_id: Optional[str] = None) -> None:
            pass

    export_file = tmp_path / "exported_config.json"
    win_src = _FakeWin(ws_src, st_src)
    monkeypatch.setattr(wch.filedialog, "asksaveasfilename", lambda **kw: str(export_file))
    wch.export_project_config(win_src)

    exported_json = json.loads(export_file.read_text(encoding="utf-8"))
    assert "multi_agent_review" in exported_json
    assert exported_json["multi_agent_review"]["observer_runner"]["providers"]["nv_kimi"]["laya_tiers"] == [
        "COMPLEX",
        "CRITICAL",
    ]

    # Point imported config at destination workspace + state root and load it into a fresh window
    exported_json["workspace_dir"] = str(ws_dst)
    exported_json["state_storage"] = {"storage_mode": "custom", "custom_state_dir": str(st_dst)}
    export_file.write_text(json.dumps(exported_json), encoding="utf-8")

    win_dst = _FakeWin(ws_dst, st_dst)
    monkeypatch.setattr(wch.filedialog, "askopenfilename", lambda **kw: str(export_file))
    wch.import_project_config(win_dst)

    dst_cfg = win_dst._build_runtime_config(require_model=False)
    dst_policy_path = dst_cfg.orchestrator_dir / "review_policy.json"
    assert dst_policy_path.is_file()
    restored_disk = json.loads(dst_policy_path.read_text(encoding="utf-8"))
    assert restored_disk["multi_agent_review"]["review_gate"]["lead_reviewer_actor_id"] == "observer:nv_kimi"
    assert set(restored_disk["multi_agent_review"]["observer_runner"]["providers"].keys()) == {"nv_kimi", "nv_qwen"}
    assert win_dst.review_refreshes >= 1


def test_resilient_finding_normalization_live_config_removal_and_reasoning_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lapo.review.journal import ActivityJournal
    from lapo.review.providers.base import ObserverProviderConfig
    from lapo.review.providers.openai_provider import OpenAIObserverProvider
    from lapo.review.runner import ObserverRunner

    orch = tmp_path / "orch_resilient"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:m1", "observer:m2"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "m1": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "qwen/qwen4-35b-a3b",
                        "credential_key_id": "provider-nvidia",
                        "base_url": "https://integrate.api.nvidia.com/v1",
                    },
                    "m2": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "nvidia/nemotron-3-ultra-550b-a55b",
                        "credential_key_id": "provider-nvidia",
                        "base_url": "https://integrate.api.nvidia.com/v1",
                    },
                },
            },
            "live_request_policy": {"authority_mode": "user_only"},
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="resilient-test")
    rev = journal.record_file_revision(
        "docs/ARCHITECTURE.md",
        operation="write",
        new_content="# Title\nline 2\nline 3\n",
        phase_id=1,
        actor_id="executor:local",
        emit_event=True,
    )

    class _FakeBridge:
        def evaluate_and_enqueue(self, **kwargs):
            return {"ok": True, "enqueue_status": "none"}

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=_FakeBridge(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=SimpleNamespace(
            get_phase_by_id=lambda pid: SimpleNamespace(
                id=pid, name="P1", prompt="Spec", phase_mode="implement", acceptance_criteria=[]
            )
        ),
        credential_store=object(),
    )
    runner._load_settings()
    evidence, _ = runner._collect_evidence(1)
    assert len(evidence) == 1

    # 1. String evidence ("path:line") + severity alias ("major") + category alias ("documentation")
    f1 = runner._normalize_finding(
        {
            "title": "Missing event",
            "description": "Event is referenced in section 3 but missing from table.",
            "severity": "major",
            "category": "documentation",
            "confidence": 85,
            "evidence": ["docs/ARCHITECTURE.md:2-3"],
        },
        evidence,
        board={"findings": []},
    )
    assert f1["severity"] == "high"
    assert f1["category"] == "phase_requirements"
    assert f1["confidence"] == 0.85
    assert f1["evidence"][0]["revision_id"] == rev.file_revision_id
    assert f1["evidence"][0]["content_hash"] == rev.content_hash

    # 2. Top-level file/path when model omitted `evidence` array + unknown category -> "other"
    f2 = runner._normalize_finding(
        {
            "title": "Contract mismatch",
            "description": "Export name differs from plan.",
            "severity": "Warning",
            "category": "custom_weird_category",
            "file": "ARCHITECTURE.md",
            "line_start": 1,
            "line_end": 999,
        },
        evidence,
        board={"findings": []},
    )
    assert f2["severity"] == "medium"
    assert f2["category"] == "other"
    assert f2["evidence"][0]["line_end"] == 3  # clamped to file line count

    # 3. Wrong content_hash must STILL be rejected for integrity
    with pytest.raises(ValueError, match="content hash"):
        runner._normalize_finding(
            {
                "title": "Tampered hash",
                "description": "Bad hash must fail.",
                "severity": "high",
                "category": "correctness",
                "evidence": [{"revision_id": rev.file_revision_id, "content_hash": "0" * 64}],
            },
            evidence,
            board={"findings": []},
        )

    # 4. Mid-flight live removal of an observer from self._provider_configs must NOT raise KeyError
    class _MidFlightMutatingProvider:
        def __init__(self, key: str) -> None:
            self.key = key

        def complete_json(self, _sys: str, _user: str) -> Dict[str, Any]:
            if self.key == "m2":
                # Simulate GUI live edit removing m2 while ThreadPoolExecutor is running
                runner._provider_configs.pop("m2", None)
            return {"summary": f"{self.key} ok", "findings": []}

    monkeypatch.setattr(runner, "_provider", lambda key: _MidFlightMutatingProvider(key))
    res = runner._review_phase(1, reason="mid_flight_removal_test")
    assert res["ok"] is True
    assert res["status"] == "reviewed"

    # 5. OpenAIObserverProvider defaults to 16384 max_output_tokens & falls back to reasoning_content JSON
    cfg = ObserverProviderConfig.from_dict(
        "nim_r",
        {
            "enabled": True,
            "provider_type": "openai_compatible",
            "model": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
            "credential_key_id": "provider-nvidia",
            "base_url": "https://integrate.api.nvidia.com/v1",
        },
    )
    assert cfg.max_output_tokens == 16384

    class _Creds:
        def get_secret(self, _cat: str, _kid: str) -> str:
            return "nvapi-fake"

    def fake_post(self, url, *, json, headers, timeout, proxies, allow_redirects):
        return _FakeResp(
            200,
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": "",
                            "reasoning_content": 'Thinking done. {"summary": "Clean", "findings": []}',
                        },
                    }
                ]
            },
        )

    monkeypatch.setattr("requests.Session.post", fake_post)
    prov = OpenAIObserverProvider(cfg, _Creds())
    out = prov.complete_json("sys", "usr")
    assert out == {"summary": "Clean", "findings": []}


def test_full_file_evidence_truncation_markers_active_cycle_bridge_and_majority_quorum(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from lapo.core.live_request_manager import LiveRequestManager
    from lapo.review.bridge import ReviewLiveRequestBridge
    from lapo.review.gate import PhaseReviewGate
    from lapo.review.journal import ActivityJournal
    from lapo.review.room import ReviewRoom
    from lapo.review.runner import ObserverRunner

    orch = tmp_path / "orch_quorum"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:lead", "observer:m2", "observer:m3"],
            "review_room": {"enabled": True, "independent_first": True, "workspace_isolation": True},
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
                "max_review_cycles_per_phase": 2,
                "approval_timeout_s": 5,
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "lead": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "qwen/qwen4-35b-a3b",
                        "credential_key_id": "provider-nvidia",
                        "base_url": "https://integrate.api.nvidia.com/v1",
                    },
                    "m2": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "nvidia/nemotron-3.5-lightning-30b-a3b",
                        "credential_key_id": "provider-nvidia",
                        "base_url": "https://integrate.api.nvidia.com/v1",
                    },
                    "m3": {
                        "enabled": True,
                        "provider_type": "openai_compatible",
                        "model": "nvidia/slow-model",
                        "credential_key_id": "provider-nvidia",
                        "base_url": "https://integrate.api.nvidia.com/v1",
                    },
                },
            },
            "live_request_policy": {"authority_mode": "single_owner", "primary_owner": "observer:lead"},
        }
    }
    policy_path = orch / "review_policy.json"
    policy_path.write_text(json.dumps(policy), encoding="utf-8")

    # 1. A 32 KB file (like docs/ARCHITECTURE.md) must NOT be truncated with the 64 KB default
    journal = ActivityJournal(orch / "review_journal", project_id="quorum-test")
    big_doc = "\n".join(f"Section line {i}: " + ("x" * 52) for i in range(1, 520))
    assert len(big_doc) > 30000
    journal.record_file_revision(
        "docs/ARCHITECTURE.md",
        operation="write",
        new_content=big_doc,
        phase_id=1,
        actor_id="executor:local",
        emit_event=True,
    )

    class _FakeBridge:
        def evaluate_and_enqueue(self, **kwargs):
            return {"ok": True, "enqueue_status": "none"}

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=_FakeBridge(),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        phase_manager=SimpleNamespace(
            get_phase_by_id=lambda pid: SimpleNamespace(
                id=pid, name="P1", prompt="Spec", phase_mode="implement", acceptance_criteria=[]
            )
        ),
        credential_store=object(),
    )
    runner._load_settings()
    full_ev, _ = runner._collect_evidence(1)
    assert len(full_ev) == 1
    assert full_ev[0]["truncated_by_review_budget"] is False
    assert full_ev[0]["full_line_count"] == 519
    assert "Section line 519:" in full_ev[0]["content"]
    full_digest = runner._digest_review(1, full_ev)

    # With an explicit small cap (4096 chars), truncation marker MUST be added and digest MUST differ
    runner._runner_policy["scheduler"] = {"max_chars_per_file": 4096}
    trunc_ev, _ = runner._collect_evidence(1)
    assert trunc_ev[0]["truncated_by_review_budget"] is True
    assert "[VIEW TRUNCATED BY REVIEWER CONTEXT BUDGET:" in trunc_ev[0]["content"]
    assert runner._digest_review(1, trunc_ev) != full_digest
    runner._runner_policy.pop("scheduler", None)

    # 2. Option B Majority Quorum: m3 fails, but lead + m2 (2/3 + Lead) succeed -> reviewed!
    class _QuorumProvider:
        def __init__(self, key: str) -> None:
            self.key = key

        def complete_json(self, _sys: str, _user: str) -> Dict[str, Any]:
            if self.key == "m3":
                raise RuntimeError("upstream timeout")
            return {"summary": f"{self.key} clean", "findings": []}

    monkeypatch.setattr(runner, "_provider", lambda key, config=None: _QuorumProvider(key))
    res = runner._review_phase(1, reason="quorum_test")
    assert res["ok"] is True
    assert res["status"] == "reviewed"
    assert res["quorum_waived_observers"] == ["m3"]

    # 3. ReviewLiveRequestBridge filters out findings from superseded evidence_digest cycles
    lrm = LiveRequestManager(
        SimpleNamespace(
            orchestrator_dir=orch,
            workspace_dir=tmp_path,
            pending_requests_file=orch / "pending_requests.json",
            requests_audit_dir=orch / "requests",
        )
    )
    bridge = ReviewLiveRequestBridge.from_orchestrator_dir(
        orch, live_request_manager=lrm, journal=journal
    )
    room_dir = orch / "review_room"
    findings_file = room_dir / "findings.jsonl"
    old_rec = {
        "kind": "finding",
        "finding_id": "f-old-trunc",
        "phase_id": 1,
        "run_id": journal.run_id,
        "evidence_digest": "old_stale_digest_1234",
        "title": "Old false truncation",
    }
    new_rec = {
        "kind": "finding",
        "finding_id": "f-new-full",
        "phase_id": 1,
        "run_id": journal.run_id,
        "evidence_digest": full_digest,
        "title": "Current cycle finding",
    }
    with findings_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(old_rec) + "\n")
        fh.write(json.dumps(new_rec) + "\n")
    loaded_findings, _, _ = bridge.load_phase_review_records(1, run_id=journal.run_id)
    loaded_ids = {f.get("finding_id") for f in loaded_findings if f.get("kind") == "finding"}
    assert "f-new-full" in loaded_ids
    assert "f-old-trunc" not in loaded_ids

    # 4. Gate timeout escalation resets cleanly when reset_timeout_escalation is called
    gate = PhaseReviewGate(orch, journal=journal, review_bridge=bridge, observer_runner=runner)
    reqs = {
        "1": {
            "phase_id": 1,
            "fingerprint": gate.fingerprint(1),
            "run_id": journal.run_id,
            "cycle": 1,
            "max_review_cycles": 2,
            "status": "escalated_to_owner",
            "escalation_reason": "timeout",
        }
    }
    gate.approval_requests_path.write_text(json.dumps(reqs), encoding="utf-8")
    assert gate.reset_timeout_escalation(1) is True
    assert gate.list_approval_requests() == []



def test_pass_plus_lead_reviewer_is_included_in_laya_cohort(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = tmp_path / "orch_required_lead"
    orch.mkdir()
    policy = {
        "multi_agent_review": {
            "enabled": True,
            "required_independent_observers": ["observer:peer"],
            "review_room": {
                "enabled": True,
                "independent_first": True,
                "allow_observer_discussion": True,
                "workspace_isolation": True,
            },
            "review_gate": {
                "mode": "pass_plus_lead_reviewer",
                "lead_reviewer_actor_id": "observer:lead",
            },
            "observer_runner": {
                "enabled": True,
                "providers": {
                    "peer": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "peer-model",
                        "credential_key_id": "peer-key",
                        "laya_tiers": ["COMPLEX"],
                    },
                    "lead": {
                        "enabled": True,
                        "provider_type": "openai",
                        "model": "lead-model",
                        "credential_key_id": "lead-key",
                        "laya_tiers": ["NORMAL"],
                    },
                },
            },
        }
    }
    (orch / "review_policy.json").write_text(json.dumps(policy), encoding="utf-8")
    journal = ActivityJournal(orch / "review_journal", project_id="required-lead")
    journal.record_file_revision(
        "src/core.py",
        operation="write",
        new_content="def answer():\\n    return 42\\n",
        phase_id=1,
        actor_id="executor:local",
        emit_event=True,
    )

    class _CleanProvider:
        last_route = "mock"
        last_usage: Dict[str, int] = {}

        def complete_json(self, _system: str, _prompt: str, **_kwargs: Any) -> Dict[str, Any]:
            return {"summary": "clean", "findings": []}

    runner = ObserverRunner(
        orchestrator_dir=orch,
        journal=journal,
        review_bridge=SimpleNamespace(
            evaluate_and_enqueue=lambda **_kwargs: {"status": "ok", "enqueue_status": "none"}
        ),
        runtime_config=SimpleNamespace(route_api_via_proxy=False),
        credential_store=object(),
        get_phase_complexity=lambda pid: "COMPLEX" if int(pid) == 1 else None,
    )
    monkeypatch.setattr(runner, "_provider", lambda _observer_id, config=None: _CleanProvider())

    result = runner._review_phase(1, reason="manual")

    assert result["status"] == "reviewed"
    assert set(result["selected_observers"]) == {"peer", "lead"}
    assert "observer:lead" in result["required_observers"]

    # Without a Laya tier, the configured Lead must still be a required independent reviewer.
    journal.record_file_revision(
        "src/ui.py",
        operation="write",
        new_content="def render():\\n    return 'ok'\\n",
        phase_id=2,
        actor_id="executor:local",
        emit_event=True,
    )
    no_tier_result = runner._review_phase(2, reason="manual")
    assert no_tier_result["status"] == "reviewed"
    assert "observer:lead" in no_tier_result["required_observers"]






