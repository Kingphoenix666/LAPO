<p align="center"><img src="assets/lapo-banner.svg" alt="LAPO Banner" width="760" /></p>

<h1 align="center">LAPO — Local AI Project Orchestrator</h1>

<p align="center"><strong>Long-horizon, phase-gated autonomous coding orchestrator for local OpenAI-compatible LLMs</strong></p>

<p align="center"><a href="https://github.com/Kingphoenix666/LAPO/releases/tag/v1.5.0"><img src="https://img.shields.io/badge/Release-v1.5.0-2563EB?style=flat-square" alt="Release" /></a> <a href="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml"><img src="https://github.com/Kingphoenix666/LAPO/actions/workflows/ci.yml/badge.svg" alt="CI" /></a> <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" /></a> <a href="tests/"><img src="https://img.shields.io/badge/Tests-273%20passed-16A34A?style=flat-square" alt="Tests" /></a> <a href="#quick-start"><img src="https://img.shields.io/badge/Interface-Desktop%20GUI%20%2B%20CLI-0F766E?style=flat-square" alt="Interface" /></a></p>

<p align="center"><strong>English</strong> &nbsp;|&nbsp; <a href="README.fa.md"><strong>فارسی (Persian)</strong></a> &nbsp;|&nbsp; <a href="CHANGELOG.md"><strong>Changelog</strong></a></p>

---

## Overview

**LAPO** turns local OpenAI-compatible inference servers (**Strata Engine**, **llama.cpp**, **Ollama**, **LM Studio**) into dependable, multi-phase engineering agents capable of unattended multi-hour sessions on real codebases.

Instead of letting a local model overwrite large files, drift out of context, or declare victory without passing builds, LAPO enforces **phased execution plans**, **atomic multi-hunk patching**, **verification gates**, **file locking**, and **snapshot rollbacks**.

---

## Core Capabilities

| Area | What LAPO Provides |
| :--- | :--- |
| **Phased Execution & Gates** | Executes structured multi-phase plans (`phase_execution_plan.json`), verifies each phase via `run_checks` (`tsc`, `eslint`, `pytest`), and locks completed files atomically (`locks.json`) upon `complete_phase`. |
| **Large-File Safe Editing** | Supports `patch_file`, `multi_patch_file` (atomic multi-hunk edits on 50-100 KB+ files), and `append_file`, backed by **Large-File Rewrite Guard**, **Shrink Guard**, and per-file backups in `.orchestrator/backups/`. |
| **Context Hygiene & Guards** | Strips reasoning traces from past history, compacts large file writes into explicit status receipts (`WRITE STATUS: PENDING` / `SUCCESS`) with symbol summaries, and runs **Thought Watchdog**, **Anti-Thrashing**, and **Read/Probe Stall** guards. |
| **Read-Only Skills System** | Provides `list_skills` and `read_skill` with chunked line reading, uniform `read_paths`, safe unique-filename fallback, ambiguity `candidates`, and strict path-traversal blocking. |
| **Terminal Security & Proxy** | Three explicit terminal profiles (`restricted`, `approved_full_access`, `trusted_full_access`), locked-file protection (`auto_restore` / `warn_only` / `quarantine`), Windows UTF-8 PowerShell wrapping, log offloading, and primary/fallback proxy failover with LAN/loopback bypass. |
| **Snapshots & Rollback** | Automatic Phase Milestone snapshots plus periodic timed snapshots (default every 30 min), with instant rollback/rollforward and an automatic `pre_rollback` safety copy. |
| **Strata HotRod Profiles** | Built-in inference presets (`gyro_m_256k_native`, `gyro_m_512k`, `coder_iq1_m_128k`, `coder_iq1_m_64k`, `coder_iq1_m_64k_mtp_int8`) with live engine telemetry. |

---

## What's New in v1.5.0

- **Optional Laya Supervisor Integration (`disabled` / `shadow` / `active`):** Adds a locally hosted, CPU-only supervisory sidecar (`tools/laya_sidecar/server.py`) running in an isolated Python virtual environment (`.venv_laya`) over loopback HTTP — integrated alongside Qwen4 without requiring Strata modifications in the tested `0.1.79` / `0.2.31` setup.
- **Adaptive Qwen4 `reasoning_effort` Control (Opt-In):** Maps calibrated Laya task complexity (`SIMPLE` / `NORMAL` / `COMPLEX` / `CRITICAL`) to existing Qwen4 `reasoning_effort` levels while keeping LAPO as the orchestration and policy authority.
- **PowerShell Pre/Post Supervision & Safe Fallback:** Adds an optional supervisory signal before and after PowerShell commands (with command caching and optional fast-skip for clean `exit_code=0` outputs). Deterministic LAPO security policies remain authoritative, and sidecar unavailability falls back safely to baseline LAPO behavior.
- **GUI & CLI Controls:** Adds the **Laya Supervision** tab in `SettingsDialog`, a live `Laya:` status badge in the main window footer, full `--laya-*` CLI flags, active phase badges (`[LOG-P#/N]`) in CLI logs, and live terminal window title updates.
- **Strata SSE Keep-Alive Fix:** Fixes streaming SSE parsing when servers emit leading `: keep-alive` heartbeat lines.

## What's New in v1.4.9
- **Universal OpenAI-Compatible Transport & Strata Isolation:** Strict gating prevents local `strata` CLI queries and Strata-only HTTP probes (`/props`, `/slots`, `/status`, `/tokenize`, `/metrics`, `/unload`) from leaking onto remote cloud APIs or non-Strata local servers (LM Studio, Bionic, Ollama, vLLM).
- **Endpoint-Aware HTTP Errors & Narrow Compatibility Retries:** Instant fail-fast on HTTP `401`/`403`/`404`/`405`/`501` for `/chat/completions`, clean handling of `/models` 404/405 without blocking chat execution, `Retry-After` backoff on HTTP `429` without extra probes, and single logged compatibility retries for explicitly rejected optional parameters (`stream_options`, `seed`, `reasoning_effort`, `reasoning_budget_tokens`, `max_tokens` -> `max_completion_tokens`, and `auto`-mode tool fallback).
- **SSE & Multi-Tool-Call Hardening:** Detects mid-stream error payloads and truncated/empty SSE streams, preserves independent identity across multiple tool calls even without `index`, and handles dict-typed tool arguments safely across streaming, non-streaming, and `turn_executor.py`.
- **Credential Redaction & Additive Telemetry:** Strips URL/proxy credentials from `usage.json` and exported configs, redacts credentials in `journal.json` while preserving full crash-recovery conversation history, and adds `provider_category`, `sanitized_endpoint`, `telemetry_status`, and `provider_error_counts` to `usage.json`.
- **35 New Deterministic Mock HTTP/SSE Tests (`255 passed`):** Full offline coverage across provider compatibility, SSE edge cases, proxy routing, secret redaction, and `v1.4.8` backward compatibility, plus the deferred [`v1.5.0` Hybrid Routing design proposal](docs/v1.5.0-hybrid-routing-design.md).
## What's New in v1.4.8
- **Qwen4 Reasoning & Sampling Correctness:** Rejects conflicting `reasoning_effort` + `reasoning_budget_tokens` combinations on verified Strata Qwen4 runtimes before sending HTTP requests, automatically skips built-in Qwen4 **Thinking-mode** sampling defaults when `reasoning_effort="none"` (while keeping explicit `sampling_overrides`), and rejects `NaN`/`Infinity`/boolean sampling overrides.
- **Accurate `/metrics` Diagnostics (`unavailable` vs. `unsupported`):** Keeps `metrics_json="unknown"` when a Strata Desktop proxy returns HTML, empty bodies, invalid JSON, or network errors (reserving `unsupported` for confirmed non-HTML `404`/`405`/`501`), and records a sanitized `strata_metrics_fetch` diagnostic in `usage.json` and final reports.
- **Read-Only Benchmark Evidence Capture (`lapo.benchmark_capture`):** Optional standalone stdlib-only CLI for timestamped multi-GPU `nvidia-smi` sampling (explicitly reporting sampled maxima/averages), sanitized Strata CLI metadata capture, SHA-256 artifact hashing, and strict separation of `operator_declared_mode` vs. `observed_runtime_mode`.
- **Deterministic Artifact Validator (`lapo.benchmark_artifacts`):** Read-only validator checking `usage.json`, HTML shell, `importmap` JSON, inline ES modules, external CDN dependencies, SHA-256 manifests, and optional syntax-only `node --check`, cleanly separating `missing_evidence` from `checks_failed` (`220 passed` locally).
## What's New in v1.4.7
- **Strata `q4_lite` (`>= 0.1.77`) Qwen4 `reasoning_effort` Support:** Detects per-family Strata `q4_lite` engine versions read-only and unlocks validated `reasoning_effort` (`none`/`low`/`medium`/`high`/`xhigh`) specifically for exact-matched Strata Qwen4 models without relaxing safety checks for other models or third-party servers.
- **Opt-In Qwen4 Thinking Sampling Profile (GUI, CLI & Config):** Adds `qwen4_sampling_profile` (`--qwen4-sampling-profile`, `--temperature`, and the **Qwen4 Thinking Sampling** checkbox in `SettingsDialog`, off by default) to apply Qwen4 Thinking-mode sampling (`top_p=0.95`, `top_k=20`, `min_p=0.0`, `presence_penalty=0.0`, `repetition_penalty=1.0`) only when requested, while keeping LAPO's default `temperature=0.15` intact.
- **Archived Qwen4 Benchmark Deliverables:** Preserves raw historical `usage.json` ledgers and unedited Three.js HTML outputs under [`examples/qwen4-strata-benchmark/`](examples/qwen4-strata-benchmark/).
---
## LAPO End-to-End Orchestration Benchmark (`v1.4.8`) — Qwen4 + Strata
> **Not a standalone model benchmark.** This evaluation tests how **LAPO** turns a local LLM (`qwen4-35b-a3b-gsq-rco-iq3_xxs` on Strata `0.2.29` / `q4_lite 0.1.77`, CUDA) into a supervised, multi-phase engineering orchestrator capable of driving a realistic 9-phase software project (an interactive Three.js PBR 3D flower app + single-file PowerShell bundler) from blueprint to verified deliverable.
### What This Benchmark Demonstrates About LAPO
Across three independent, unattended 9-phase runs with identical verified LAPO settings (`temperature=1.0`, `seed=42`, `reasoning_effort="xhigh"`, `qwen4_sampling_profile=true`, `512K` context — archived in sanitized [`project_settings.sanitized.json`](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/project_settings.sanitized.json) files):
| Orchestration Dimension | Recorded Result (Runs A + B + C) | What It Shows |
| :--- | :--- | :--- |
| **Multi-Phase Execution** | **`27 / 27` phases completed** | All 3 independent runs completed every phase from `ARCHITECTURE.md` through `bundle.ps1` |
| **Tool & Turn Coordination** | **`581` model requests · `752` tool calls** | Long-horizon tool execution, file writes, and verification loops tracked end-to-end by LAPO |
| **Session Stability** | **`0` errors · `0` retries · `0` full compactions** | Zero recorded session failures or emergency context-reset compactions across all 3 runs |
| **Append-Only History Hygiene** | **`3,995,686` history characters compacted** | Continuous turn-by-turn history sanitization (`1,219,089` / `1,463,235` / `1,313,362` **characters**, not tokens; separate from `compaction_count=0`) |
| **Runtime Safeguards** | **`5` Thought Watchdog interventions (`2` / `3` / `0`)** | Runaway reasoning loops interrupted cleanly while every run still completed all 9 phases |
| **Auditability & Artifacts** | **3 archived `usage.json` + 3 HTML outputs** | Per-phase timing logs, sanitized settings, and independently verifiable Git-LF `SHA-256` checksums |
#### Why Append-Only History Hygiene Matters
LAPO does not simply forward raw chat transcripts back to the model. On each turn (`sanitize_assistant_message_with_metrics`), LAPO:
- Strips historical `<think>` / reasoning blocks from earlier assistant turns stored in conversation history.
- Replaces bulky `write_file` payloads in conversation history with lightweight status receipts and symbol summaries while leaving the real workspace files on disk completely intact.
- Preserves earlier history prefixes in an **append-only** layout, keeping Strata's Conversation / KV Prefix Cache reuse high (`93.99%`–`95.57%`) without triggering full context compaction (`compaction_count = 0`).
*(Note: `3,995,686` measures **characters** trimmed or condensed from conversation history, not saved tokens; `compaction_count = 0` tracks full emergency history compactions and is a distinct counter.)*
#### Attribution Boundary: What Belongs to LAPO vs. the Full Stack
| Metric / Outcome | Primary Driver |
| :--- | :--- |
| **Phase progression, state tracking, audit logs & artifact accounting** | **LAPO** |
| **Append-Only History Hygiene & Thought Watchdog safeguards** | **LAPO** |
| **Tool call sequences, edits & verification iterations** | **LAPO + Model** |
| **KV / Prompt Prefix Cache Reuse (`93.99%`–`95.57%`)** | **Primarily Strata + LAPO's append-only history structure** |
| **End-to-end completion throughput (`tok/s`)** | **Model + Strata + settings + full execution loop** |
| **Generated code & 3D visual fidelity** | **Model + prompts + inference engine + orchestration workflow** |
> **System Scope Disclosure:** These results demonstrate the combined **LAPO + Qwen4 + Strata** system on this workload; they do not isolate LAPO's causal performance contribution from the underlying model or inference engine.
---
### Performance Configuration Comparison (`A / B / C`, `N=1` per Config)
Full methodology, per-phase wall-clock breakdown, Git-verified LF `SHA-256` checksums, manual browser review notes, and limitations are documented in **[`examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md`](examples/qwen4-strata-benchmark/v1.4.8-three-config/REPORT.md)**.
| Metric | Run A — Operator-Intended Baseline (`Loop: Off*`, `Drafting: Auto / MTP Auto`) | Run B — Operator-Intended Loop (`Loop: 2 Steps On`, `Drafting: Off / MTP Auto`) | Run C — Operator-Intended DFlash2 (`Loop: Off`, `Drafting: DFlash2`) |
| :--- | :--- | :--- | :--- |
| **Total Wall-Clock Runtime (9 Phases)** | `105.97 min` (`6,358.41 s`) | `214.27 min` (`12,855.91 s`) | `97.25 min` (`5,834.86 s`) |
| **End-to-End Completion Throughput** (`completion_tokens / elapsed_seconds`) | `59.01 tok/s` | `36.29 tok/s` | `73.73 tok/s` |
| **Completion Tokens (Reasoning)** | `375,216` (`278,060` est. = `74.11%`) | `466,494` (`356,857` est. = `76.50%`) | `430,221` (`294,764` exact = `68.51%`) |
| **Requests / Tool Calls** | `153` / `192` | `209` / `265` | `219` / `295` |
| **Prompt KV Prefix Reuse** | `93.99%` (`5,828,112 / 6,200,692`) | `95.49%` (`7,213,896 / 7,554,294`) | `95.57%` (`8,244,450 / 8,626,979`) |
| **History Chars Compacted (Hygiene)** | `1,219,089` | `1,463,235` | `1,313,362` |
| **Errors / Retries / Compactions / Watchdog** | `0` / `0` / `0` / `2` | `0` / `0` / `0` / `3` | `0` / `0` / `0` / `0` |
| **GPU & Engine `/metrics` Telemetry** | `unavailable` | `unavailable` | `unavailable` |
| **Archived Deliverables (Git LF)** | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/realistic-3d-flower.html) (`97.86 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/usage.json) · [settings](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_a_baseline/project_settings.sanitized.json) | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/realistic-3d-flower.html) (`105.35 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/usage.json) · [settings](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_b_loop2step/project_settings.sanitized.json) | [HTML](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/realistic-3d-flower.html) (`113.16 KB`) · [usage.json](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/usage.json) · [settings](examples/qwen4-strata-benchmark/v1.4.8-three-config/run_c_dflash2/project_settings.sanitized.json) |
- **A vs. B (Operator-intended Loop comparison):** Under the operator-intended Loop configuration, end-to-end throughput was `-38.51%` lower (`59.01 -> 36.29 tok/s`) and wall-clock runtime `+102.19%` longer (`2.02x`), alongside `+24.33%` more completion tokens and `+38.02%` more tool calls. *(Subject to Run A Loop caveat below.)*
- **A vs. C (Operator-intended DFlash2 comparison):** Under the operator-intended DFlash2 configuration, end-to-end throughput was `+24.95%` higher (`59.01 -> 73.73 tok/s`, `1.25x`) and wall-clock runtime `-8.23%` shorter (`-8.73 min`) despite `+14.66%` more completion tokens across `+53.65%` more tool calls, with `0` watchdog triggers. *(Inherits Run A baseline Loop caveat below.)*
- **B vs. C (Comparing two complete configurations):** Switching from Run B (`Loop On`) to Run C (`Loop Off + DFlash2`) reduced wall-clock time by `-54.61%` (`2.20x` faster) and raised end-to-end throughput by `+103.20%` (`2.03x`). Because both Loop and Drafting changed simultaneously, this compares two complete operating configurations rather than isolating DFlash2.
- **Evidence Limitations & Run A Caveat (`*`):** `N=1` per configuration; `lapo.benchmark_capture` was not active (no machine-captured GPU telemetry); Strata `/metrics` returned HTML (`strata_metrics_fetch.reason="html_proxy_response"`), so engine modes were not telemetry-observed. In **Run A**, Strata Desktop's top panel showed `LOOP (2 STEPS): Off` while the lower native panel displayed `Loop (2 steps): On` (UI screenshots were reviewed locally and are not bundled in the repo), so A vs. B and A vs. C represent operator-intended comparisons rather than conclusively verified causal isolation. Reported `tok/s` values measure end-to-end session completion throughput, not raw engine decoder speed.
---
## Historical Benchmark (`v1.4.7`, `N=1` per Operator-Declared Config): Qwen4 on Strata 0.2.29
Two unattended 9-phase builds of an interactive Three.js PBR 3D flower web app + PowerShell single-file bundler (`realistic-3d-flower.html`) were captured on identical hardware and LAPO settings:
- **Sample Size & Scope:** `N=1` per configuration (exploratory single-run comparison, not a statistically significant multi-trial benchmark).
- **Hardware:** NVIDIA GeForce RTX 4070 (12 GB VRAM), Intel Core i5-13600K, 32 GB RAM.
- **Engine & Model:** Strata App `0.2.29` / Control `0.1.78` / Engine `q4_lite 0.1.77` (`cuda`), `qwen4-35b-a3b-gsq-rco-iq3_xxs` (`512K` context).
- **Identical LAPO Config:** `reasoning_effort="xhigh"`, `temperature=1.0`, `seed=42`, `qwen4_sampling_profile=true`, `max_gen_tokens=65536`, `thought_watchdog_max_chars=131072` ([sanitized preset JSON](examples/qwen4-strata-benchmark/lapo_qwen4_xhigh_preset.json)).
- **Mode Telemetry Disclosure:** Because Strata Desktop's `/metrics` proxy returned HTML rather than JSON during these runs, `observed_runtime_mode` was **unavailable** (`strata_telemetry_delta: null`). The `Loop (2 steps)` vs. `DFlash2` labels below reflect **operator-declared configurations**, not independently observed engine telemetry.
| Metric | Run B — Operator-Declared `Loop (2 steps): On`, `Drafting: Off (MTP auto)` (`N=1`) | Run C — Operator-Declared `Drafting: DFlash2`, `Loop: Off` (`N=1`) | Notes / Definition |
| :--- | :--- | :--- | :--- |
| **Total Wall-Clock Runtime (9 Phases)** | `126.5 min` (`7587.84 s`) | `89.7 min` (`5381.88 s`) | `-36.8 min` (`-29.1%` / `1.41x` faster wall-clock) |
| **End-to-End Completion Throughput** | `~65.6 tok/s` | `~102.2 tok/s` | Derived `completion_tokens / elapsed_seconds` across the whole session (includes tool/verification time; **not** direct engine decode speed) |
| **API Requests / Tool Calls** | `236` / `306` | `187` / `236` | Recorded LAPO session counters |
| **Completion Tokens (Reasoning / Non-Reasoning)** | `497,464` (`367,320` exact = `73.84%` / `130,144`) | `550,024` (`425,421` est. = `77.35%` / `124,603`) | Reasoning included in completion |
| **Prompt KV Prefix Reuse** | `95.86%` (`9,884,185 / 10,310,601`) | `94.63%` (`7,309,285 / 7,724,258`) | `prompt_tokens_reused / prompt_tokens` from API usage |
| **LAPO Session Errors / Retries / Compactions** | `0` / `0` / `0` | `0` / `0` / `0` | Session counters only (does not prove visual/browser perfection) |
| **Thought Watchdog Triggers** | `0` | `2` (recovered cleanly) | Recovered without session errors |
| **GPU Temp / Power (Machine-Captured)** | `Not captured` | `Not captured` | `system_hardware_snapshot` was `null` in v1.4.7 `usage.json`; use `lapo.benchmark_capture` for sampled maxima in new runs |
| **Raw Archived Deliverables** | [`run_b_loop2step/realistic-3d-flower.html`](examples/qwen4-strata-benchmark/run_b_loop2step/realistic-3d-flower.html) (`102.7 KB`, [usage.json](examples/qwen4-strata-benchmark/run_b_loop2step/usage.json)) | [`run_c_dflash2/realistic-3d-flower.html`](examples/qwen4-strata-benchmark/run_c_dflash2/realistic-3d-flower.html) (`108.5 KB`, [usage.json](examples/qwen4-strata-benchmark/run_c_dflash2/usage.json)) | Unedited Phase 9 HTML + original historical `usage.json`; imports Three.js from `unpkg.com` (external CDN dependency, not fully offline) |
> **Artifact Validation & Caveats:** Running `python -m lapo.benchmark_artifacts validate --run-dir <dir> --expected-phases 9 --check-js-syntax` on both historical folders returns `passed_with_missing_evidence` (`Passed: 8 | Failed: 0 | Missing Evidence: 4`), confirming valid HTML shell, JSON `importmap`, inline ES module, `node --check` JS syntax (syntax-only, not browser/WebGL runtime testing), and disclosing external `unpkg.com` CDN dependencies plus missing v1.4.7 hardware/metrics sidecars. In manual visual review of the unedited HTMLs, **Run B** placed the UI hide button inside `#ui-panel` (refreshing restores it) with minor dewdrop clipping, while **Run C** placed `#toggle-ui` outside the panel with no visually obvious defects.
### Capturing & Validating Auditable Benchmark Evidence (v1.4.8+)
**Windows (PowerShell) — start optional read-only hardware/Strata sampler alongside a run (`Ctrl+C` to stop):**
```powershell
python -m lapo.benchmark_capture `
  --output-dir .\benchmark-evidence\run_c_dflash2 `
  --label run_c_dflash2 `
  --model-id qwen4-35b-a3b-gsq-rco-iq3_xxs `
  --declared-loop-mode off `
  --declared-drafting-mode dflash2 `
  --interval-seconds 1
```
**Linux — equivalent read-only sampler command:**
```bash
python3 -m lapo.benchmark_capture \
  --output-dir ./benchmark-evidence/run_c_dflash2 \
  --label run_c_dflash2 \
  --model-id qwen4-35b-a3b-gsq-rco-iq3_xxs \
  --declared-loop-mode off \
  --declared-drafting-mode dflash2 \
  --interval-seconds 1
```
**Finalize with finished `usage.json` + SHA-256 artifact hashes, then validate:**
```bash
python -m lapo.benchmark_capture --finalize-only --output-dir ./benchmark-evidence/run_c_dflash2 --label run_c_dflash2 --usage-json ./workspace/.orchestrator/usage.json --artifact ./workspace/realistic-3d-flower.html
python -m lapo.benchmark_artifacts validate --run-dir examples/qwen4-strata-benchmark/run_c_dflash2 --expected-phases 9 --check-js-syntax
```
## What's New in v1.4.6
- **Strata 0.2.29 Compatibility & Regression Coverage:** Verified component version separation (`app: 0.2.29`, `control: 0.1.77`, independent per-family `engine` versions, `mtp` and optional `dflash2` drafting, and `hotrod_qwen` `looper.v2`), 128-character custom model IDs, code fences emitted immediately after `</think>`, and `stream_options={"include_usage": True}` fallback.
- **Optional Deterministic `seed` (`RuntimeConfig`, CLI `--seed`, Settings Dialog):** Opt-in sampling seed sent to `/v1/chat/completions` only when explicitly set (never forced on third-party OpenAI-compatible servers), pairing with LAPO's explicit `temperature=0.15` for reproducible tool calls.
- **`search_text` Regex Hint:** Adds a non-breaking hint when a literal search returns 0 matches for a regex-like pattern, preventing wasted exploratory turns while keeping KV cache prefixes immutable.
- **Strata 0.2.29 Operational Notes:** Avoid sending concurrent Vision requests from another chat client to the same NVIDIA engine instance while a response is actively generating; if Strata crashes or is force-closed mid-generation, restart Strata and send one simple message before retrying an app update.
## What's New in v1.4.5
- **Telemetry Correctness & Missing-Counter Safety:** `_counter_delta_opt` never treats missing baselines as `0` and never clamps counter regressions to `0`, while preserving legitimate `0 -> 0` deltas and keeping single missing counters isolated.
- **Explicit Epoch Handling (`matched` / `reset` / `unknown`):** Normalized `strata_metrics_start` snapshots, prevented `None == None` false epoch matches when `since` is absent, and ensured resets never compute deltas against an empty baseline.
- **Accurate Report Status & Zero Hit-Rate Preservation:** Preserved `0.0` `hit_rate` values and normalized `experts_total` in final reports, restricted `availability="complete"` to verified core deltas + hardware telemetry, and added clear observations for `epoch_status=unknown`.
## What's New in v1.4.4
- **Capability-Driven Strata Inspection & Qwen4 Readiness:** Tri-state runtime capability detection (`supported` / `unsupported` / `unknown`) with explicit metadata sources, separate `app`/`control`/`engine`/`service` version reporting, exact-model matching, and Qwen4 OpenAI-API readiness checks without hard-coded context caps.
- **Optional Global & Per-Phase Reasoning Controls:** Validated, capability-gated `reasoning_effort` and `reasoning_budget_tokens` (`0` preserved explicitly, `inherit` omitted) across `RuntimeConfig`, `PhaseDefinition`, Desktop GUI, and CLI (`--reasoning-effort`, `--reasoning-budget-tokens`).
- **HotRod `looper.v2` Metrics & Per-Phase Telemetry:** Defensive JSON `/metrics` normalization, low-overhead phase-boundary telemetry (`phase_engine_telemetry`) with counter `since` reset detection, `Inference Engine & Resource Summary` in final reports, and strict privacy filtering.
- **Honest `LAPO Execution Profile` Presets & Read-Only Model Scan:** Clarified that LAPO profiles govern LAPO-side budgets/safeguards (preserving `STRATA_HOTROD_PROFILES` as an alias and warning when preset context exceeds server capacity), plus explicit user-invoked `Inspect Model Files...` / `lapo scan-model` diagnostics.
## What's New in v1.4.3

- **Full Desktop GUI & Hot-Reload Wiring for `write_compaction_min_chars`:** Added `Write Compact Min` to `SettingsDialog`, preserved custom values through `window_config_helpers.py` (`load` / `build` / `export`), and enabled mid-run hot-reload in `apply_live_settings`.
- **Strict `append_file` Content Validation:** Validates `content` via `_validate_required_str_param(..., allow_empty=True)` so missing, `null`, or non-string payloads return structured JSON errors instead of appending `'None'`.
- **GitHub Actions CI & Boundary Tests:** Added `.github/workflows/ci.yml` (Python 3.10–3.12 on Ubuntu & Windows + isolated wheel install smoke test) and `tests/test_v143_improvements.py` covering exact `4000` vs `4001` write compaction boundaries (`157 passed`).
- **Includes v1.4.2 & v1.4.1 Hardening:** Configurable write compaction threshold, uniform `list_skills`/`read_skill` `read_paths`, structured parameter validation, accurate `WRITE STATUS: PENDING` / `SUCCESS` receipts, and post-green worktree fingerprint checks.

---

## Quick Start

### 1. Install from Source

```bash
git clone https://github.com/Kingphoenix666/LAPO.git
cd LAPO---Local-Ai-Project-Orchestrator
pip install -e .
```

Or install a prebuilt `.whl` directly from [GitHub Releases](https://github.com/Kingphoenix666/LAPO/releases/tag/v1.5.0).

### 2. Launch LAPO

```bash
lapo   # -> lapo_app:main
```

### 3. Run the Test Suite

```bash
pytest -q
```

---

## Key Runtime Configuration (`RuntimeConfig`)

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `context_setting` | `"auto"` | Auto-detected engine context ceiling or explicit token budget (`64K`, `256K`, `512K`). |
| `compaction_threshold_pct` | `0.75` | Triggers full conversation compaction when active context reaches 75% of ceiling. |
| `write_compaction_min_chars` | `4000` | Minimum written file length before compacting `write_file` / `<file>` payloads in history (configurable in GUI & CLI, hot-reloadable). |
| `large_file_rewrite_min_bytes` / `min_lines` | `15360` / `300` | Threshold above which full `write_file` rewrites are guarded in favor of `multi_patch_file`. |
| `max_same_file_edits` / `max_read_probe_streak` | `4` / `6` | Anti-thrashing and read/probe stall guard thresholds. |
| `terminal.profile` | `"restricted"` | Execution policy: `restricted`, `approved_full_access`, or `trusted_full_access`. |
| `terminal.locked_file_policy` | `"auto_restore"` | Handling of locked-file mutations during terminal commands (`auto_restore`, `warn_only`, `quarantine`). |
| `backup.periodic_interval_value` | `30` min | Interval for periodic workspace snapshots alongside mandatory phase milestones. |
| `primary_proxy` / `fallback_proxy` | `None` | Automatic TCP-probed proxy failover for subprocesses while bypassing loopback/private LAN API hosts. |

---

## Workspace State Layout

```text
<workspace>/
└── .orchestrator/
    ├── project_settings.json       # Per-project runtime settings (no secrets)
    ├── phase_execution_plan.json   # Phase goals, verification commands & status
    ├── locks.json                  # Locked files owned by completed phases
    ├── journal.json                # Resumable conversation history
    ├── state.json                  # Active phase & session checkpoint
    ├── usage.json                  # Token & compaction savings ledger
    ├── backups/                    # Automatic per-file edit backups
    ├── logs/                       # Offloaded long terminal command outputs
    └── reports/                    # Phase verification & audit artifacts
```

---

## Compatibility

Works with any **OpenAI-compatible `/v1/chat/completions` endpoint**, including **Strata Engine**, **llama.cpp server**, **Ollama**, and **LM Studio**.

---

<!-- LAPO_V150_LAYA_START -->
## Laya Supervision Layer (v1.5.0)
LAPO v1.5.0 introduces an optional, locally hosted **Laya Supervisor** sidecar that provides calibrated supervisory decisions alongside Qwen4 without requiring modifications to Strata in the tested integration (`Strata engine 0.1.79` / `app 0.2.31`).
### Responsibility Boundaries
- **Qwen4 (Primary LLM):** Remains responsible for reasoning, code generation, debugging, and project edits on GPU.
- **Laya (Supervisory Decision Engine):** Runs on CPU in an isolated virtual environment (`.venv_laya`) and returns structured task-complexity and PowerShell risk/outcome decisions over loopback HTTP. Laya does **not** replace Qwen4 and does **not** generate or verify code.
- **LAPO (Orchestrator & Policy Authority):** Remains responsible for phase orchestration, file locking, verification, backup/rollback, audit logs, and final policy enforcement.
### 1. Supervision Modes
| Mode | Behavior | Effect on Qwen4 & Terminal | Recommended Use |
| :--- | :--- | :--- | :--- |
| **`disabled`** *(default)* | Laya is off; no sidecar is started. | None (standard LAPO behavior). | Default for all existing workflows. |
| **`shadow`** | Observe-only mode. Logs decisions to `.orchestrator/logs/laya_supervision.jsonl`. | **Never changes** `reasoning_effort` and **never blocks** commands. | Verifying sidecar health and auditing decisions before enabling active control. |
| **`active`** | Applies opt-in supervisory policies (effort mapping and/or PowerShell escalation/blocking). | Scales Qwen4 `reasoning_effort` per phase and adds supervisory checks around PowerShell execution. | Workloads where adaptive effort and terminal auditing are desired. |
### 2. Isolated Sidecar Setup
Keep Laya in its own virtual environment so its dependencies remain isolated from LAPO's main Python runtime. `tools/laya_sidecar/server.py` uses Python's standard-library `ThreadingHTTPServer` and calls `laya.Agent(vegaml=True, device=self.device)`.
```powershell
# 1. Create an isolated Python 3.11 virtual environment inside the LAPO directory
py -3.11 -m venv .venv_laya
# 2. Install pinned CPU sidecar dependencies (verified environment)
.\.venv_laya\Scripts\pip.exe install -r tools\laya_sidecar\requirements.txt
```
- **Tested environment:** Python `3.11.9`, `laya 0.6.0`, `vegaml 0.20.8`, `torch 2.15.0+cpu`, `transformers 5.27.1`, default Vega repository `nandakishorm/vega-U`. Other compatible versions may work, though only this combination was tested for v1.5.0.
- **Calibration artifact:** Bundled at `tools/laya_sidecar/artifacts/cal_combined.json` (a directory bundle containing `calibration.json`, `heads.npz`, and `manifest.json`).
- **Packaging note (Wheel vs Sidecar):** The PyPI-style wheel (`local_ai_project_orchestrator-1.5.0-py3-none-any.whl`) and sdist (`.tar.gz`) include the LAPO core, GUI/CLI, and `lapo/supervision` client, while intentionally excluding the ~16 MB `tools/laya_sidecar/` runtime and calibration weights to keep core installs lightweight. To run the optional local Laya sidecar, use a source checkout or extract the companion `laya-sidecar-v1.5.0.zip` asset from the GitHub Release.
### 3. Configuration, Defaults & Security Boundaries
| Setting (`LayaConfig`) | Code Default | Tested Active Profile | Notes |
| :--- | :--- | :--- | :--- |
| `mode` | `"disabled"` | `"active"` | Loopback-only (`127.0.0.1` / `localhost`). |
| `base_url` | `http://127.0.0.1:47910` | `http://127.0.0.1:47910` | Non-loopback URLs are rejected by validation. |
| `timeout_s` / `health_timeout_s` | `8.0` / `2.5` | `20.0` / `2.5` | `15`–`20 s` is recommended on CPU for initial warm-up. |
| `device` / `cpu_threads` | `"cpu"` / `4` | `"cpu"` / `4` | Keeps GPU VRAM dedicated to the primary LLM. |
| `auto_start` | `false` | `true` | Automatically starts/stops the isolated sidecar subprocess. |
| `apply_reasoning_control` | `false` | `true` | Opt-in (`active` mode only). |
| `allow_certain_review_effort` | `false` | `true` | Opt-in: required for effort mapping when calibration returns `route="review"`. |
| `apply_powershell_guard` | `true` | `true` | Adds pre/post supervisory checks with in-memory pre-check caching. |
| `block_destructive` | `false` | `false` | **Disabled by default.** Only hard-blocks reliable `auto` + `BLOCK` decisions when explicitly enabled. |
| `skip_clean_ps_post` | `false` | `true` | When enabled, clean `exit_code=0` commands with empty `stderr` skip the post-check call. |
| `effort_map` | `low / medium / high / xhigh` | `medium / medium / high / xhigh` | Maps `SIMPLE / NORMAL / COMPLEX / CRITICAL` to Qwen4 `reasoning_effort`. |
**Security & Fallback Guarantees:**
- Laya is an **additional supervisory signal**; LAPO's deterministic terminal policy (`restricted` / `approved_full_access` / `trusted_full_access`, allowlists, and lock protection) remains authoritative.
- Destructive/privileged command hard-blocking is **off by default** (`block_destructive=false`); when off, high-risk Laya assessments escalate risk and force approval rather than hard-blocking.
- If the sidecar is unavailable, times out, or returns an invalid payload, LAPO falls back safely to baseline behavior and **never** silently authorizes commands that deterministic LAPO policy would restrict.
- Optional `X-Laya-Token` secrets are never persisted in `UserSettings` safe exports.
### 4. GUI & CLI Usage
**Desktop GUI (`py -3.11 -m lapo.cli gui`):**
1. Open **Settings -> Laya Supervision**.
2. Set **Mode** to `shadow` (observe only) or `active`, set **Timeout (s)** to `20.0`, and check **Auto-start isolated CPU sidecar subprocess**.
3. Click **Auto-Detect Local LAPO Sidecar Paths** to fill `.venv_laya\Scripts\python.exe`, `tools\laya_sidecar\server.py`, and `tools\laya_sidecar\artifacts\cal_combined.json`.
4. Choose your opt-in Active policies and effort map, then click **Apply & Save**. The footer badge displays the active state (e.g., `Laya: Active (Effort+PS-Guard)` or `Laya: Shadow`).
**Terminal CLI (Active Mode example):**
```powershell
py -3.11 -m lapo.cli run `
  --workspace .\path\to\workspace `
  --model qwen4-35b-a3b-gsq-rco-iq3_xxs `
  --laya-mode active `
  --laya-auto-start `
  --laya-timeout 20 `
  --laya-sidecar-python .\.venv_laya\Scripts\python.exe `
  --laya-sidecar-script .\tools\laya_sidecar\server.py `
  --laya-calibration .\tools\laya_sidecar\artifacts\cal_combined.json `
  --laya-apply-reasoning `
  --laya-allow-certain-review `
  --laya-skip-clean-ps-post
```
**Terminal CLI (Shadow Mode — observe & log only):**
```powershell
py -3.11 -m lapo.cli run `
  --workspace .\path\to\workspace `
  --model qwen4-35b-a3b-gsq-rco-iq3_xxs `
  --laya-mode shadow `
  --laya-auto-start `
  --laya-timeout 20 `
  --laya-sidecar-python .\.venv_laya\Scripts\python.exe `
  --laya-sidecar-script .\tools\laya_sidecar\server.py `
  --laya-calibration .\tools\laya_sidecar\artifacts\cal_combined.json
```
> CLI flags available: `--laya-mode`, `--laya-url`, `--laya-timeout`, `--laya-token`, `--laya-auto-start`, `--laya-sidecar-python`, `--laya-sidecar-script`, `--laya-calibration`, `--laya-apply-reasoning`, `--laya-allow-certain-review`, `--laya-block-destructive`, and `--laya-skip-clean-ps-post`.
### 5. Validation & Benchmark Results
Actual effectiveness depends on the primary model, inference server, calibration data, workload structure, and configuration. Full methodology, per-task evaluator results, exclusions, and limitations are documented in **[the Laya validation and benchmark report](docs/benchmarks/laya-validation.md)**.

#### SWE-bench Live — Paired A/B Evaluation (`N=5`, all `GOLD=PASS`)

> **Headline:** Official resolution was **4/5 (80%) with Laya ON** versus **2/5 (40%) with Laya OFF** — a descriptive gain of **2 tasks / 40 percentage points** on this five-task sample.

```mermaid
xychart-beta
    title "Official resolved rate — 5 verified tasks"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Resolved (%)" 0 --> 100
    bar [40, 80]
```

| Aggregate metric | Laya OFF | Laya ON | Change |
| :--- | ---: | ---: | ---: |
| **Official resolved rate** | `2/5 (40.0%)` | `4/5 (80.0%)` | **+40 pp** |
| **Total wall-clock** | `101.8 min` | `81.7 min` | **−19.7%** |
| **Reasoning tokens** | `323,293` | `137,250` | **−57.5%** |
| **Cumulative prompt tokens** | `12.10M` | `13.41M` | **+10.8%** |
| **Model requests** | `273` | `299` | **+9.5%** |

**Task outcomes:** `openai-agents-js` PASS/PASS · `less.js` FAIL/PASS · `preact` FAIL/PASS · `base-ui` FAIL/FAIL · `adm-zip` PASS/PASS.

**Interpretation & caveats:**
- The paired outcomes were **2 wins for Laya ON, 0 wins for Laya OFF, and 3 ties**. This is promising directional evidence, but five task pairs are not enough to establish a statistically conclusive or universal improvement.
- Run B's total includes **598.96 s (~10 min) of measured Laya CPU sidecar time**. The aggregate wall-clock gain is therefore net of that overhead.
- Prompt tokens and model requests increased even as reasoning tokens fell; the reduction applies to reasoning tokens, not every token or request metric.
- Task 08 (`mui__base-ui-2591`) was **59.0% slower** with Laya ON because a LAPO v1.5.0 strict `json_validate` gate rejected legitimate JSONC files and caused repeated Phase 1 gate attempts. This exposed a separate orchestrator issue; it is documented with a proposed fix in the full report.
- Task 09 shows the short-task trade-off: measured sidecar latency outweighed reasoning-time savings on a task lasting about four minutes.

These results compare the tested **Laya-enabled LAPO policy profile** against fixed `xhigh`; they do not isolate effort mapping from the accompanying PowerShell supervision, and they apply only to the tested LAPO/Qwen4/Strata configuration.

#### Earlier workload-specific experiments (preliminary)
- **Flower (9-phase Three.js workload, `N=1` controlled comparison):** In one internal controlled run on `qwen4-35b-a3b-gsq-rco-iq3_xxs` (Strata `0.1.79`), Laya Active reduced wall-clock time by **63.5%** (8,376 s -> 3,061 s), reasoning tokens by **92.7%** (421,611 -> 30,801), and completion tokens by **75.7%** (559,135 -> 136,096), with **0** thought-watchdog triggers vs **2** in baseline. These are workload-specific preliminary results from one run, not universal guarantees.
- **OpsDesk (independent 9-phase non-Flower web app, Active run only):** Completed all 9 phases in 2,310.6 s with 0 retries/errors/watchdogs, 95.7 s total real CPU sidecar overhead (4.1% of wall-clock across 58 uncached sidecar calls, 0 timeouts), and **86/86 passing Node.js unit and static-contract tests** (`node --test tests/opsdesk.test.mjs`). **Important limitation:** Browser interaction testing was **not** passed — manual testing found that the New Incident UI action did not work (also observed in an independent reference build; root cause not yet isolated), browser CSV export remains unverified, and a known CSV date-header case-mismatch defect exists in the generated app. Browser E2E validation (e.g., Playwright) remains future work.
<!-- LAPO_V150_LAYA_END -->

---

<!-- LAPO_ROADMAP_START -->
## Roadmap (Upcoming Releases)
The following capabilities are planned for upcoming post-v1.5.0 releases (**not** included in v1.5.0):
- **MCP Server Integration (Upcoming Feature):** First-class **Model Context Protocol (MCP) Server** support to expose LAPO's phase state, file locks, reports, and verification tools to external IDE agents. Target four-layer architecture:
  - **Qwen4** — Executor (primary coding & reasoning LLM)
  - **Laya** — Supervisor (structured complexity & safety decision engine)
  - **LAPO** — Orchestrator & Policy Authority (phase control, locking, verification, recovery)
  - **MCP Server** — Standardized external gateway for IDE agents and tool ecosystems
- **Expanded Laya Calibration & Benchmarks:** Broader calibration datasets for `task_supervision` and `powershell_pre` (moving more predictions onto fitted `auto` confidence bands) plus multi-trial (`N>1`) benchmark repeatability.
- **Automated Browser E2E Validation:** Playwright-based end-to-end verification suites for generated web applications (including OpsDesk UI and CSV round-trip checks).
<!-- LAPO_ROADMAP_END -->
