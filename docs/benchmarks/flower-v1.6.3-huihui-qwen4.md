# LAPO v1.6.3 — 9-Phase 3D Flower Benchmark & Hotfix Live Verification Report

> **Scope & Positioning:** This report documents an unattended 9-phase Three.js 3D Flower build (`N=1`) executed with `huihui-ai/Huihui-Qwen4-35B-A3B-abliterated-GGUF` (`qwen4-35b-a3b-custom-huihui-iq3-xxs`) on **Strata `0.2.38` / Control `0.1.90` / Engine `0.1.89`** with **Laya `0.6.0` (active)**, followed by live verification of the **LAPO `v1.6.3` Hotfix** (`state_dir` fallback & MCP registry sync) against the same workspace. Results are single-run (`N=1`) workload telemetry and should not be treated as universal guarantees.

---

## 1. Runtime & Hardware Environment

| Component / Setting | Measured Value |
| :--- | :--- |
| **Workload** | 9-Phase Hyper-Realistic 3D Flower Web App (`ARCHITECTURE.md` → `bundle.ps1`) |
| **Plan ID** | `sha256:a586a9c506bc31cb575156ae` |
| **Run Window (UTC)** | `2026-12-23T15:30:27Z` → `2026-12-23T16:28:54Z` (`58.45 min`) |
| **Primary Model** | `qwen4-35b-a3b-custom-huihui-iq3-xxs` (`huihui-ai/Huihui-Qwen4-35B-A3B-abliterated-GGUF`, Strata pack) |
| **Strata Stack** | App `0.2.38` · Control `0.1.90` · Engine `0.1.89` (`qwen4` family) |
| **Context & Engine Config** | `524,288` (`512K`) context · `kv: int8` · `drafting: dflash2` · `5,193 / 10,240` resident expert slots (`5,838 MiB`) |
| **Laya Sidecar** | `laya 0.6.0` (`mode="active"`) · `vegaml 0.20.8` · `torch 2.15.0+cpu` · `nandakishorm/vega-U` (CPU, 4 threads, `calibration_loaded=true`) |
| **Hardware Snapshot** | Intel Core i5-13600K (`57.6%` CPU) · NVIDIA GeForce RTX 4070 (`12.74 / 12.88 GB` VRAM, `94.0%` util, `56.0°C`, `120.4 W`, PCIe Gen 4) · `29.27 / 34.11 GB` RAM |

---

## 2. Aggregate Execution & Engine Telemetry

All figures below were retrieved directly via LAPO v1.6.3 MCP (`lapo_get_usage` and `lapo_get_report`) from `.orchestrator/usage.json` and `.orchestrator/reports/final_report.json`.

| Metric | Measured Value |
| :--- | ---: |
| **Completed Phases** | **9 / 9** (`auto_verified`, `43` SHA-256 locked files) |
| **Total Wall-Clock Duration** | **3,506.94 s** (`58.45 min`) |
| **Model Requests / Tool Calls** | `224` requests · `293` tool calls |
| **Errors / Retries / Compactions** | `0` / `0` / `0` |
| **Thought Watchdog Triggers** | `2` |
| **History Chars Compacted** | `948,337` |
| **Prompt Tokens (Strata Delta)** | `12,139,567` (`414,546` new read · `11,725,021` reused) |
| **KV Prefix Prompt Reuse** | **96.59%** |
| **Completion Tokens (incl. Reasoning)** | `316,266` (`203,882` estimated reasoning tokens; Strata output delta `320,842`) |
| **Weighted Decode Speed** | **116.25 tok/s** |
| **Speculative Drafting (`dflash2`)** | `195,964 / 316,004` accepted (**62.01%**) |
| **MoE Expert Cache Hit Rate** | **94.0%** |
| **Automated Project Tests** | **65 / 65 PASSED** (`python -m unittest discover` + Node ESM runtime harnesses + `node --check`) |
| **Final Deliverable** | `realistic-3d-flower.html` (`89.2 KB`, UTF-8 no BOM, standalone single-file bundle) |

---

## 3. Per-Phase Telemetry Breakdown

| Phase | Target | Duration (s) | Prompt Delta | Reused Delta | Output Delta | Decode (tok/s) | Draft Accept | Expert Hit |
| :---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | `ARCHITECTURE.md` | 59.7 s | 42,805 | 28,874 | 5,110 | 129.41 | 59.94% | 93.9% |
| 2 | `index.html` | 69.3 s | 115,504 | 104,907 | 5,595 | 126.93 | 65.19% | 94.0% |
| 3 | `src/sceneSetup.js` | 654.8 s | 1,280,264 | 1,237,149 | 69,510 | 118.31 | 63.49% | 94.5% |
| 4 | `src/textures.js` | 300.3 s | 999,313 | 956,355 | 25,268 | 114.07 | 61.30% | 94.5% |
| 5 | `src/materials.js` | 199.1 s | 919,933 | 881,183 | 14,389 | 109.42 | 62.40% | 94.1% |
| 6 | `src/flowerParts.js` | 771.2 s | 1,467,870 | 1,409,451 | 85,541 | 123.88 | 62.34% | 94.1% |
| 7 | `src/flowerAssembly.js` | 806.1 s | 4,777,315 | 4,686,980 | 70,217 | 108.36 | 61.29% | 94.2% |
| 8 | `src/main.js` | 320.8 s | 1,469,609 | 1,404,602 | 26,725 | 111.04 | 61.08% | 94.4% |
| 9 | `bundle.ps1` | 325.5 s | 1,066,954 | 1,015,520 | 18,487 | 118.06 | 59.50% | 94.0% |

---

## 4. Laya Sidecar Supervision Summary

| Laya Metric | Measured Value |
| :--- | ---: |
| **Uncached Sidecar Calls / Cache Hits** | `88` calls (`9` task, `41` ps_pre, `38` ps_post) · `232` cache hits |
| **Sidecar Errors / Timeouts / Malformed** | `0` / `0` / `0` |
| **Total Sidecar Latency** | `101.91 s` (**2.9%** of total wall-clock; avg `1,158.0 ms`) |
| **Reasoning Overrides Applied** | `114` (`SIMPLE`: `114`, `COMPLEX`: `110`) |
| **PowerShell Decisions** | `ALLOW`: `51` · `REVIEW`: `6` · `REQUIRE_USER_APPROVAL`: `1` · `0` hard blocks |

---

## 5. Historical Flower Comparison Context

For continuity with earlier Flower evaluations in [`docs/benchmarks/laya-validation.md`](laya-validation.md):

| Run | LAPO / Engine | Model | Laya | Duration | Prompt Reuse | Reasoning Tokens | Errors / Retries |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | :---: |
| **v1.5.0 Baseline A** | `1.5.0` / Strata `0.1.79` | `qwen4-35b-a3b-gsq-rco-iq3_xxs` | Disabled | `139.6 min` | `95.00%` | `421,611` | `0 / 0` |
| **v1.5.0 Laya Active C** | `1.5.0` / Strata `0.1.79` | `qwen4-35b-a3b-gsq-rco-iq3_xxs` | Active | `51.0 min` | `95.84%` | `30,801` | `0 / 0` |
| **v1.6.3 Hotfix Run (This Report)** | `1.6.2→1.6.3` / Strata `0.1.89` | `qwen4-35b-a3b-custom-huihui-iq3-xxs` | Active | `58.45 min` | **96.59%** | `203,882` (est.) | `0 / 0` |

> **Comparison Disclosure:** The v1.6.3 run used a different model variant (`huihui-ai` abliterated pack), a newer Strata stack (`0.2.38` / `0.1.89` with `dflash2` drafting), and expanded offline Node/Python test harnesses (`65` tests, including automatic top-level identifier collision renaming in `bundle.ps1`). Automated contract, syntax, and runtime-stub tests passed (`65/65`), while visual on-screen rendering in a browser remains an operator-side check.

---

## 6. v1.6.3 Hotfix Live Verification on This Workspace

This workspace also served as the live verification target for the **LAPO `v1.6.3` Hotfix** (`lapo/config.py`, `lapo/mcp/service.py`, `lapo/mcp/manager.py`):

- **Before v1.6.3:** An empty external `state_dir` pinned in `mcp_registry.json` caused `lapo_get_usage`, `lapo_get_report`, and `lapo_get_phase_plan` to return `exists: false` even though all telemetry and reports were present in `<workspace>/.orchestrator/`.
- **After v1.6.3:** Restarting the MCP server on `1.6.3` automatically resolved `state_dir` to `<workspace>/.orchestrator/` and returned complete live responses for `lapo_get_status` (`9/9` phases, `43` locks), `lapo_get_usage` (`exists: true`), `lapo_get_report` (`final_report.json` & `final_report.md`), and `lapo_get_phase_plan` (`exists: true`).
