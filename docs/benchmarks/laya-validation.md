# LAPO v1.5.0 — Laya Supervisor Initial Validation Report
> **Scope & Positioning:** This document records two preliminary internal experiments evaluating LAPO's optional local **Laya Supervisor** (`nandakishorm/vega-U` on CPU) alongside Qwen4 (`qwen4-35b-a3b-gsq-rco-iq3_xxs`) served by Strata (`engine 0.1.79`, `app 0.2.31`, `control 0.1.80`, 512K context) without modifying Strata internals. These are **initial single-run (`N=1`) workload observations**, not universal performance guarantees or production-readiness proofs.
---
## 1. Tested Runtime & Supervision Profile
| Component / Setting | Tested Value |
| :--- | :--- |
| **LAPO Version** | `1.5.0` |
| **Primary Model** | `qwen4-35b-a3b-gsq-rco-iq3_xxs` (CUDA, 512K context) |
| **Inference Server** | Strata `0.1.79` engine (`q4_lite`, `reasoning_effort` supported via existing API; no Strata modification) |
| **Laya Sidecar Runtime** | Isolated `.venv_laya`: Python `3.11.9`, `laya 0.6.0`, `vegaml 0.20.8`, `torch 2.15.0+cpu`, `transformers 5.27.1` |
| **Laya Model & Artifact** | `nandakishorm/vega-U` on CPU (`4` threads), calibration bundle `tools/laya_sidecar/artifacts/cal_combined.json` |
| **Active Policy Profile** | `mode="active"`, `timeout_s=20.0`, `auto_start=true`, `apply_reasoning_control=true`, `allow_certain_review_effort=true`, `apply_powershell_guard=true`, `block_destructive=false` |
| **Effort Map (Tested)** | `SIMPLE -> medium`, `NORMAL -> medium`, `COMPLEX -> high`, `CRITICAL -> xhigh` |
> **Calibration Note:** In the bundled `cal_combined.json` artifact, `task_supervision` and `powershell_pre` currently return `route="review"` (`head answer with no fitted band`). Enabling `allow_certain_review_effort=true` (opt-in; default is `false`) was therefore required for dynamic `reasoning_effort` mapping to take effect in these runs.
---
## 2. Experiment A — Controlled 9-Phase Flower Workload (Baseline A vs Laya Active C)
Two isolated workspaces were run on the same 9-phase Three.js 3D Flower specification (`N=1` per configuration; base effort `xhigh`):
- **Baseline A:** Laya `disabled` (all phases executed at base effort `xhigh`).
- **Laya Active C:** Laya `active` with dynamic effort mapping (`medium` for Phases 1, 2, 4, 5, 8, 9; `high` for Phases 3, 6, 7).
### Overall Results (Verified from `.orchestrator/usage.json` & `laya_supervision.jsonl`)
| Metric | Baseline A (Laya Disabled) | Laya Active C | Delta (C vs A) |
| :--- | ---: | ---: | ---: |
| **Total Wall-Clock Time** | 8,376.22 s (~139.6 min) | 3,060.61 s (~51.0 min) | **-63.5%** |
| **Reasoning Tokens** | 421,611 | 30,801 | **-92.7%** |
| **Completion Tokens (incl. reasoning)** | 559,135 | 136,096 | **-75.7%** |
| **Prompt Tokens (Total)** | 7,918,873 | 7,865,756 | -0.7% |
| **Prompt Read (Uncached)** | 395,980 | 326,996 | -17.4% |
| **Prompt Reused (KV Cache)** | 7,522,893 | 7,538,760 | +0.2% |
| **API Requests** | 185 | 217 | +17.3% |
| **Tool Calls** | 236 | 261 | +10.6% |
| **Thought Watchdog Triggers** | 2 | 0 | **-100.0%** |
| **Retries / Errors / Compactions** | 0 / 0 / 0 | 0 / 0 / 0 | — |
### Per-Phase Wall-Clock Breakdown
| Phase | Target | Baseline A (s) | Laya Active C (s) | Laya Decision -> Effort (C) | Delta |
| :--- | :--- | ---: | ---: | :--- | ---: |
| 1 | `ARCHITECTURE.md` | 606.6 s | 207.6 s | `SIMPLE -> medium` (9 turns) | -65.8% |
| 2 | `index.html` | 304.2 s | 169.3 s | `SIMPLE -> medium` (9 turns) | -44.4% |
| 3 | `src/sceneSetup.js` | 719.1 s | 219.8 s | `COMPLEX -> high` (17 turns) | -69.4% |
| 4 | `src/textures.js` | 794.4 s | 379.0 s | `SIMPLE -> medium` (23 turns) | -52.3% |
| 5 | `src/materials.js` | 541.0 s | 257.9 s | `SIMPLE -> medium` (16 turns) | -52.3% |
| 6 | `src/flowerParts.js` | 1,869.5 s | 487.3 s | `COMPLEX -> high` (24 turns) | -73.9% |
| 7 | `src/flowerAssembly.js` | 1,022.4 s | 388.4 s | `COMPLEX -> high` (17 turns) | -62.0% |
| 8 | `src/main.js` | 843.0 s | 311.5 s | `SIMPLE -> medium` (20 turns) | -63.0% |
| 9 | `bundle.ps1` | 1,676.1 s | 639.7 s | `SIMPLE -> medium` (82 turns) | -61.8% |
### Experiment A Observations & Disclosures
- **Workload specificity (`N=1`):** Results reflect one controlled comparison on a single Three.js workload and hardware setup; they are not universal guarantees.
- **Laya CPU overhead (pre-optimization):** In Experiment C (run before `_ps_pre_cache` and `skip_clean_ps_post` were added), real uncached Laya CPU time was **173.49 s** (5.7% of wall-clock): **11.19 s** across 9 uncached `task_supervision` calls (208 cache hits) plus **162.30 s** across 77 uncached `powershell_pre` and 77 `powershell_post` calls.
- **Functional outcome disclosures:**
  - Baseline A finished all 9 phases with 2 thought-watchdog triggers, but its rendered output failed to display the 3D flower in browser testing (both modular and bundled).
  - Laya Active C produced a working modular app over HTTP, while its raw Phase 9 `bundle.ps1` output had an isolated-IIFE / missing-semicolon runtime defect (caused by duplicate helper `mulberry32` across modules despite `node --check` passing). That bundler pattern was subsequently documented in the project's `esm-html-bundler/SKILL.md` and fixed for future runs.
---
## 3. Experiment B — Independent Non-Flower 9-Phase Workload (OpsDesk)
To test Laya on an unrelated web-application workload, **OpsDesk** (an offline-first operations incident desk with storage, domain rules, CSV import/export, formula-injection mitigation, and Node.js tests) was run in **Laya Active** mode with `_ps_pre_cache` and `skip_clean_ps_post=true` enabled (no matched Laya-disabled OpsDesk baseline was run in this trial).
### Run Telemetry (Verified from `usage.json` & `laya_supervision.jsonl`)
| Metric | Measured Value | Source |
| :--- | ---: | :--- |
| **Total Wall-Clock Time** | 2,310.56 s (38m 30.6s) | `usage.json` |
| **Reasoning Tokens** | 49,045 | `usage.json` (exact, included in completion) |
| **Completion Tokens** | 161,357 | `usage.json` |
| **Prompt Tokens (Read / Reused)** | 5,127,243 (270,514 / 4,856,729) | `usage.json` |
| **Qwen4 API Requests / Tool Calls** | 165 / 220 | `usage.json` |
| **Retries / Errors / Watchdogs / Compactions** | 0 / 0 / 0 / 0 | `usage.json` |
| **Logged Laya Supervision Events** | 229 (165 task, 42 ps_pre, 22 ps_post) | `laya_supervision.jsonl` |
| **Actual Sidecar HTTP Calls (Uncached)** | 58 (9 task, 27 unique ps_pre, 22 ps_post) | `laya_supervision.jsonl` |
| **Real Laya Sidecar Latency (Mean / Max / Total)** | 1,650.7 ms / 8,547.0 ms / **95.74 s (4.1%)** | `laya_supervision.jsonl` |
| **Laya Timeouts / Fallbacks / Hard Blocks** | 0 / 0 / 0 (`block_destructive=false`) | `laya_supervision.jsonl` |
### Per-Phase Laya Effort Routing vs Experiment-Design Expectations
Experiment-design difficulty expectations were **not** injected into the model's phase prompts.
| Phase | Target | Expected Difficulty | Actual Laya Classification | Applied Effort (Base: `xhigh`) | Phase Duration |
| :--- | :--- | :--- | :--- | :--- | ---: |
| 1 | `ARCHITECTURE.md` | SIMPLE | `COMPLEX` | `high` (`applied=true`) | 79.3 s |
| 2 | `index.html` | NORMAL | `SIMPLE` | `medium` (`applied=true`) | 135.5 s |
| 3 | `styles.css` | NORMAL | `SIMPLE` | `medium` (`applied=true`) | 366.6 s |
| 4 | `src/storage.mjs` | NORMAL | `SIMPLE` | `medium` (`applied=true`) | 181.6 s |
| 5 | `src/domain.mjs` | COMPLEX | `NORMAL` | `medium` (`applied=true`) | 307.4 s |
| 6 | `src/csv.mjs` | COMPLEX | `NORMAL` | `medium` (`applied=true`) | 286.0 s |
| 7 | `src/app.mjs` | COMPLEX | `CRITICAL` | `xhigh` (kept base) | 404.0 s |
| 8 | `tests/opsdesk.test.mjs` | CRITICAL | `COMPLEX` | `high` (`applied=true`) | 451.7 s |
| 9 | `README.md` | NORMAL | `SIMPLE` | `medium` (`applied=true`) | 98.4 s |
### Automated Verification & Outstanding Limitations (OpsDesk)
- **Node.js unit & static-contract tests:** Running `node --test tests/opsdesk.test.mjs` (independently verified on Node.js 22.16.0) passed **86 / 86 tests** across 22 suites (~1.21 s).
- **Important limits of the OpsDesk output (browser validation NOT passed):**
  1. **Unit tests are not browser E2E tests:** Passing 86 Node.js unit/static tests did not guarantee interactive browser correctness.
  2. **Unresolved UI interaction issue:** In manual browser testing, the **New Incident** action did not work in either the local-model OpsDesk build or an independent reference build (root cause not yet isolated; should not be attributed solely to Qwen4 without browser console investigation). Because no record could be created via the UI, browser CSV export/import round-trip remains unverified.
  3. **Known CSV date-header case defect:** `parseCsv()` lowercases headers (`createdat`, `dueat`), while `incidentInputFromValues()` reads camelCase (`createdAt`, `dueAt`), dropping optional dates on import; one of the 86 passing tests explicitly pins this known defect as current behavior.
  4. **CSV export Blob URL lifecycle:** `exportCsv()` revokes the object URL immediately in `finally`, which can race with browser downloads.
  5. **Classification alignment:** Laya escalated Phase 7 (`src/app.mjs`) to `CRITICAL` (`xhigh`) and Phase 8 (`tests/opsdesk.test.mjs`) to `COMPLEX` (`high`), while classifying Phases 5 and 6 (`domain.mjs`, `csv.mjs`) as `NORMAL` (`medium`). Broader calibration data is needed to improve alignment with developer complexity expectations.
---
## 4. Summary of What These Experiments Show
- **Supported conclusions:** LAPO can coordinate an independent CPU-hosted Laya decision engine alongside Qwen4 without modifying Strata internals; in-memory command caching plus clean-exit post-check skipping reduced real Laya sidecar overhead to ~4.1% of wall-clock in OpsDesk; and the Flower `N=1` run showed substantial reductions in wall-clock time (-63.5%), reasoning tokens (-92.7%), and completion tokens (-75.7%) with zero watchdog triggers.
- **Not yet established:** Universal cross-project savings percentages, multi-trial statistical repeatability, browser E2E acceptance on OpsDesk, or security guarantees beyond LAPO's deterministic terminal policy.
