# LAPO v1.5.0 — Laya Supervisor Validation & Benchmark Report
> **Scope & Positioning:** The primary and most recent controlled evaluation in this report is the five-task paired A/B comparison using the official `SWE-bench-Live/MultiLang` Docker harness. Earlier Flower and OpsDesk experiments are retained as supplemental workload evidence, not removed; their settings and limitations are reported separately. All results are workload-specific and should not be treated as universal performance guarantees or production-readiness proofs.
---
## 1. Primary Benchmark — SWE-bench Live Paired A/B Evaluation

This experiment evaluates the **LAPO v1.5.0 + Qwen4 + Strata** workflow with Laya supervision disabled versus enabled, using the official Docker-based [`microsoft/SWE-bench-Live`](https://github.com/microsoft/SWE-bench-Live) evaluator and five tasks whose reference (GOLD) patches passed verification.

> **Primary result:** Laya ON resolved **4/5 tasks (80.0%)**, versus **2/5 (40.0%)** with Laya OFF — a descriptive increase of **2 tasks / 40 percentage points**. Across the same five paired tasks, total wall-clock time fell by **19.7%** and reasoning tokens fell by **57.5%**. This is a promising controlled result, not a statistically conclusive or universal performance claim.

### 1.1 Experimental Design

Each task was run once in each condition from an isolated workspace. The tested LAPO version, model, inference settings, phase prompts, task specification, and turn budget were held constant; the Laya mode and the policies it activates were the experimental variable.

| Component / Setting | Tested Configuration |
| :--- | :--- |
| **Benchmark suite** | `SWE-bench-Live/MultiLang`, official Docker harness |
| **Included sample** | 5 tasks with `GOLD=PASS` (10 model runs: 5 paired A/B comparisons) |
| **Orchestrator** | LAPO `1.5.0`, unmodified |
| **Primary model** | `qwen4-35b-a3b-gsq-rco-iq3_xxs` |
| **Inference engine** | Strata Engine `0.1.79` |
| **Context / compaction** | `128K` context; compaction threshold `0.75` |
| **Generation settings** | `max_gen_tokens=16384`, `temperature=1.0`, `seed=42`, `max_turns=80` |
| **Hardware** | Intel Core i5-13600K, NVIDIA RTX 4070 12 GB, 32 GB RAM; workspaces on NVMe (`H:`) |
| **Laya sidecar** | `nandakishorm/vega-U`, CPU, 4 threads, `cal_combined.json` |
| **Run A — Laya OFF** | `laya.mode="disabled"`; fixed `reasoning_effort="xhigh"` |
| **Run B — Laya ON** | `laya.mode="active"`; adaptive effort map: `SIMPLE/NORMAL → medium`, `COMPLEX → high`, `CRITICAL → xhigh`; PowerShell pre/post supervision enabled |
| **Execution order** | Counterbalanced: 3 tasks `A → B`, 2 tasks `B → A`; 10-second cooldown between paired runs |

Every included task's reference patch was checked first and returned `GOLD=PASS`. Frozen raw agent patches were passed to the evaluator without manual post-processing. Laya's measured CPU sidecar time is included in Run B's wall-clock total.

### 1.2 Aggregate Official Results

| Metric (5 paired tasks) | Run A — Laya OFF | Run B — Laya ON | Change (B vs. A) |
| :--- | ---: | ---: | ---: |
| **Official resolved tasks** | **2 / 5 (40.0%)** | **4 / 5 (80.0%)** | **+2 tasks / +40 pp** |
| **Total wall-clock time** | 6,108.2 s (101.8 min) | 4,903.3 s (81.7 min) | **−19.7%** |
| **Reasoning (thinking) tokens** | 323,293 | 137,250 | **−57.5%** |
| **Cumulative prompt tokens** | 12,103,831 | 13,413,562 | **+10.8%** |
| **Model requests** | 273 | 299 | **+9.5%** |
| **Laya sidecar CPU time** | 0.00 s | 598.96 s (~10.0 min) | Included in Run B wall-clock |

The medians across the five task pairs were `−16.1%` for wall-clock time and `−54.9%` for reasoning tokens. Aggregate totals and medians are both reported because task runtimes vary substantially.

#### Official resolved rate

```mermaid
xychart-beta
    title "SWE-bench Live resolved rate (5 tasks)"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Resolved tasks (%)" 0 --> 100
    bar [40, 80]
```

#### Reasoning-token usage

```mermaid
xychart-beta
    title "Aggregate reasoning tokens"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Tokens (thousands)" 0 --> 350
    bar [323.3, 137.3]
```

#### Total wall-clock time

```mermaid
xychart-beta
    title "Aggregate wall-clock time"
    x-axis ["Laya OFF", "Laya ON"]
    y-axis "Minutes" 0 --> 110
    bar [101.8, 81.7]
```

### 1.3 Per-Task Official Results

| Task | Language | Run A — OFF | Run B — ON | Wall-clock change | Reasoning-token change |
| :--- | :---: | :---: | :---: | ---: | ---: |
| `openai__openai-agents-js-375` | TS | **PASS** | **PASS** | −16.1% | −82.5% |
| `less__less.js-4363` | JS | **FAIL** (1 regression) | **PASS** | −47.4% | −62.3% |
| `preactjs__preact-4880` | JS | **FAIL** (0/1 F2P) | **PASS** (1/1 F2P; 1204/1204 P2P) | −23.5% | −46.6% |
| `mui__base-ui-2591` | TS | **FAIL** (4/5 F2P) | **FAIL** (4/5 F2P) | +59.0% | −55.0% |
| `cthackers__adm-zip-559` | JS | **PASS** (1/1 F2P; 86/86 P2P) | **PASS** (1/1 F2P; 86/86 P2P) | +11.4% | −44.8% |

**Paired outcome breakdown:** 2 tasks were resolved only by Laya ON, 0 only by Laya OFF, and 3 had the same resolved/failed status in both conditions. This is a consistent directional signal in this small sample, but it does not establish statistical significance. With only two discordant pairs, an exact two-sided McNemar test gives `p = 0.50`.

### 1.4 Important Diagnostic Finding — Task 08 (`mui__base-ui-2591`)

Task 08 is the main wall-clock outlier: Run B took **59.0% longer** (`1,363.3 s` vs. `857.3 s`), made `66` model requests versus `47`, and consumed `3.51M` prompt tokens versus `1.90M`. Both conditions nevertheless obtained the same evaluator outcome (`4/5` FAIL_TO_PASS; `3201/3201` PASS_TO_PASS).

The run analysis identified a **LAPO v1.5.0 `json_validate` gate bug**, not a Laya tool-routing restriction:

1. With `unattended_auto_verify=true`, the strict `auto:json_validate` gate checked repository `.json` files before accepting `complete_phase` at the end of Phase 1.
2. The Base UI repository contains seven legitimate JSONC files with `//` comments, including VS Code settings and TypeScript configuration files. A strict JSON parser rejects these valid JSONC files.
3. Run A removed comments from those files despite the Phase 1 read-only instruction, allowing it to advance sooner. Run B identified the actual task target and respected the read-only instruction, but encountered nine consecutive gate rejections and a context compaction before advancing.
4. Even with this extra gate-loop cost, Run B used **55.0% fewer reasoning tokens** on this task, while achieving the same official evaluator score.

**Recommended LAPO follow-up:** make the validation gate JSONC-aware (including the repository's comment/trailing-comma conventions), or scope the gate to the relevant files changed by the current phase. Preserve the Phase 1 read-only contract; the agent should not need to modify unrelated repository configuration files to satisfy a validator.

### 1.5 Short-Task Overhead — Task 09 (`cthackers__adm-zip-559`)

On this short task, Run B took `269.9 s` versus `242.3 s` for Run A (**+11.4%**) even though reasoning tokens fell by **44.8%**. The measured Laya sidecar latency for this task was `49.4 s`, enough to outweigh the reasoning-time savings on a task lasting only about four minutes. This shows that adaptive supervision has a workload-dependent CPU-overhead trade-off; it does not make every individual task faster.

### 1.6 Excluded and Supplemental Tasks

The primary aggregate includes only tasks whose reference patch was verified as `GOLD=PASS`. The suite-construction log is retained here for transparency:

- **Task 02 — `honojs__hono-4329` (supplemental):** both agent runs failed (`2/4` F2P); the evaluator also returned `resolved: false` for the reference patch because 29 JSX tests were missing from the harness report. Excluded from the primary aggregate.
- **Task 03 — `jsonata-js__jsonata-817`:** pre-run excluded; `GOLD=FAIL` due to an offline HTTP test inside the Docker container.
- **Task 04 — `recharts__recharts-6124`:** pre-run excluded; `GOLD=FAIL` due to a harness test-parser mismatch.
- **Task 07 — `rollup__rollup-6071`:** pre-run excluded because the Windows host toolchain was incompatible (native Rust/N-API build and `npm EALLOWGIT`).

These exclusions are not counted as agent successes or failures in the 5-task result.

### 1.7 Interpretation, Attribution & Limitations

**What this experiment supports:**
- On these five verified tasks and this exact local stack, enabling the Laya supervision profile coincided with a higher official resolve rate (`4/5` vs. `2/5`).
- The Laya-enabled condition used substantially fewer reasoning tokens overall and completed the five-task batch in less wall-clock time, even after including measured sidecar CPU time.
- The per-task results show that the effect is not uniform: some tasks were faster, Task 08 was slower due to an identified validator issue, and Task 09 shows the cost of sidecar latency on short workloads.

**What it does not establish:**
- Five paired tasks are too small a sample to claim a statistically significant or general improvement across software repositories.
- This is a comparison of the **Laya-enabled LAPO policy profile** against the fixed-`xhigh` baseline. It does not isolate adaptive reasoning-effort mapping from the accompanying PowerShell pre/post supervisory checks.
- Lower reasoning tokens do not mean lower total prompt usage: cumulative prompt tokens and model requests increased in Run B.
- The result is specific to LAPO `1.5.0`, this Qwen4 quantization, Strata `0.1.79`, the tested Laya calibration, and the reported runtime configuration.

**Recommended next validation:** repeat the paired protocol on additional preselected `GOLD=PASS` tasks, retain both raw patches and complete trajectories, and report every attempted task and exclusion. Keep A/B settings and budgets identical; do not tune the task set after seeing which condition wins.

---
## 2. Earlier Workload Runtime & Supervision Profile (Flower / OpsDesk)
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
## 3. Earlier Experiment A — Controlled 9-Phase Flower Workload (Baseline A vs Laya Active C)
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
## 4. Earlier Experiment B — Independent Non-Flower 9-Phase Workload (OpsDesk)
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
---
## 5. Overall Summary & Evidence Boundaries
- **Supported conclusions:** LAPO can coordinate an independent CPU-hosted Laya decision engine alongside Qwen4 without modifying Strata internals; in-memory command caching plus clean-exit post-check skipping reduced real Laya sidecar overhead to ~4.1% of wall-clock in OpsDesk; the Flower `N=1` run showed substantial workload-specific reductions; and the separate five-task SWE-bench Live comparison recorded `4/5` resolved with Laya ON versus `2/5` with Laya OFF, alongside lower aggregate reasoning tokens and wall-clock time.
- **Not yet established:** Universal cross-project savings, statistically conclusive resolve-rate improvement, multi-trial repeatability, browser E2E acceptance on OpsDesk, or security guarantees beyond LAPO's deterministic terminal policy.
