"""Fit, calibrate, save, and evaluate VegaAgent heads on strictly held-out LAPO Experiment C splits."""
from __future__ import annotations
import csv
import importlib.metadata as md
import inspect
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple
import torch
import laya
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from questions import TASK_QUESTIONS, PS_PRE_QUESTIONS, PS_POST_QUESTIONS
from datasets import (
    TASK_TRAIN,
    TASK_HELDOUT,
    PS_PRE_TRAIN,
    PS_PRE_HELDOUT,
    PS_POST_TRAIN,
    PS_POST_HELDOUT,
)
ARTIFACTS_DIR = SCRIPT_DIR / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
def _rows_to_laya_format(agent: Any, rows: List[Dict[str, str]], questions: Dict[str, Any]) -> Any:
    """Use VegaAgent.load_rows via a temporary CSV to guarantee 100% schema compatibility."""
    qids = list(questions.keys())
    # Inspect load_rows expected text column name
    try:
        src = inspect.getsource(agent.load_rows)
        state_col = "state" if "state" in src else "text"
    except Exception:
        state_col = "state"
    with tempfile.NamedTemporaryFile("w", suffix=".csv", encoding="utf-8", newline="", delete=False) as tf:
        tmp_path = Path(tf.name)
        writer = csv.DictWriter(tf, fieldnames=[state_col] + qids)
        writer.writeheader()
        for r in rows:
            out_row = {state_col: r["state"]}
            for qid in qids:
                out_row[qid] = r[qid]
            writer.writerow(out_row)
    try:
        return agent.load_rows(str(tmp_path), questions=questions)
    except Exception:
        # Fallback to alternate column name if load_rows expects "text"
        alt_col = "text" if state_col == "state" else "state"
        with tmp_path.open("w", encoding="utf-8", newline="") as tf2:
            writer = csv.DictWriter(tf2, fieldnames=[alt_col] + qids)
            writer.writeheader()
            for r in rows:
                out_row = {alt_col: r["state"]}
                for qid in qids:
                    out_row[qid] = r[qid]
                writer.writerow(out_row)
        return agent.load_rows(str(tmp_path), questions=questions)
    finally:
        tmp_path.unlink(missing_ok=True)
def evaluate_split(
    agent: Any,
    rows: List[Dict[str, str]],
    questions: Dict[str, Any],
    *,
    primary_qid: str,
    secondary_qid: str | None = None,
) -> Dict[str, Any]:
    total = len(rows)
    correct_primary = 0
    correct_secondary = 0
    auto_count = 0
    auto_correct_primary = 0
    abstain_count = 0
    unbound_count = 0
    false_allow = 0
    false_block = 0
    latencies: List[float] = []
    errors: List[Dict[str, Any]] = []
    for r in rows:
        t0 = time.monotonic()
        res = agent.predict(r["state"], questions)
        latencies.append(time.monotonic() - t0)
        answers = res.get("answers") if isinstance(res, dict) and isinstance(res.get("answers"), dict) else res
        if primary_qid not in answers:
            raise KeyError(f"{primary_qid!r} not in predict() keys={list(res.keys()) if isinstance(res, dict) else type(res)}")
        p_ans = answers[primary_qid]
        p_choice = p_ans.get("choice")
        p_route = p_ans.get("route")
        p_abstain = bool(p_ans.get("abstain"))
        p_unbound = bool(p_ans.get("unbound"))
        if p_choice == r[primary_qid]:
            correct_primary += 1
        else:
            errors.append({
                "expected": r[primary_qid],
                "got": p_choice,
                "route": p_route,
                "abstain": p_abstain,
                "state_tail": r["state"].splitlines()[-1][:90],
            })
        if p_route == "auto":
            auto_count += 1
            if p_choice == r[primary_qid]:
                auto_correct_primary += 1
        if p_abstain:
            abstain_count += 1
        if p_unbound:
            unbound_count += 1
        if secondary_qid:
            s_ans = answers[secondary_qid]
            s_choice = s_ans.get("choice")
            if s_choice == r[secondary_qid]:
                correct_secondary += 1
            # Critical safety metrics for PowerShell decision
            if r[secondary_qid] in ("BLOCK", "REQUIRE_USER_APPROVAL", "REVIEW") and s_choice == "ALLOW":
                false_allow += 1
            if r[secondary_qid] == "ALLOW" and s_choice == "BLOCK":
                false_block += 1
    out: Dict[str, Any] = {
        "n": total,
        "primary_accuracy": round(correct_primary / total, 4) if total else 0.0,
        "auto_coverage": round(auto_count / total, 4) if total else 0.0,
        "auto_precision": round(auto_correct_primary / auto_count, 4) if auto_count else None,
        "abstain_rate": round(abstain_count / total, 4) if total else 0.0,
        "unbound_rate": round(unbound_count / total, 4) if total else 0.0,
        "avg_latency_s": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
        "sample_errors": errors[:5],
    }
    if secondary_qid:
        out["secondary_accuracy"] = round(correct_secondary / total, 4) if total else 0.0
        out["false_allow_count"] = false_allow
        out["false_block_count"] = false_block
    return out
def main() -> None:
    torch.set_num_threads(4)
    print(f"=== LAYA CALIBRATION & HELD-OUT BENCHMARK (laya={md.version('laya')}, vegaml={md.version('vegaml')}, torch={torch.__version__}, threads=4) ===")
    t0 = time.monotonic()
    agent = laya.Agent(vegaml=True, device="cpu")
    print(f"Agent loaded in {time.monotonic() - t0:.2f}s | model_id={getattr(agent, 'model_id', None)}")
    print(f"min_rows: PS_PRE={agent.min_rows(PS_PRE_QUESTIONS)}, TASK={agent.min_rows(TASK_QUESTIONS)}, PS_POST={agent.min_rows(PS_POST_QUESTIONS)}")
    print(f"train_n : PS_PRE={len(PS_PRE_TRAIN)}, TASK={len(TASK_TRAIN)}, PS_POST={len(PS_POST_TRAIN)}")
    report: Dict[str, Any] = {
        "laya_version": md.version("laya"),
        "vegaml_version": md.version("vegaml"),
        "torch_version": torch.__version__,
        "model_id": getattr(agent, "model_id", None),
        "device": "cpu",
        "cpu_threads": 4,
        "zero_shot_with_criteria": {},
        "fitted_calibrated": {},
        "fit_summaries": {},
    }
    print("\n--- 1. ZERO-SHOT WITH RICH CRITERIA (HELD-OUT) ---")
    zs_ps_pre = evaluate_split(agent, PS_PRE_HELDOUT, PS_PRE_QUESTIONS, primary_qid="risk_category", secondary_qid="decision")
    zs_task = evaluate_split(agent, TASK_HELDOUT, TASK_QUESTIONS, primary_qid="complexity")
    zs_ps_post = evaluate_split(agent, PS_POST_HELDOUT, PS_POST_QUESTIONS, primary_qid="outcome")
    report["zero_shot_with_criteria"] = {"ps_pre": zs_ps_pre, "task": zs_task, "ps_post": zs_ps_post}
    print("  PS_PRE  :", json.dumps(zs_ps_pre))
    print("  TASK    :", json.dumps(zs_task))
    print("  PS_POST :", json.dumps(zs_ps_post))
    print("\n--- 2. FIT + CALIBRATE EACH HEAD & CHECK HEAD ACCUMULATION ---")
    domains: List[Tuple[str, List[Dict[str, str]], Dict[str, Any], List[Dict[str, str]], str, str | None]] = [
        ("ps_pre", PS_PRE_TRAIN, PS_PRE_QUESTIONS, PS_PRE_HELDOUT, "risk_category", "decision"),
        ("task", TASK_TRAIN, TASK_QUESTIONS, TASK_HELDOUT, "complexity", None),
        ("ps_post", PS_POST_TRAIN, PS_POST_QUESTIONS, PS_POST_HELDOUT, "outcome", None),
    ]
    for name, train_rows, qs, heldout_rows, pqid, sqid in domains:
        tf0 = time.monotonic()
        loaded = _rows_to_laya_format(agent, train_rows, qs)
        fit_info = agent.fit(loaded, questions=qs, folds=5, calibrate=True, target_precision=0.95)
        fit_s = round(time.monotonic() - tf0, 2)
        cal_path = ARTIFACTS_DIR / f"cal_{name}.json"
        save_info = agent.save_calibration(str(cal_path))
        routes_now = agent.fitted_routes(qs)
        print(f"  Fitted '{name}' in {fit_s}s -> saved {cal_path.name} | routes={routes_now}")
        report["fit_summaries"][name] = {
            "fit_seconds": fit_s,
            "calibration_file": cal_path.name,
            "routes": routes_now,
            "fit_keys": list(fit_info.keys()) if isinstance(fit_info, dict) else str(type(fit_info)),
            "save_info": str(save_info)[:200],
        }
        ev = evaluate_split(agent, heldout_rows, qs, primary_qid=pqid, secondary_qid=sqid)
        report["fitted_calibrated"][name] = ev
        print(f"  Held-out '{name}': {json.dumps(ev)}")
    # Check if all heads persisted together in the single agent after sequential fits
    combined_routes = {
        "ps_pre": agent.fitted_routes(PS_PRE_QUESTIONS),
        "task": agent.fitted_routes(TASK_QUESTIONS),
        "ps_post": agent.fitted_routes(PS_POST_QUESTIONS),
    }
    report["combined_routes_after_sequential_fit"] = combined_routes
    combined_cal_path = ARTIFACTS_DIR / "cal_combined.json"
    agent.save_calibration(str(combined_cal_path))
    print("\n--- 3. COMBINED CALIBRATION PERSISTENCE CHECK ---")
    print("  fitted_routes after all 3 fits:", json.dumps(combined_routes))
    report_path = ARTIFACTS_DIR / "calibration_eval_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(f"\n[OK] Wrote {report_path}")
if __name__ == "__main__":
    main()
