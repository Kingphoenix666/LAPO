"""Pure, deterministic, monotonic policy resolvers combining LAPO rules with Laya decisions."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from lapo.supervision.models import (
    LayaConfig,
    PowerShellPostDecision,
    PowerShellPreDecision,
    TaskSupervisionDecision,
)
_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
def _max_risk(a: str, b: str) -> str:
    return a if _RISK_ORDER.get(a, 0) >= _RISK_ORDER.get(b, 0) else b
@dataclass
class TaskEffortResolution:
    effective_effort: Optional[str]
    applied: bool
    recommended_effort: Optional[str]
    reason: str
@dataclass
class MergedPowerShellPolicy:
    risk_level: str
    risk_reasons: List[str] = field(default_factory=list)
    hard_block: bool = False
    block_reason: str = ""
    force_approval: bool = False
    mandatory_approval: bool = False
    uncertain_route_review: bool = False
    policy_tier: str = "allow_within_capability"
    applied: bool = False
    policy_note: str = ""
@dataclass
class PostExecutionGuidance:
    requires_attention: bool
    outcome: Optional[str]
    advisory_note: str
def resolve_task_reasoning_effort(
    *,
    base_effort: Optional[str],
    base_budget_tokens: Optional[int],
    decision: TaskSupervisionDecision,
    config: LayaConfig,
    verified_qwen4_runtime: bool,
    awaiting_compaction: bool = False,
) -> TaskEffortResolution:
    """
    Resolve effective `reasoning_effort` for Qwen4 without ever violating Strata/Qwen4 constraints.
    - Never alters effort in DISABLED or SHADOW mode.
    - Never alters effort if `apply_reasoning_control` is False.
    - Never alters effort if `base_budget_tokens` is set (Qwen4 forbids combining effort + budget).
    - Never alters effort if runtime is not verified Strata Qwen4 or during compaction.
    - Never alters effort on Laya failure, abstain, unbound, or non-'auto' route.
    """
    recommended = config.effort_map.get(decision.complexity) if decision.ok and decision.complexity else None
    if config.mode != "active":
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason=f"mode={config.mode} (shadow/disabled: preserving baseline effort)",
        )
    if not config.apply_reasoning_control:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason="apply_reasoning_control=False (opt-in required)",
        )
    if awaiting_compaction:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason="compaction turn: preserving baseline effort",
        )
    if not verified_qwen4_runtime:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason="runtime does not expose verified Strata Qwen4 reasoning_effort control",
        )
    if base_budget_tokens is not None:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason="reasoning_budget_tokens is set; skipping effort override to avoid Qwen4 conflict",
        )
    if not decision.ok:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=None,
            reason=f"laya fallback ({decision.error_kind or 'error'}): preserving baseline effort",
        )
    allow_certain_review = bool(getattr(config, "allow_certain_review_effort", False))
    certain_ok = (
        decision.ok
        and bool(recommended)
        and not decision.abstain
        and not decision.unbound
        and (decision.route == "auto" or (allow_certain_review and decision.route == "review"))
    )
    if not certain_ok:
        return TaskEffortResolution(
            effective_effort=base_effort,
            applied=False,
            recommended_effort=recommended,
            reason=(
                f"laya uncertain (route={decision.route}, abstain={decision.abstain}, "
                f"unbound={decision.unbound}): preserving baseline effort"
            ),
        )
    return TaskEffortResolution(
        effective_effort=recommended,
        applied=(recommended != base_effort),
        recommended_effort=recommended,
        reason=f"laya ACTIVE mapped {decision.complexity} (route=auto) -> reasoning_effort={recommended!r}",
    )
def merge_powershell_pre_policy(
    *,
    deterministic_risk: str,
    deterministic_reasons: List[str],
    decision: PowerShellPreDecision,
    config: LayaConfig,
) -> MergedPowerShellPolicy:
    """
    Monotonic safety merger for PowerShell commands.
    Guarantees:
    1. Deterministic LAPO risk_level and risk_reasons are NEVER weakened or removed.
    2. In DISABLED or SHADOW mode (or when apply_powershell_guard=False), deterministic policy is returned verbatim.
    3. On Laya failure/timeout/malformed response, deterministic policy is preserved verbatim (never auto-allows).
    4. In ACTIVE mode:
       - DESTRUCTIVE / PRIVILEGED -> escalate risk to HIGH, force approval; if `block_destructive=True` and
         Laya is reliable `route=auto` with `decision=BLOCK`, hard-block.
       - NETWORK_OR_EXTERNAL / UNKNOWN / BLOCK / REQUIRE_USER_APPROVAL / REVIEW -> escalate to at least MEDIUM
         and force explicit user approval (prevents LOW-risk phase auto-approve bypass).
       - Uncertain Laya output (`route != 'auto'` or `abstain` or `unbound`) -> force explicit user approval
         if command was LOW (never silently converts uncertainty into automatic authorization).
       - Even if Laya predicts READ_ONLY + ALLOW with route=auto, deterministic MEDIUM/HIGH stays MEDIUM/HIGH.
    """
    base_risk = deterministic_risk if deterministic_risk in _RISK_ORDER else "HIGH"
    base_reasons = list(deterministic_reasons or [])
    if config.mode != "active" or not config.apply_powershell_guard:
        return MergedPowerShellPolicy(
            risk_level=base_risk,
            risk_reasons=base_reasons,
            hard_block=False,
            force_approval=False,
            applied=False,
            policy_note=f"mode={config.mode} (deterministic policy preserved)",
        )
    if not decision.ok:
        return MergedPowerShellPolicy(
            risk_level=base_risk,
            risk_reasons=base_reasons,
            hard_block=False,
            force_approval=False,
            applied=False,
            policy_note=f"laya fallback ({decision.error_kind or 'error'}): deterministic policy preserved",
        )
    merged_risk = base_risk
    merged_reasons = list(base_reasons)
    hard_block = False
    block_reason = ""
    force_approval = False
    mandatory_approval = False
    uncertain_route_review = False
    policy_tier = "allow_within_capability"
    applied = False
    notes: List[str] = []
    rc = decision.risk_category or "UNKNOWN"
    dc = decision.decision or "REVIEW"
    # Case 1: High-severity semantic categories
    if rc in ("DESTRUCTIVE", "PRIVILEGED"):
        merged_risk = _max_risk(merged_risk, "HIGH")
        force_approval = True
        mandatory_approval = True
        policy_tier = "mandatory_approval"
        applied = True
        merged_reasons.append(
            f"[LAYA/HIGH] Semantic risk={rc}, decision={dc}, route={decision.route}"
        )
        notes.append(f"escalated to HIGH ({rc})")
        if config.block_destructive and decision.is_reliable_auto and dc == "BLOCK":
            hard_block = True
            policy_tier = "hard_deny"
            block_reason = (
                f"Blocked by Laya Supervisor (risk={rc}, decision=BLOCK, route=auto): "
                f"{decision.route_reason or 'high-risk semantic classification'}"
            )
            notes.append("hard_blocked")
    # Case 2: Medium/Review semantic categories or explicit restrictive decisions
    elif rc in ("NETWORK_OR_EXTERNAL", "UNKNOWN") or dc in ("BLOCK", "REQUIRE_USER_APPROVAL", "REVIEW"):
        merged_risk = _max_risk(merged_risk, "MEDIUM")
        force_approval = True
        mandatory_approval = True
        policy_tier = "mandatory_approval"
        applied = True
        merged_reasons.append(
            f"[LAYA/MEDIUM] Semantic risk={rc}, decision={dc}, route={decision.route}"
        )
        notes.append(f"escalated to >=MEDIUM ({rc}/{dc})")
    # Case 3: Uncertain/OOD/non-auto route on an otherwise ALLOW prediction -> never silently auto-approve in approved_full_access,
    # while remaining distinct from genuine risk (`mandatory_approval=False`) so normal dev/test commands in trusted_full_access are not stalled.
    elif not decision.is_reliable_auto:
        force_approval = True
        mandatory_approval = False
        uncertain_route_review = True
        policy_tier = "uncertain_route_review"
        applied = True
        merged_reasons.append(
            f"[LAYA/REVIEW] Uncertain classification (risk={rc}, decision={dc}, "
            f"route={decision.route}, abstain={decision.abstain}, unbound={decision.unbound})"
        )
        notes.append("uncertain_route_forces_approval")
    else:
        # Reliable ALLOW for READ_ONLY or SCOPED_WRITE: monotonic rule preserves deterministic floor
        notes.append(f"concurred ({rc}/{dc}/auto); deterministic floor={base_risk} preserved")
    return MergedPowerShellPolicy(
        risk_level=merged_risk,
        risk_reasons=merged_reasons,
        hard_block=hard_block,
        block_reason=block_reason,
        force_approval=force_approval,
        mandatory_approval=mandatory_approval,
        uncertain_route_review=uncertain_route_review,
        policy_tier=policy_tier,
        applied=applied,
        policy_note="; ".join(notes),
    )
def evaluate_powershell_post_policy(
    *,
    decision: PowerShellPostDecision,
    config: LayaConfig,
) -> PostExecutionGuidance:
    if not decision.ok:
        return PostExecutionGuidance(
            requires_attention=False,
            outcome=None,
            advisory_note=f"laya post-exec fallback ({decision.error_kind or 'error'})",
        )
    outcome = decision.outcome
    concerning = outcome in ("EXECUTION_FAILURE", "UNEXPECTED_RESULT", "POSSIBLE_SIDE_EFFECT", "REQUIRES_REVIEW")
    if config.mode != "active":
        return PostExecutionGuidance(
            requires_attention=False,
            outcome=outcome,
            advisory_note=f"SHADOW post-exec: outcome={outcome} (route={decision.route})",
        )
    if concerning or not decision.is_reliable_auto:
        return PostExecutionGuidance(
            requires_attention=True,
            outcome=outcome,
            advisory_note=(
                f"[LAYA POST-EXEC] outcome={outcome} (route={decision.route}, "
                f"abstain={decision.abstain}): inspect command result before continuing."
            ),
        )
    return PostExecutionGuidance(
        requires_attention=False,
        outcome=outcome,
        advisory_note=f"ACTIVE post-exec: {outcome} (route=auto)",
    )
