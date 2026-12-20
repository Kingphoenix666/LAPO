"""
LAPO Multi-Agent Review & Supervision Core (`lapo.review`).

Strictly isolated from `lapo.supervision` (Laya local sidecar), `mcp` SDK, and
Strata-specific runtime telemetry. Compatible with Python >= 3.10.
"""

from __future__ import annotations

from lapo.review.arbiter import (
    ARBITER_SCHEMA_VERSION,
    AUTHORITY_MODE_CONSENSUS,
    AUTHORITY_MODE_COORDINATOR_ONLY,
    AUTHORITY_MODE_DISABLED,
    AUTHORITY_MODE_MANUAL_APPROVAL,
    AUTHORITY_MODE_PRIMARY_WITH_FALLBACK,
    AUTHORITY_MODE_SINGLE_OWNER,
    AUTHORITY_MODE_USER_ONLY,
    ArbiterPolicy,
    ArbitrationDecision,
    FindingArbiter,
    MergedFindingGroup,
    VALID_AUTHORITY_MODES,
    VALID_DELIVERY_POLICIES,
    save_live_request_policy,
)
from lapo.review.bridge import ReviewLiveRequestBridge
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ObserverPolicy, ReviewPolicy
from lapo.review.room import ReviewRoom, resolve_review_room_dir
from lapo.review.models import (
    ACTIVITY_SCHEMA_VERSION,
    NORMALIZED_ACTIVITY_EVENT_TYPES,
    ActivityEvent,
    FileDiffRecord,
    FileRevisionRecord,
)

__all__ = [
    "ACTIVITY_SCHEMA_VERSION",
    "ARBITER_SCHEMA_VERSION",
    "AUTHORITY_MODE_CONSENSUS",
    "AUTHORITY_MODE_COORDINATOR_ONLY",
    "AUTHORITY_MODE_DISABLED",
    "AUTHORITY_MODE_MANUAL_APPROVAL",
    "AUTHORITY_MODE_PRIMARY_WITH_FALLBACK",
    "AUTHORITY_MODE_SINGLE_OWNER",
    "AUTHORITY_MODE_USER_ONLY",
    "NORMALIZED_ACTIVITY_EVENT_TYPES",
    "ActivityEvent",
    "ActivityJournal",
    "ArbiterPolicy",
    "ArbitrationDecision",
    "FileDiffRecord",
    "FileRevisionRecord",
    "FindingArbiter",
    "MergedFindingGroup",
    "ObserverPolicy",
    "ReviewLiveRequestBridge",
    "ReviewPolicy",
    "ReviewRoom",
    "VALID_AUTHORITY_MODES",
    "VALID_DELIVERY_POLICIES",
    "save_live_request_policy",
]
