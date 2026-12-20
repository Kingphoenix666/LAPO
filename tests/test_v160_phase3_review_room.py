"""Phase 3 — isolated Review Room, policy enforcement, and observer MCP service tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from lapo.config import RuntimeConfig, StateStorageConfig
from lapo.mcp.identities import make_builtin_principal
from lapo.mcp.policies import resolve_rule_profile
from lapo.mcp.service import LapoMcpService
from lapo.review.journal import ActivityJournal
from lapo.review.policy import ReviewPolicy
from lapo.review.room import ReviewRoom


def _seed_review(root: Path, *, run_id: str = "run_phase3_a", path: str = "src/module.py"):
    workspace = root / "workspace"
    state_dir = root / "lapo_state"
    workspace.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)
    cfg = RuntimeConfig(
        workspace_dir=workspace,
        state_storage=StateStorageConfig(storage_mode="custom", custom_state_dir=state_dir),
    )
    cfg.ensure_orchestrator_dirs()
    journal = ActivityJournal(
        cfg.orchestrator_dir / "review_journal",
        project_id=workspace.name,
        run_id=run_id,
    )
    journal.append_event("phase.started", "Phase started", phase_id=1, run_id=run_id)
    revision = journal.record_file_revision(
        path,
        operation="write",
        new_content="def calculate(value):\n    return value + 1\n",
        phase_id=1,
        actor_id="executor:local",
        source="phase3_test",
        emit_event=True,
    )
    return workspace, state_dir, cfg, journal, revision, journal.last_event_seq


def test_file_revision_snapshot_preserves_exact_utf8_bytes_and_hash() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, _ = _seed_review(Path(td))
        snapshot = journal.snapshots_dir / f"{revision.file_revision_id}.txt"
        snapshot_bytes = snapshot.read_bytes()

        assert snapshot_bytes == b"def calculate(value):\n    return value + 1\n"
        assert hashlib.sha256(snapshot_bytes).hexdigest() == revision.content_hash


def _policy(**observer_overrides) -> ReviewPolicy:
    observers = {
        "gpt": {"allowed_paths": ["src/**"]},
        "gemini": {"allowed_paths": ["src/**"]},
    }
    observers.update(observer_overrides)
    return ReviewPolicy.from_dict({
        "enabled": True,
        "review_room": {
            "enabled": True,
            "independent_first": True,
            "allow_observer_discussion": True,
            "workspace_isolation": True,
        },
        "required_independent_observers": ["observer:gpt", "observer:gemini"],
        "observers": observers,
    })


def _finding(revision, event_seq: int, *, finding_id: str = "finding_gpt_001") -> dict:
    return {
        "finding_id": finding_id,
        "observer_id": "observer:gpt",
        "project_id": "workspace",
        "run_id": "run_phase3_a",
        "phase_id": 1,
        "event_seq": event_seq,
        "category": "correctness",
        "severity": "medium",
        "confidence": 0.9,
        "title": "Potential calculation edge case",
        "description": "The calculation should define behavior for boundary values.",
        "evidence": [{
            "file": revision.path,
            "revision_id": revision.file_revision_id,
            "content_hash": revision.content_hash,
            "line_start": 1,
            "line_end": 2,
            "quoted_excerpt": "return value + 1",
        }],
        "expected_behavior": "Boundary behavior is explicit.",
        "recommended_change": "Add a focused boundary test.",
        "suggest_live_request": True,
        "related_finding_ids": [],
    }


def _room(journal, policy, run_id="run_phase3_a"):
    return ReviewRoom(
        journal.journal_dir.parent / "review_room",
        journal=journal,
        policy=policy,
        project_id=journal.project_id,
        run_id=run_id,
        phase_id=1,
    )


def test_review_policy_enforces_role_scope_and_workspace_isolation() -> None:
    policy = _policy()
    gpt = make_builtin_principal("observer:gpt")
    executor = make_builtin_principal("executor:local")
    disabled = ReviewPolicy.from_dict({"enabled": True, "review_room": {"enabled": False}})

    assert policy.authorize(gpt, "finding").can_submit_findings
    assert policy.is_path_allowed("observer:gpt", "src/module.py")
    assert not policy.is_path_allowed("observer:gpt", ".env")
    assert not policy.is_path_allowed("observer:gpt", "secrets/CREDENTIALS.txt")
    assert not policy.is_path_allowed("observer:gpt", ".ssh/config")
    assert not policy.is_path_allowed("observer:gpt", ".aws/credentials")
    assert not policy.is_path_allowed("observer:gpt", ".git/config")
    assert not policy.is_directory_visible("observer:gpt", ".ssh")
    assert not policy.is_directory_visible("observer:gpt", ".aws")
    assert not policy.is_path_allowed("observer:gpt", "../outside.txt")
    assert not policy.is_path_allowed("observer:gpt", "C:/outside.txt")
    default_allowlist = ReviewPolicy.from_dict({})
    assert not default_allowlist.is_path_allowed("observer:gpt", ".GIT/config")
    assert not default_allowlist.is_directory_visible("observer:gpt", ".GIT")
    with pytest.raises(PermissionError):
        policy.authorize(executor, "finding")
    with pytest.raises(PermissionError):
        disabled.authorize(gpt, "finding")
    with pytest.raises(ValueError, match="isolated"):
        ReviewPolicy.from_dict({"review_room": {"workspace_isolation": False}})
    with pytest.raises(ValueError, match="at least one"):
        ReviewPolicy.from_dict({
            "review_room": {"independent_first": True},
            "required_independent_observers": [],
        })
    with pytest.raises(ValueError, match="booleans"):
        ReviewPolicy.from_dict({"enabled": "false"})
    explicitly_empty_denies = ReviewPolicy.from_dict({
        "observers": {"gpt": {"allowed_paths": ["**"], "denied_paths": []}}
    })
    assert not explicitly_empty_denies.is_path_allowed("observer:gpt", "secrets/credentials.txt")


def test_independent_first_hides_findings_until_both_observers_complete() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")

        submitted = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-first-pass",
        )
        assert submitted["ok"] and submitted["status"] == "validated"
        assert room.get_board(gemini)["findings"] == []

        completed = room.submit_review(
            gemini, policy.authorize(gemini, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="gemini-no-findings",
        )
        assert completed["ok"] and completed["review_stage"] == "cross_review"
        board = room.get_board(gemini)
        assert board["review_stage"] == "cross_review"
        assert [item["finding_id"] for item in board["findings"]] == ["finding_gpt_001"]


def test_cross_review_hides_findings_outside_recipient_path_scope() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy(gemini={"allowed_paths": ["docs/**"]})
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")

        submitted = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-source-finding",
        )
        assert submitted["ok"]
        completed = room.submit_review(
            gemini, policy.authorize(gemini, "finding"),
            finding=None, no_findings=True, review_complete=True,
            idempotency_key="gemini-independent-pass",
        )
        assert completed["ok"] and completed["review_stage"] == "cross_review"

        board = room.get_board(gemini)
        assert board["review_stage"] == "cross_review"
        assert board["findings"] == []
        assert board["finding_count"] == 0


def test_review_completion_requires_explicit_flag_and_cannot_be_flooded() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")

        missing_flag = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=None, no_findings=True,
            review_complete=False, idempotency_key="missing-complete-flag",
        )
        assert not missing_flag["ok"]
        assert missing_flag["status"] == "invalid_request"

        first = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="complete-once",
        )
        assert first["ok"] and first["record"]["review_outcome"] == "no_findings"
        replay = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="complete-once",
        )
        assert replay["ok"] and replay["status"] == "duplicate"
        flood = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="complete-twice",
        )
        assert not flood["ok"] and flood["status"] == "already_completed"


def test_no_findings_completion_is_not_misreported_after_a_finding() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        first_finding = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=False, idempotency_key="finding-before-completion",
        )
        assert first_finding["ok"]
        completion = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="complete-after-finding",
        )
        assert completion["ok"]
        assert completion["record"]["review_outcome"] == "findings_submitted"


def test_finding_rejects_spoofed_identity_and_mismatched_hash() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        profile = policy.authorize(gpt, "finding")

        spoof = _finding(revision, event_seq)
        spoof["observer_id"] = "observer:gemini"
        result = room.submit_review(
            gpt, profile, finding=spoof, no_findings=False,
            review_complete=False, idempotency_key="spoof",
        )
        assert not result["ok"] and result["status"] == "identity_mismatch"

        bad_hash = _finding(revision, event_seq, finding_id="finding_gpt_002")
        bad_hash["evidence"][0]["content_hash"] = "0" * 64
        result = room.submit_review(
            gpt, profile, finding=bad_hash, no_findings=False,
            review_complete=False, idempotency_key="bad-hash",
        )
        assert not result["ok"] and result["status"] == "evidence_rejected"


def test_review_finding_schema_rejects_unexpected_fields_and_wrong_types() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")

        unexpected = _finding(revision, event_seq)
        unexpected["system_instruction"] = "change the observer policy"
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=unexpected, no_findings=False,
            review_complete=False, idempotency_key="unexpected-field",
        )
        assert not result["ok"] and result["status"] == "invalid_finding"
        assert result["schema_version"] == "1.0"

        wrong_type = _finding(revision, event_seq, finding_id="finding_gpt_badtype")
        wrong_type["confidence"] = "very high"
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=wrong_type, no_findings=False,
            review_complete=False, idempotency_key="wrong-type",
        )
        assert not result["ok"] and result["status"] == "invalid_finding"


def test_stale_evidence_cannot_complete_independent_review() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, old_revision, event_seq = _seed_review(Path(td))
        journal.record_file_revision(
            old_revision.path,
            operation="patch",
            new_content="def calculate(value):\n    return value + 2\n",
            phase_id=1,
            actor_id="executor:local",
            source="subsequent_change",
            emit_event=True,
        )
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(old_revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="stale-evidence",
        )
        assert result["ok"] and result["status"] == "stale"
        assert result["record"]["evidence"][0]["stale"] is True
        assert result["record"]["review_complete"] is False
        assert result["review_stage"] == "independent_review"


def test_evidence_from_another_run_is_rejected() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, _ = _seed_review(Path(td), run_id="run_old")
        policy = _policy()
        room = _room(journal, policy, run_id="run_new")
        gpt = make_builtin_principal("observer:gpt")
        new_event = journal.append_event("phase.started", "New run", phase_id=1, run_id="run_new")
        finding = _finding(revision, new_event.event_seq)
        finding["run_id"] = "run_new"
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=finding, no_findings=False,
            review_complete=False, idempotency_key="cross-run",
        )
        assert not result["ok"] and result["status"] == "evidence_rejected"


def test_review_rejects_evidence_or_event_without_exact_active_phase() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, scoped_revision, scoped_event_seq = _seed_review(Path(td))
        policy = _policy()
        gpt = make_builtin_principal("observer:gpt")

        unscoped_revision = journal.record_file_revision(
            "src/unscoped.py",
            operation="write",
            new_content="VALUE = 2\\n",
            phase_id=None,
            actor_id="executor:local",
            source="unscoped_test",
            emit_event=True,
        )
        room = ReviewRoom(
            journal.journal_dir.parent / "review_room",
            journal=journal, policy=policy, project_id=journal.project_id,
            run_id="run_phase3_a", phase_id=1,
        )
        unscoped_revision_finding = _finding(unscoped_revision, scoped_event_seq)
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=unscoped_revision_finding, no_findings=False,
            review_complete=False, idempotency_key="unscoped-revision",
        )
        assert not result["ok"] and result["status"] == "evidence_rejected"
        assert "different phase" in result["error"]

        unscoped_event = journal.append_event(
            "tool.call.completed", "Unscoped event", phase_id=None,
            run_id="run_phase3_a",
        )
        scoped_event_finding = _finding(scoped_revision, unscoped_event.event_seq)
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=scoped_event_finding, no_findings=False,
            review_complete=False, idempotency_key="unscoped-event",
        )
        assert not result["ok"] and result["status"] == "evidence_rejected"
        assert "different phase" in result["error"]


def test_review_submission_is_idempotent_and_append_only() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        profile = policy.authorize(gpt, "finding")
        data = _finding(revision, event_seq)
        first = room.submit_review(
            gpt, profile, finding=data, no_findings=False,
            review_complete=False, idempotency_key="same-key",
        )
        replay = room.submit_review(
            gpt, profile, finding=data, no_findings=False,
            review_complete=False, idempotency_key="same-key",
        )
        assert first["ok"] and first["status"] == "validated"
        assert replay["ok"] and replay["status"] == "duplicate"
        assert replay["idempotent_replay"] is True
        assert len([r for r in room._read_jsonl(room.findings_path) if r.get("kind") == "finding"]) == 1


def test_shared_discussion_requires_completion_and_is_attributed() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")

        early = room.post_message(
            gpt, policy.authorize(gpt, "discussion"),
            message="Review this finding", finding_id=None,
            scope="shared", idempotency_key="early",
        )
        assert not early["ok"] and early["status"] == "stage_locked"

        room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-done",
        )
        room.submit_review(
            gemini, policy.authorize(gemini, "finding"),
            finding=None, no_findings=True, review_complete=True,
            idempotency_key="gemini-done",
        )
        posted = room.post_message(
            gemini, policy.authorize(gemini, "discussion"),
            message="I independently checked the boundary condition.",
            finding_id="finding_gpt_001", scope="shared", idempotency_key="shared-1",
        )
        assert posted["ok"] and posted["record"]["actor_id"] == "observer:gemini"
        assert room.get_board(gpt)["messages"][0]["actor_id"] == "observer:gemini"


def test_live_request_suggestion_is_never_delivered_in_phase3() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-done",
        )
        suggested = room.suggest_live_request(
            gpt, finding_id="finding_gpt_001",
            rationale="The boundary case should be covered.",
            requested_action="Add a boundary test.",
            idempotency_key="suggestion-1",
        )
        assert suggested["ok"]
        assert suggested["status"] == "suggestion_recorded_not_delivered"
        assert suggested["record"]["executor_delivery"] is False
        assert suggested["record"]["status"] == "suggestion_only_not_delivered"


def test_board_hides_suggestion_if_policy_later_hides_its_evidence() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        storage = journal.journal_dir.parent / "review_room"
        room = ReviewRoom(
            storage, journal=journal, policy=policy,
            project_id=journal.project_id, run_id="run_phase3_a", phase_id=1,
        )
        gpt = make_builtin_principal("observer:gpt")
        room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-source-finding",
        )
        suggestion = room.suggest_live_request(
            gpt, finding_id="finding_gpt_001",
            rationale="Review this source issue.",
            requested_action="Add a defensive check.",
            idempotency_key="source-suggestion",
        )
        assert suggestion["ok"]

        narrowed_policy = _policy(gpt={"allowed_paths": ["docs/**"]})
        narrowed_room = ReviewRoom(
            storage, journal=journal, policy=narrowed_policy,
            project_id=journal.project_id, run_id="run_phase3_a", phase_id=1,
        )
        board = narrowed_room.get_board(gpt)
        assert board["findings"] == []
        assert board["suggestions"] == []


def test_live_request_suggestion_rechecks_evidence_freshness() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="gpt-first-pass",
        )
        journal.record_file_revision(
            revision.path,
            operation="patch",
            new_content="def calculate(value):\n    return value + 99\n",
            phase_id=1,
            actor_id="executor:local",
            source="after_review",
            emit_event=True,
        )
        result = room.suggest_live_request(
            gpt, finding_id="finding_gpt_001",
            rationale="This was once valid, but the file changed.",
            requested_action="Re-review the changed file.",
            idempotency_key="stale-suggestion",
        )
        assert not result["ok"]
        assert result["status"] == "stale_evidence"
        assert room.get_board(gpt)["findings"][0]["current_status"] == "stale"


def test_service_exposes_observer_reads_and_phase3_capabilities() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, journal, revision, event_seq = _seed_review(Path(td))
        gpt = make_builtin_principal("observer:gpt")
        service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"), principal=gpt,
        )
        assert service._open_activity_journal(cfg).run_id == "run_phase3_a"
        from lapo.review.room import resolve_review_room_dir
        assert service._build_review_context()[0][3].storage_dir == resolve_review_room_dir(cfg.orchestrator_dir)

        caps = service.get_capabilities()
        assert caps["ok"]
        assert caps["capabilities"]["activity_journal"] is True
        assert caps["capabilities"]["review_room"] is True
        assert caps["capabilities"]["observer_review_tools"] is True
        assert caps["capabilities"]["mcp_resources"] is True
        assert "lapo_get_review_board" in caps["effective_allowed_tools"]
        assert caps["write_tools_enabled"] is False
        assert caps["checks_enabled"] is False

        activity = service.get_activity(after_seq=0, limit=20)
        assert activity["ok"] and activity["count"] >= 1
        assert all(item["run_id"] == "run_phase3_a" for item in activity["events"])
        source = service.get_file_revision(revision.file_revision_id)
        assert source["ok"] and "def calculate" in source["content"]
        diff = service.get_file_diff(revision.file_revision_id)
        assert diff["ok"] and diff["diff"]["to_revision_id"] == revision.file_revision_id

        finding = _finding(revision, event_seq)
        finding["phase_id"] = None
        submitted = service.submit_review_finding(
            finding=finding, idempotency_key="service-finding-1", review_complete=True,
        )
        assert submitted["ok"]
        assert service.get_review_board()["finding_count"] == 1
        suggestion = service.suggest_live_request(
            finding_id="finding_gpt_001",
            rationale="A boundary test is advisable.",
            requested_action="Add a boundary test.",
            idempotency_key="service-suggestion-1",
        )
        assert suggestion["status"] == "suggestion_recorded_not_delivered"


def test_non_observer_identity_cannot_use_phase3_service() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, _, _, _, _ = _seed_review(Path(td))
        executor = make_builtin_principal("executor:local")
        service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"), principal=executor,
        )
        result = service.get_review_board()
        assert not result["ok"] and result["status"] == "denied"
        resource_access = service.authorize_review_resource()
        assert not resource_access["ok"] and resource_access["status"] == "denied"


def test_finding_rejects_tampered_snapshot_even_when_metadata_hash_is_valid() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        (journal.snapshots_dir / f"{revision.file_revision_id}.txt").write_text(
            "malicious replacement content\n", encoding="utf-8"
        )
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        result = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=False, idempotency_key="tampered-snapshot",
        )
        assert not result["ok"] and result["status"] == "evidence_rejected"
        assert "integrity check failed" in result["error"]


def test_legacy_read_and_list_tools_obey_observer_path_scope() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, _, _, _ = _seed_review(Path(td))
        (workspace / "src").mkdir(parents=True, exist_ok=True)
        (workspace / "private").mkdir(parents=True, exist_ok=True)
        (workspace / "src" / "allowed.py").write_text("VALUE = 1\\n", encoding="utf-8")
        (workspace / "private" / "secret.py").write_text("SECRET = 'hidden'\\n", encoding="utf-8")
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps({
            "multi_agent_review": {
                "required_independent_observers": ["observer:gpt", "observer:gemini"],
                "observers": {"gpt": {"allowed_paths": ["src/**"]}},
            }
        }), encoding="utf-8")
        service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )

        allowed = service.read_file("src/allowed.py")
        denied = service.read_file("private/secret.py")
        assert allowed["ok"] and "VALUE = 1" in allowed["content"]
        assert not denied["ok"] and denied["status"] == "denied"

        recursive = service.list_files(".", recursive=True)
        assert recursive["ok"]
        assert "src/allowed.py" in recursive["entries"]
        assert "private/secret.py" not in recursive["entries"]

        direct = service.list_files(".", recursive=False)
        assert direct["ok"]
        assert "src/" in direct["entries"]
        assert "private/" not in direct["entries"]

        admin_policy = json.loads((cfg.orchestrator_dir / "review_policy.json").read_text(encoding="utf-8"))
        admin_policy["multi_agent_review"]["observers"]["admin"] = {"allowed_paths": ["src/**"]}
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps(admin_policy), encoding="utf-8")
        admin_service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("admin"),
        )
        admin_denied = admin_service.read_file("private/secret.py")
        assert not admin_denied["ok"] and admin_denied["status"] == "denied"
        admin_listed = admin_service.list_files(".", recursive=True)
        assert admin_listed["ok"]
        assert "private/secret.py" not in admin_listed["entries"]

        # Disabling the Phase 3 room must not remove Phase 1's authenticated
        # read-only source access; the same path filters remain in force.
        admin_policy["multi_agent_review"]["enabled"] = False
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps(admin_policy), encoding="utf-8")
        disabled_room_service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )
        still_allowed = disabled_room_service.read_file("src/allowed.py")
        still_denied = disabled_room_service.read_file("private/secret.py")
        assert still_allowed["ok"] and "VALUE = 1" in still_allowed["content"]
        assert not still_denied["ok"] and still_denied["status"] == "denied"


def test_activity_feed_applies_glob_filters_without_losing_allowed_events() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, journal, _, _ = _seed_review(Path(td))
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps({
            "multi_agent_review": {
                "required_independent_observers": ["observer:gpt", "observer:gemini"],
                "observers": {
                    "gpt": {
                        "allowed_paths": ["src/**"],
                        "allowed_event_types": ["file.*"],
                    }
                },
            }
        }), encoding="utf-8")
        journal.append_event(
            "file.write.committed", "Allowed file event", phase_id=1,
            actor_id="executor:local", actor_role="executor",
            metadata={"path": "src/module.py"},
        )
        journal.append_event(
            "file.write.committed", "Denied path event", phase_id=1,
            actor_id="executor:local", actor_role="executor",
            metadata={"path": "private/secret.py"},
        )
        journal.append_event(
            "phase.started", "Denied event type", phase_id=1,
            actor_id="executor:local", actor_role="executor",
        )
        service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )
        activity = service.get_activity(after_seq=0, limit=50, event_types=["file.*"])
        summaries = [event["summary"] for event in activity["events"]]
        assert "Allowed file event" in summaries
        assert "Denied path event" not in summaries
        assert "Denied event type" not in summaries


def test_activity_feed_respects_observer_path_scope() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, journal, _, _ = _seed_review(Path(td))
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps({
            "multi_agent_review": {
                "required_independent_observers": ["observer:gpt", "observer:gemini"],
                "observers": {"gpt": {"allowed_paths": ["src/**"]}},
            }
        }), encoding="utf-8")
        journal.append_event(
            "tool.call.completed", "Read out-of-scope file", phase_id=1,
            actor_id="executor:local", actor_role="executor",
            metadata={"path": "private/secret.py"},
        )
        journal.append_event(
            "tool.call.completed", "Read permitted file", phase_id=1,
            actor_id="executor:local", actor_role="executor",
            metadata={"path": "src/module.py"},
        )
        service = LapoMcpService(
            workspace, workspace_alias="phase3_demo", state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )
        activity = service.get_activity(after_seq=0, limit=50)
        summaries = [event["summary"] for event in activity["events"]]
        assert "Read permitted file" in summaries
        assert "Read out-of-scope file" not in summaries


def test_admin_path_scope_blocks_non_sensitive_out_of_scope_files() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, _, _, _ = _seed_review(Path(td))
        (workspace / "src").mkdir(parents=True, exist_ok=True)
        (workspace / "private").mkdir(parents=True, exist_ok=True)
        (workspace / "src" / "allowed.py").write_text("VALUE = 1\n", encoding="utf-8")
        (workspace / "private" / "notes.py").write_text("INTERNAL = 'not-sensitive-name'\n", encoding="utf-8")
        (cfg.orchestrator_dir / "review_policy.json").write_text(json.dumps({
            "multi_agent_review": {
                "required_independent_observers": ["observer:gpt", "observer:gemini"],
                "observers": {
                    "admin": {"allowed_paths": ["src/**"]},
                },
            }
        }), encoding="utf-8")

        admin_service = LapoMcpService(
            workspace,
            workspace_alias="phase3_demo",
            state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("admin"),
        )
        allowed = admin_service.read_file("src/allowed.py")
        denied = admin_service.read_file("private/notes.py")
        assert allowed["ok"] and "VALUE = 1" in allowed["content"]
        assert not denied["ok"] and denied["status"] == "denied"

        listed = admin_service.list_files(".", recursive=True)
        assert listed["ok"]
        assert "src/allowed.py" in listed["entries"]
        assert "private/notes.py" not in listed["entries"]


def test_final_finding_completion_returns_cross_review_stage() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")

        first = room.submit_review(
            gpt,
            policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq, finding_id="finding_gpt_stage"),
            no_findings=False,
            review_complete=True,
            idempotency_key="gpt-stage-complete",
        )
        assert first["ok"] and first["review_stage"] == "independent_review"

        gemini_finding = _finding(revision, event_seq, finding_id="finding_gemini_stage")
        gemini_finding["observer_id"] = "observer:gemini"
        second = room.submit_review(
            gemini,
            policy.authorize(gemini, "finding"),
            finding=gemini_finding,
            no_findings=False,
            review_complete=True,
            idempotency_key="gemini-stage-complete",
        )
        assert second["ok"]
        assert second["review_stage"] == "cross_review"


def test_observer_status_plan_and_locks_omit_local_workspace_dir() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, _, _, _, _ = _seed_review(Path(td))
        service = LapoMcpService(
            workspace,
            workspace_alias="phase3_demo",
            state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )
        status = service.get_status()
        plan = service.get_phase_plan(include_prompts=False)
        locks = service.list_locks()
        assert "workspace_dir" not in status
        assert "state_dir" not in status
        assert "workspace_dir" not in plan
        assert "workspace_dir" not in locks
        assert plan["workspace_alias"] == "phase3_demo"
        assert locks["workspace_alias"] == "phase3_demo"


def test_review_room_actions_are_journaled_and_cross_review_scope_is_a_compatible_alias() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")

        locked = room.post_message(
            gpt, policy.authorize(gpt, "discussion"),
            message="This must stay gated until both independent passes finish.",
            finding_id=None, scope="cross_review", idempotency_key="cross-review-too-early",
        )
        assert not locked["ok"] and locked["status"] == "stage_locked"

        first = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="journal-gpt-finding",
        )
        assert first["ok"] and first["review_stage"] == "independent_review"

        def _events():
            return journal.read_events(after_seq=0, limit=500, observer_safe_only=False)["events"]

        first_events = _events()
        assert sum(e["event_type"] == "review.finding.submitted" for e in first_events) == 1
        assert sum(e["event_type"] == "review.independent_pass.completed" for e in first_events) == 1
        assert not any(e["event_type"] == "review.stage.changed" for e in first_events)

        first_replay = room.submit_review(
            gpt, policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq), no_findings=False,
            review_complete=True, idempotency_key="journal-gpt-finding",
        )
        assert first_replay["ok"] and first_replay["status"] == "duplicate"
        assert len(_events()) == len(first_events)

        second = room.submit_review(
            gemini, policy.authorize(gemini, "finding"),
            finding=None, no_findings=True,
            review_complete=True, idempotency_key="journal-gemini-no-findings",
        )
        assert second["ok"] and second["review_stage"] == "cross_review"

        board = room.get_board(gemini)
        assert board["pending_independent_observers"] == []
        assert board["independent_review_progress"] == {
            "required_count": 2,
            "completed_count": 2,
            "pending_observers": [],
            "complete": True,
            "gate_open": True,
        }
        events_after_gate = _events()
        assert sum(e["event_type"] == "review.no_findings.declared" for e in events_after_gate) == 1
        assert sum(e["event_type"] == "review.independent_pass.completed" for e in events_after_gate) == 2
        transitions = [e for e in events_after_gate if e["event_type"] == "review.stage.changed"]
        assert len(transitions) == 1
        assert transitions[0]["metadata"]["from_stage"] == "independent_review"
        assert transitions[0]["metadata"]["to_stage"] == "cross_review"

        posted = room.post_message(
            gemini, policy.authorize(gemini, "discussion"),
            message="I independently verified the finding and agree with the evidence.",
            finding_id="finding_gpt_001", scope="cross_review",
            idempotency_key="journal-shared-message",
        )
        assert posted["ok"] and posted["record"]["scope"] == "shared"
        assert posted["record"]["requested_scope"] == "cross_review"
        visible = room.get_board(gpt)
        assert any(
            item["actor_id"] == "observer:gemini"
            and item["message"] == "I independently verified the finding and agree with the evidence."
            for item in visible["messages"]
        )

        posted_replay = room.post_message(
            gemini, policy.authorize(gemini, "discussion"),
            message="I independently verified the finding and agree with the evidence.",
            finding_id="finding_gpt_001", scope="cross_review",
            idempotency_key="journal-shared-message",
        )
        assert posted_replay["ok"] and posted_replay["status"] == "duplicate"

        suggested = room.suggest_live_request(
            gpt, finding_id="finding_gpt_001",
            rationale="A small regression test would make the boundary explicit.",
            requested_action="Add a focused boundary-value test.",
            idempotency_key="journal-suggestion",
        )
        assert suggested["ok"]
        assert suggested["record"]["executor_delivery"] is False
        suggestion_replay = room.suggest_live_request(
            gpt, finding_id="finding_gpt_001",
            rationale="A small regression test would make the boundary explicit.",
            requested_action="Add a focused boundary-value test.",
            idempotency_key="journal-suggestion",
        )
        assert suggestion_replay["ok"] and suggestion_replay["status"] == "duplicate"

        final_events = _events()
        expected_counts = {
            "review.finding.submitted": 1,
            "review.no_findings.declared": 1,
            "review.independent_pass.completed": 2,
            "review.stage.changed": 1,
            "review.message.posted": 1,
            "review.live_request.suggested": 1,
        }
        for event_type, expected in expected_counts.items():
            assert sum(e["event_type"] == event_type for e in final_events) == expected

        review_events = [e for e in final_events if e["event_type"].startswith("review.")]
        event_keys = [e["metadata"]["review_event_key"] for e in review_events]
        assert len(event_keys) == len(set(event_keys))
        message_event = next(e for e in review_events if e["event_type"] == "review.message.posted")
        assert "message" not in message_event["metadata"]
        assert "I independently verified" not in message_event["summary"]


def test_activity_feed_enforces_independent_first_private_messages_and_path_scope() -> None:
    with TemporaryDirectory() as td:
        workspace, state_dir, cfg, _, revision, event_seq = _seed_review(Path(td))
        policy_path = cfg.orchestrator_dir / "review_policy.json"
        policy_doc = {
            "multi_agent_review": {
                "enabled": True,
                "required_independent_observers": ["observer:gpt", "observer:gemini"],
                "review_room": {
                    "enabled": True,
                    "independent_first": True,
                    "allow_observer_discussion": True,
                    "workspace_isolation": True,
                },
                "observers": {
                    "gpt": {"allowed_paths": ["src/**"]},
                    "gemini": {"allowed_paths": ["src/**"]},
                },
            }
        }
        policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")

        gpt_svc = LapoMcpService(
            workspace,
            workspace_alias="phase3_demo",
            state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gpt"),
        )
        gemini_svc = LapoMcpService(
            workspace,
            workspace_alias="phase3_demo",
            state_dir=state_dir,
            rule_profile=resolve_rule_profile("workspace_full_access"),
            principal=make_builtin_principal("observer:gemini"),
        )

        finding = _finding(revision, event_seq)
        finding["phase_id"] = None
        assert gpt_svc.submit_review_finding(
            finding=finding,
            review_complete=True,
            idempotency_key="iso-gpt-finding",
        )["ok"]
        assert gpt_svc.post_review_message(
            message="Private scratchpad note for GPT only.",
            finding_id="finding_gpt_001",
            scope="private",
            idempotency_key="iso-gpt-private-msg",
        )["ok"]
        assert gpt_svc.suggest_live_request(
            finding_id="finding_gpt_001",
            rationale="Boundary behavior should be explicit.",
            requested_action="Add a boundary test.",
            idempotency_key="iso-gpt-suggestion",
        )["ok"]

        # While independent review is still open, Gemini must not see any of GPT's review.* events.
        gemini_before = gemini_svc.get_activity(after_seq=0, limit=100)
        assert gemini_before["ok"]
        assert [e for e in gemini_before["events"] if e["event_type"].startswith("review.")] == []

        # GPT still sees its own review.* events, including its own private message event.
        gpt_before = gpt_svc.get_activity(after_seq=0, limit=100)
        gpt_types = [e["event_type"] for e in gpt_before["events"] if e["event_type"].startswith("review.")]
        assert "review.finding.submitted" in gpt_types
        assert "review.independent_pass.completed" in gpt_types
        assert "review.message.posted" in gpt_types
        assert "review.live_request.suggested" in gpt_types

        # Gemini finishes its independent pass -> cross_review opens.
        assert gemini_svc.submit_review_finding(
            finding=None,
            no_findings=True,
            review_complete=True,
            idempotency_key="iso-gemini-done",
        )["ok"]
        assert gpt_svc.post_review_message(
            message="Cross-review summary visible to peers.",
            finding_id="finding_gpt_001",
            scope="cross_review",
            idempotency_key="iso-gpt-shared-msg",
        )["ok"]

        gemini_after = gemini_svc.get_activity(after_seq=0, limit=100)
        gemini_review_events = [e for e in gemini_after["events"] if e["event_type"].startswith("review.")]
        gemini_types = [e["event_type"] for e in gemini_review_events]
        assert "review.finding.submitted" in gemini_types
        assert "review.no_findings.declared" in gemini_types
        assert gemini_types.count("review.independent_pass.completed") == 2
        assert "review.stage.changed" in gemini_types
        assert "review.live_request.suggested" in gemini_types

        stage_event = next(e for e in gemini_review_events if e["event_type"] == "review.stage.changed")
        assert stage_event["actor_id"] == "system:lapo"
        assert stage_event["actor_role"] == "system"
        assert stage_event["metadata"]["triggered_by_actor_id"] == "observer:gemini"

        # Gemini sees the shared message event, never GPT's private message event.
        msg_events = [e for e in gemini_review_events if e["event_type"] == "review.message.posted"]
        assert len(msg_events) == 1
        assert msg_events[0]["metadata"]["message_scope"] == "shared"
        assert msg_events[0]["metadata"]["requested_scope"] == "cross_review"

        # Narrowing Gemini's path scope must also hide finding-bound review.* events on disallowed files.
        policy_doc["multi_agent_review"]["observers"]["gemini"]["allowed_paths"] = ["docs/**"]
        policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")
        gemini_narrowed = gemini_svc.get_activity(after_seq=0, limit=100)
        narrowed_finding_events = [
            e for e in gemini_narrowed["events"]
            if e["event_type"].startswith("review.") and e.get("metadata", {}).get("finding_id") == "finding_gpt_001"
        ]
        assert narrowed_finding_events == []


def test_review_room_repairs_journal_pending_on_idempotent_retry() -> None:
    with TemporaryDirectory() as td:
        _, _, _, journal, revision, event_seq = _seed_review(Path(td))
        policy = _policy()
        room = _room(journal, policy)
        gpt = make_builtin_principal("observer:gpt")
        gemini = make_builtin_principal("observer:gemini")
        orig_append = journal.append_event

        def _fail_append(*_args, **_kwargs):
            raise OSError("simulated journal outage")

        # 1) Finding submission fails during journaling, then repairs cleanly on retry.
        journal.append_event = _fail_append
        pending_finding = room.submit_review(
            gpt,
            policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq),
            no_findings=False,
            review_complete=True,
            idempotency_key="retry-finding-key",
        )
        assert not pending_finding["ok"] and pending_finding["status"] == "journal_pending"

        journal.append_event = orig_append
        repaired_finding = room.submit_review(
            gpt,
            policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq),
            no_findings=False,
            review_complete=True,
            idempotency_key="retry-finding-key",
        )
        assert repaired_finding["ok"] and repaired_finding["status"] == "duplicate"
        assert repaired_finding["idempotent_replay"] is True

        # Open cross-review.
        assert room.submit_review(
            gemini,
            policy.authorize(gemini, "finding"),
            finding=None,
            no_findings=True,
            review_complete=True,
            idempotency_key="retry-gemini-done",
        )["ok"]

        # 2) Shared message fails during journaling, then repairs with requested_scope preserved.
        journal.append_event = _fail_append
        pending_msg = room.post_message(
            gemini,
            policy.authorize(gemini, "discussion"),
            message="Verified on retry.",
            finding_id="finding_gpt_001",
            scope="cross_review",
            idempotency_key="retry-msg-key",
        )
        assert not pending_msg["ok"] and pending_msg["status"] == "journal_pending"

        journal.append_event = orig_append
        repaired_msg = room.post_message(
            gemini,
            policy.authorize(gemini, "discussion"),
            message="Verified on retry.",
            finding_id="finding_gpt_001",
            scope="cross_review",
            idempotency_key="retry-msg-key",
        )
        assert repaired_msg["ok"] and repaired_msg["status"] == "duplicate"
        assert repaired_msg["idempotent_replay"] is True

        # 3) Live request suggestion fails during journaling, then repairs cleanly on retry.
        journal.append_event = _fail_append
        pending_sugg = room.suggest_live_request(
            gpt,
            finding_id="finding_gpt_001",
            rationale="Need a regression test.",
            requested_action="Add boundary test.",
            idempotency_key="retry-sugg-key",
        )
        assert not pending_sugg["ok"] and pending_sugg["status"] == "journal_pending"

        journal.append_event = orig_append
        repaired_sugg = room.suggest_live_request(
            gpt,
            finding_id="finding_gpt_001",
            rationale="Need a regression test.",
            requested_action="Add boundary test.",
            idempotency_key="retry-sugg-key",
        )
        assert repaired_sugg["ok"] and repaired_sugg["status"] == "duplicate"
        assert repaired_sugg["idempotent_replay"] is True

        # Repeating all three again must not create duplicate events.
        assert room.submit_review(
            gpt,
            policy.authorize(gpt, "finding"),
            finding=_finding(revision, event_seq),
            no_findings=False,
            review_complete=True,
            idempotency_key="retry-finding-key",
        )["status"] == "duplicate"
        assert room.post_message(
            gemini,
            policy.authorize(gemini, "discussion"),
            message="Verified on retry.",
            finding_id="finding_gpt_001",
            scope="cross_review",
            idempotency_key="retry-msg-key",
        )["status"] == "duplicate"
        assert room.suggest_live_request(
            gpt,
            finding_id="finding_gpt_001",
            rationale="Need a regression test.",
            requested_action="Add boundary test.",
            idempotency_key="retry-sugg-key",
        )["status"] == "duplicate"

        events = journal.read_events(after_seq=0, limit=500, observer_safe_only=False)["events"]
        assert sum(e["event_type"] == "review.finding.submitted" for e in events) == 1
        assert sum(e["event_type"] == "review.independent_pass.completed" for e in events) == 2
        assert sum(e["event_type"] == "review.stage.changed" for e in events) == 1
        assert sum(e["event_type"] == "review.message.posted" for e in events) == 1
        assert sum(e["event_type"] == "review.live_request.suggested" for e in events) == 1
        msg_evt = next(e for e in events if e["event_type"] == "review.message.posted")
        assert msg_evt["metadata"]["message_scope"] == "shared"
        assert msg_evt["metadata"]["requested_scope"] == "cross_review"


def test_activity_journal_last_event_seq_syncs_across_instances() -> None:
    with TemporaryDirectory() as td:
        journal_dir = Path(td) / "review_journal"
        journal_a = ActivityJournal(journal_dir, project_id="sync_demo", run_id="run_a")
        assert journal_a.last_event_seq == 0

        journal_b = ActivityJournal(journal_dir, project_id="sync_demo", run_id="run_b")
        journal_b.append_event("phase.started", "Started from process B", phase_id=1)
        assert journal_a.last_event_seq == 1

        journal_b.append_event("tool.call.completed", "Second event from process B", phase_id=1)
        assert journal_a.last_event_seq == 2


