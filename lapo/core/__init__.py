"""Shared orchestration engine modules.

Public classes are resolved lazily. Importing a focused core submodule (for
example live_request_manager) must not eagerly import the orchestrator,
because the orchestrator also depends on review bridge modules that import
core submodules.
"""

from importlib import import_module


__all__ = [
    "CompactionManager",
    "ContextManager",
    "FileLockManager",
    "LiveRequestManager",
    "PhaseManager",
    "ProjectOrchestrator",
    "RecoveryManager",
    "UsageLedger",
    "VerificationManager",
    "publish_live_request_file",
]


_EXPORT_MODULES = {
    "CompactionManager": "lapo.core.compaction_manager",
    "ContextManager": "lapo.core.context_manager",
    "FileLockManager": "lapo.core.file_lock_manager",
    "LiveRequestManager": "lapo.core.live_request_manager",
    "PhaseManager": "lapo.core.phase_manager",
    "ProjectOrchestrator": "lapo.core.orchestrator",
    "RecoveryManager": "lapo.core.recovery_manager",
    "UsageLedger": "lapo.core.usage_ledger",
    "VerificationManager": "lapo.core.verification_manager",
    "publish_live_request_file": "lapo.core.live_request_manager",
}


def __getattr__(name: str):
    module_name = _EXPORT_MODULES.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    value = getattr(import_module(module_name), name)
    globals()[name] = value
    return value