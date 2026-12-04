"""incident_to_fix.fix: Draft_Fix verification in isolated worktrees (Req 9.1–9.5)."""

from .patch import FilePatch, PatchError, is_test_path, parse_patch, split_patch
from .provider import RepoFixProvider, build_fix_provider, default_restore_source
from .runner import CommandRunner, SubprocessRunner, format_command
from .scope import PathScope, PathScopeError, ScopeResult
from .verifier import (
    FixVerificationResult,
    FixVerifier,
    ReviseFn,
    VerificationAttempt,
    VerifierSettings,
    derive_repro_filter,
)

__all__ = [
    "CommandRunner",
    "FilePatch",
    "FixVerificationResult",
    "FixVerifier",
    "PatchError",
    "PathScope",
    "PathScopeError",
    "RepoFixProvider",
    "ReviseFn",
    "build_fix_provider",
    "default_restore_source",
    "ScopeResult",
    "SubprocessRunner",
    "VerificationAttempt",
    "VerifierSettings",
    "derive_repro_filter",
    "format_command",
    "is_test_path",
    "parse_patch",
    "split_patch",
]
