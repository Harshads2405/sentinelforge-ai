from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

from .analysis_service import redact
from .repository_indexer import RepositorySyncError, _run_git, _validate_url


ALLOWED_TEST_PROFILES = {
    "python_compile": ["python", "-m", "compileall", "-q", "."],
    "python_pytest": ["python", "-m", "pytest", "-q"],
    "node_test": ["npm", "test", "--", "--runInBand"],
}
MAX_OUTPUT_BYTES = 100_000


class ValidationExecutionError(RuntimeError):
    pass


def allowed_test_profiles() -> tuple[str, ...]:
    return tuple(sorted(ALLOWED_TEST_PROFILES))


def _bounded_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return redact(value[-MAX_OUTPUT_BYTES:])


def run_validation(repository_url: str, branch: str, expected_commit_sha: str, patch_diff: str, test_profile: str, timeout_seconds: int, token: str | None = None) -> dict:
    if test_profile not in ALLOWED_TEST_PROFILES:
        raise ValidationExecutionError("Test profile is not allowlisted")
    if timeout_seconds < 5 or timeout_seconds > 600:
        raise ValidationExecutionError("Execution timeout is outside the allowed range")
    _validate_url(repository_url)
    with tempfile.TemporaryDirectory(prefix="sentinelforge-validate-") as workspace:
        root = Path(workspace) / "repo"
        patch_file = Path(workspace) / "proposal.patch"
        try:
            _run_git(["clone", "--depth", "1", "--single-branch", "--branch", branch, repository_url, str(root)], timeout=120, token=token)
            actual_commit = _run_git(["rev-parse", "HEAD"], cwd=root)
            if actual_commit != expected_commit_sha:
                raise ValidationExecutionError("Repository changed since the proposal was created")
            patch_file.write_text(patch_diff, encoding="utf-8", newline="\n")
            _run_git(["apply", "--check", str(patch_file)], cwd=root)
            _run_git(["apply", str(patch_file)], cwd=root)
            environment = {"PATH": os.environ.get("PATH", ""), "CI": "1", "PYTHONUNBUFFERED": "1", "HOME": str(root)}
            try:
                completed = subprocess.run(ALLOWED_TEST_PROFILES[test_profile], cwd=root, env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_seconds, shell=False, check=False)
            except subprocess.TimeoutExpired as error:
                return {"status": "timed_out", "exit_code": None, "stdout": _bounded_output(error.stdout), "stderr": _bounded_output(error.stderr), "command": test_profile, "workspace_metadata": {"workspace_destroyed": True, "base_commit_sha": expected_commit_sha}}
            return {"status": "passed" if completed.returncode == 0 else "failed", "exit_code": completed.returncode, "stdout": _bounded_output(completed.stdout), "stderr": _bounded_output(completed.stderr), "command": test_profile, "workspace_metadata": {"workspace_destroyed": True, "base_commit_sha": expected_commit_sha}}
        except (RepositorySyncError, OSError, subprocess.SubprocessError) as error:
            raise ValidationExecutionError(str(error)[-1000:]) from error
