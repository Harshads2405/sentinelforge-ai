from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

from .analysis_service import redact
from .config import get_settings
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


def _container_image(test_profile: str, settings) -> str:
    if test_profile == "node_test":
        return settings.execution_container_node_image
    return settings.execution_container_python_image


def _run_container_validation(root: Path, test_profile: str, timeout_seconds: int, settings) -> dict:
    """Run the allowlisted profile in a disposable, network-isolated container.

    The runtime must be configured as rootless by the deployment operator. The
    command intentionally mounts only the temporary patched workspace, never
    the host filesystem, credentials, or Docker socket.
    """
    runtime = shutil.which(settings.execution_container_runtime)
    if not runtime:
        raise ValidationExecutionError(f"Configured execution runtime is unavailable: {settings.execution_container_runtime}")
    source = str(root).replace("\\", "/")
    container_name = f"sentinelforge-validation-{secrets.token_hex(8)}"
    command = [
        runtime,
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit",
        str(settings.execution_container_pids_limit),
        "--memory",
        settings.execution_container_memory_limit,
        "--cpus",
        settings.execution_container_cpu_limit,
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={settings.execution_container_tmpfs_size}",  # nosec B108 - container-internal tmpfs, not a host temp directory
        "--mount",
        f"type=bind,src={source},dst=/workspace,rw",
        "--workdir",
        "/workspace",
        "--env",
        "CI=1",
        "--env",
        "PYTHONUNBUFFERED=1",
        "--env",
        "HOME=/tmp",
        _container_image(test_profile, settings),
        *ALLOWED_TEST_PROFILES[test_profile],
    ]
    try:
        completed = subprocess.run(
            command,
            cwd=root,
            env={"PATH": os.environ.get("PATH", "")},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        return {
            "status": "timed_out",
            "exit_code": None,
            "stdout": _bounded_output(error.stdout),
            "stderr": _bounded_output(error.stderr),
            "command": test_profile,
            "workspace_metadata": {
                "workspace_destroyed": True,
                "base_commit_sha": None,
                "isolation_backend": "container",
                "network": "none",
                "read_only_rootfs": True,
                "runtime": settings.execution_container_runtime,
            },
        }
    return {
        "status": "passed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "stdout": _bounded_output(completed.stdout),
        "stderr": _bounded_output(completed.stderr),
        "command": test_profile,
        "workspace_metadata": {
            "workspace_destroyed": True,
            "base_commit_sha": None,
            "isolation_backend": "container",
            "network": "none",
            "read_only_rootfs": True,
            "runtime": settings.execution_container_runtime,
            "resource_limits": {
                "memory": settings.execution_container_memory_limit,
                "cpus": settings.execution_container_cpu_limit,
                "pids": settings.execution_container_pids_limit,
            },
        },
    }


def run_validation(repository_url: str, branch: str, expected_commit_sha: str, patch_diff: str, test_profile: str, timeout_seconds: int, token: str | None = None) -> dict:
    settings = get_settings()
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
            # Never expose repository credentials or Git metadata to the test
            # runner. The host clone is only a staging step for commit binding.
            shutil.rmtree(root / ".git", ignore_errors=True)
            if settings.execution_backend == "container":
                result = _run_container_validation(root, test_profile, timeout_seconds, settings)
                result["workspace_metadata"]["base_commit_sha"] = expected_commit_sha
                return result
            if settings.app_env.strip().lower() == "production":
                raise ValidationExecutionError("Host execution is disabled in production; configure EXECUTION_BACKEND=container")
            environment = {"PATH": os.environ.get("PATH", ""), "CI": "1", "PYTHONUNBUFFERED": "1", "HOME": str(root)}
            try:
                completed = subprocess.run(ALLOWED_TEST_PROFILES[test_profile], cwd=root, env=environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout_seconds, shell=False, check=False)
            except subprocess.TimeoutExpired as error:
                return {"status": "timed_out", "exit_code": None, "stdout": _bounded_output(error.stdout), "stderr": _bounded_output(error.stderr), "command": test_profile, "workspace_metadata": {"workspace_destroyed": True, "base_commit_sha": expected_commit_sha}}
            return {"status": "passed" if completed.returncode == 0 else "failed", "exit_code": completed.returncode, "stdout": _bounded_output(completed.stdout), "stderr": _bounded_output(completed.stderr), "command": test_profile, "workspace_metadata": {"workspace_destroyed": True, "base_commit_sha": expected_commit_sha, "isolation_backend": "host-development-only"}}
        except (RepositorySyncError, OSError, subprocess.SubprocessError) as error:
            raise ValidationExecutionError(str(error)[-1000:]) from error
