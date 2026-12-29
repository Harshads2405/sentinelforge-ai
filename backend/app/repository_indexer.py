from __future__ import annotations

import json
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse


SECRET_NAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json", "secrets.json"}
SECRET_PARTS = ("secret", "credential", "password", "token", "private_key")
MAX_FILES = 20000
MAX_FILE_BYTES = 1_000_000
MAX_INDEX_CONTENT_BYTES = 256_000
MAX_TOTAL_INDEX_BYTES = 50_000_000


class RepositorySyncError(RuntimeError):
    pass


def _validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password:
        raise RepositorySyncError("Only credential-free HTTP(S) repository URLs are allowed")


def _run_git(args: list[str], cwd: Path | None = None, timeout: int = 60, token: str | None = None) -> str:
    # Preserve the host process environment required by Git for Windows DNS/TLS
    # resolution, while disabling interactive prompts and system-wide config.
    env = os.environ.copy()
    env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"})
    for variable in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(variable, None)
    if token:
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.extraHeader", "GIT_CONFIG_VALUE_0": f"Authorization: Bearer {token}"})
    result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise RepositorySyncError(result.stderr[-1000:] or "git command failed")
    return result.stdout.strip()


def _is_secret(path: Path) -> bool:
    lowered = path.name.lower()
    return lowered in SECRET_NAMES or any(part in lowered for part in SECRET_PARTS)


def _language(path: Path) -> str | None:
    return {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript", ".go": "go", ".rs": "rust", ".java": "java", ".cs": "csharp"}.get(path.suffix.lower())


def _dependencies(text: str, language: str | None) -> list[str]:
    if language == "python":
        patterns = [r"^\s*(?:from|import)\s+([A-Za-z0-9_.]+)"]
    elif language in {"typescript", "javascript"}:
        patterns = [r"(?:from|require\()\s*['\"]([^'\"]+)['\"]"]
    elif language == "go":
        patterns = [r"\"([^\"]+)\""]
    else:
        patterns = []
    found: list[str] = []
    for pattern in patterns:
        for dependency in re.findall(pattern, text, re.MULTILINE):
            if dependency not in found:
                found.append(dependency)
    return found[:100]


def sync_repository(url: str, branch: str = "main", token: str | None = None) -> dict:
    _validate_url(url)
    with tempfile.TemporaryDirectory(prefix="sentinelforge-index-") as workspace:
        root = Path(workspace) / "repo"
        _run_git(["clone", "--depth", "1", "--single-branch", "--branch", branch, url, str(root)], timeout=120, token=token)
        commit_sha = _run_git(["rev-parse", "HEAD"], cwd=root, token=token)
        files: list[dict] = []
        languages: dict[str, int] = {}
        frameworks: set[str] = set()
        services: set[str] = set()
        excluded = 0
        total_index_bytes = 0
        indexed_files: list[dict] = []
        for path in root.rglob("*"):
            if not path.is_file() or ".git" in path.parts:
                continue
            relative = path.relative_to(root).as_posix()
            if _is_secret(path) or any(part in {"node_modules", ".venv", "dist", "build"} for part in path.parts):
                excluded += 1
                continue
            if len(files) >= MAX_FILES:
                break
            size = path.stat().st_size
            item = {"path": relative, "size": size}
            language = _language(path)
            if language:
                languages[language] = languages.get(language, 0) + 1
                item["language"] = language
            if path.name in {"package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml"}:
                frameworks.add(path.name)
            if len(path.parts) > 1 and path.parts[0] in {"services", "apps", "packages"}:
                services.add(path.parts[1])
            if size <= MAX_FILE_BYTES and language:
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    symbols = re.findall(r"^(?:class|def|function|export class|export function)\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE)[:50]
                    item["symbols"] = symbols
                    if total_index_bytes < MAX_TOTAL_INDEX_BYTES:
                        content = text[:MAX_INDEX_CONTENT_BYTES]
                        total_index_bytes += len(content.encode("utf-8"))
                        indexed_files.append({
                            "path": relative,
                            "language": language,
                            "size_bytes": size,
                            "content": content,
                            "content_hash": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                            "symbols": symbols,
                            "dependencies": _dependencies(text, language),
                        })
                except OSError:
                    pass
            files.append(item)
        return {"commit_sha": commit_sha, "files": indexed_files, "metadata": {"files": files, "file_count": len(files), "indexed_file_count": len(indexed_files), "indexed_content_bytes": total_index_bytes, "excluded_count": excluded, "languages": languages, "frameworks": sorted(frameworks), "services": sorted(services), "workspace_destroyed": True}}
