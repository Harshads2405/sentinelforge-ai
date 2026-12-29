# Safe execution policy

Safe execution is deny-by-default. No API endpoint currently executes arbitrary commands.

Required controls before enabling patch/test execution:

- Execute only inside an ephemeral, isolated worker or VM with a dedicated unprivileged user.
- Mount only a temporary workspace; never mount the host filesystem, Docker socket, credentials, or the Git metadata directory.
- Accept a command only when its executable and arguments match a versioned allowlist. Shell parsing, chaining, redirection, and command substitution are rejected.
- Require a short-lived, single-use approval token bound to the project, patch digest, test plan, actor, and expiry.
- Apply resource limits for CPU, memory, disk, process count, network, and wall-clock time.
- Default to no network egress; allow only explicitly approved destinations.
- Capture stdout, stderr, exit status, resource usage, image/workspace digest, and approval ID in the audit trail.
- Destroy the worker and workspace after every run, including failures.

The production implementation uses `EXECUTION_BACKEND=container` and invokes a
rootless Podman/Docker-compatible runtime with `--network none`, a read-only
root filesystem, dropped capabilities, no-new-privileges, PID/memory/CPU
limits, a bounded tmpfs, and exactly one temporary workspace bind mount. The
workspace is destroyed by the surrounding temporary-directory lifecycle.

`EXECUTION_BACKEND=host` is retained only for local development and tests. The
production configuration validator rejects it. The implementation must not use
`shell=True`, privileged containers, credential mounts, or a Docker socket.
