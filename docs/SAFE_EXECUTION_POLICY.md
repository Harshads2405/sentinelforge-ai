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

The implementation must not use `shell=True`, host-path mounts, privileged containers, or Docker socket access.
