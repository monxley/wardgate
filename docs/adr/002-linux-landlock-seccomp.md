# ADR 002 — Linux child confinement

Accepted for v0.1.0.

Tool authorization cannot constrain what a child does after it receives a request. Apply defense in depth to the process launched by `wrap`. Filter common credential environment names on every platform. On Linux, prepare Landlock ABI 4 rules and a seccomp BPF filter before fork. Set no-new-privileges and apply restrictions in the child before exec.

Landlock grants filesystem access by path and TCP bind/connect access by port. Empty path lists grant read and execute access to existing system runtime directories. Explicit lists replace those defaults, so include the executable, loader, libraries and data it needs. Keep signing keys and the WAL outside all grants. Seccomp denies selected high-risk syscalls including mount, ptrace, bpf and io_uring_setup.

Default mode warns on unavailable controls to support development on older or restricted hosts. Use `--require-sandbox` to fail closed, including on non-Linux hosts. A successfully installed ruleset can still prevent startup if dependencies are missing. These controls supply neither complete network isolation nor resource limits. Use host controls for those and isolate remote MCP servers separately.
