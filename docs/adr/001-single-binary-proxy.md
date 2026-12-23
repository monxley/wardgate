# ADR 001 — Single-binary MCP proxy

Accepted for v0.1.0.

Agents use both local subprocesses and remote MCP endpoints. Deploying separate policy services for each transport would introduce another trust boundary and allow enforcement to drift.

Ship one Rust executable with a shared library. `wrap` frames newline-delimited JSON-RPC on child pipes. `run` proxies HTTP to one configured endpoint and processes SSE events. Both use the same parsed request for authorization and forwarding, with common scanning, policy, approvals and audit recording. Discovery and initialization pass through. Offline verification and key generation run as separate CLI invocations.

This keeps installation and policy review local. Quotas belong to a process, audit files need a single writer, and synchronous audit work contributes to request latency. Multiple replicas require separate logs and deployment-level coordination. The operator must prevent clients from reaching the upstream directly.
