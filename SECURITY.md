# Security policy

## Threat model

Wardgate assumes that operators control the binary, YAML policy, audit directory, trusted public keys and upstream configuration. Route all client traffic through the gateway. A client with direct upstream access can bypass it.

| Threat | v0.1 control | Residual risk |
| --- | --- | --- |
| Untrusted agent requests a dangerous operation | Default deny, first matching tool rule, argument checks and optional approval | A permitted tool can misrepresent its behavior. Regexes cannot parse arbitrary SQL or shell syntax. |
| File traversal or internal URL | Lexical path checks, domain globs and private IP checks | Symlinks, redirects followed by tools, DNS rebinding and alternate encodings require upstream controls. |
| Credential exposure | Pre-call scanning, optional response redaction and filtered child environment | Detection is heuristic. Encodings, split messages and unknown formats can evade it. Tool names, session IDs and other metadata may be sensitive. |
| Resource exhaustion | Session call budgets, token buckets and size limits | Limits are in memory. New sessions and restarts can replenish them. No host CPU, memory or disk quota is imposed. |
| Compromised local server | Linux Landlock and seccomp with --require-sandbox | Optional mode can degrade. TCP port rules do not constrain every network protocol or destination. Remote servers run outside this sandbox. |
| Log editing, deletion or replay | Signed Merkle checkpoints, pinned public key and prior trusted prefix | Unsigned or unanchored history can be replaced. A crash can lose unsynced events. |

**A local audit log without an external anchor does NOT protect against an attacker with full host or signing-key control.** Retain checkpoints and the trusted verification key independently. An anchor can establish a prior commitment but cannot establish that the gateway observed every operation or that later signatures remain trustworthy after compromise.

Keep HTTP listeners private. Provide authentication, TLS and egress controls at the deployment boundary. Treat approval webhooks as trusted recipients of tool arguments. Restrict access to logs and keys, keep them outside child grants, and use separate signing keys per origin.

## Outside v0.1

Client identity, prompt-injection prevention, semantic validation of tool behavior, remote execution isolation, distributed quotas, external witness consensus, KMS/HSM custody, post-quantum signatures and partial proof verification are outside this release.

## Responsible disclosure

Use [GitHub private vulnerability reporting](https://github.com/monxley/wardgate/security/advisories/new) if enabled. Otherwise ask a maintainer for a private channel in a public issue without posting exploit details. Include the affected revision, OS and kernel, a minimal sanitized policy and reproduction, expected behavior and impact. Replace all real credentials and customer data with fixtures. Coordinate publication with maintainers.
