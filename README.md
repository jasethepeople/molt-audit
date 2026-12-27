# MOLT Audit

Audit and verification tooling for MOLT Core: a verifier, canonical/event modules, and a TypeScript server, checked against the MOLT Core specification.

## What's inside

- `MOLT-CORE-SPEC.md` — the specification being audited against.
- `verifier.mjs` — the verifier.
- `audit.mjs`, `molt-canonical.mjs`, `molt-event.mjs` — audit, canonicalization, and event modules.
- `src/` — the TypeScript implementation (`a2a/`, `audit/`, event bus, loader, logger, retry, router, server).
- `gate/approval.ts` — the approval gate.
- `tests/audit.test.ts` — the test suite.
- `REPORT.md` — the audit report.

## Tech

TypeScript, Node.js (`.mjs` tooling).

## Status

Working audit tooling with a recorded report.
