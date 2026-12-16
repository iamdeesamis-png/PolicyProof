# PolicyProof — Repo 14

Dedicated local-only policy governance for Round Table + PluginProof. Python standard library only. Reads existing RoundTable and PluginProof evidence and manifests; never modifies either source repository.

## Responsibilities

- Versioned policy documents with SHA-256 pinning, parent digest and append-only hash-chained version history.
- Deterministic policy diff, tamper detection, version replay and rollback detection.
- Capability-grant lifecycle records bound to plugin ID, exact PluginProof manifest digest, policy version, capabilities, resource/operation scope, issue time and expiry. Revocation changes grant status and digest.
- Exact plugin trust revocation list keyed by plugin ID and manifest digest.
- Ordered approval receipts: Muse checkpoint -> David approval -> execution authorization. Each receipt is role-bound, distinct-actor, parent-linked, nonce-bearing, expiring, bound to exact Round Table envelope/decision and PluginProof envelope/decision digests and pinned policy digest.
- Global, per-module and per-plugin STOP. Any active STOP produces BLOCK regardless of ALLOW.
- Deterministic restrictive conflict resolution: BLOCK > MODIFY > ALLOW; malformed or unknown verdicts BLOCK.
- Evidence-bound policy decision and redacted hash-chained audit.
- Plugin execution remains disabled; PolicyProof evaluates evidence and decisions only.

## CLI

    python3 -m policyproof verify
    python3 -m policyproof evaluate
    python3 -m policyproof diff examples/policy-v1.json fixtures/policy-v2-change.synthetic.json
    python3 -m policyproof stop-check
    python3 -m policyproof verify-approvals
    python3 -m policyproof grant-check <grant.json> <PluginProof/plugin.json>
    python3 -m policyproof verify-audit

The evaluate command verifies the Round Table and PluginProof source manifests and their evidence/decision digests read-only, writes a PolicyProof decision record, and appends a redacted hash-chained audit. A BLOCK exit code is expected for the current live evidence.

## Approval security boundary

The verifier refuses missing, reordered, duplicate-actor, expired, forged, wrong-policy or wrong-evidence receipts. The current live approval chain is empty. Synthetic HMAC receipts are test fixtures only: the key is public test material, not a production identity mechanism. There is no production signature backend, trusted identity provider, owner key store, or authority to treat a test receipt as real Muse/David approval. production_authenticated is always false; execution flags are always false.

## Plugin trust and grants

PolicyProof checks local PluginProof manifest content and exact manifest digest binding. PluginProof itself uses a public HMAC-SHA256-TEST-ONLY fixture authenticator, not production publisher signatures. Revocation entries identify exact plugin ID + manifest digest. Default grant set is empty. Grant scopes are resource/operation allowlists and grants expire. No plugin code is imported or executed.

## STOP

Global, module and plugin STOP records are policy inputs. Any active matching STOP is a hard BLOCK and overrides all ALLOW verdicts. A missing/empty STOP registry is not proof that an external STOP channel is clear; the live file labels its status as not an attestation. There is no automatic STOP clearing operation.

## Current live result

See examples/live-policy-decision.json and STATUS.md. Current result is BLOCK (42/42 tests PASS). Round Table and PluginProof both return BLOCK; no active capability grants exist; the live approval chain is empty. All execution/release flags remain false.
