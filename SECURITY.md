# PolicyProof security notes

- Policy and evidence are local-only. RoundTable and PluginProof are read-only inputs.
- SHA-256 detects changed bytes relative to a separately trusted pin; a local hash is not a signature or proof of publisher identity.
- Policy pin is a local fixture pin and is not owner-signed. Policy history is hash-chained but not externally anchored.
- Grant records are scoped and expiring; no grant is active in the live policy. Revocation binds exact plugin ID and PluginProof manifest digest.
- PluginProof manifest authenticity is synthetic HMAC only. PolicyProof does not elevate it to production trust.
- Approval receipt order, distinct role principals, expiry, nonce, parent links, policy pin and all four evidence digests are checked. Synthetic HMAC is publicly known fixture material and does not authenticate real people. Real approval status remains NOT VERIFIED.
- Muse checkpoint, David approval and execution authorization cannot be inferred from text, plugin verdicts or a receipt's self-asserted status.
- Any global/module/plugin STOP blocks. No automatic clearing path exists.
- Conflict resolution is deterministic and fail-closed: BLOCK > MODIFY > ALLOW.
- All policy decisions force permitted=false, release_authorized=false and release_executed=false.
- No arbitrary plugin code execution, network, subprocess, filesystem-write integration, phone operation, install, signup, secret handling, spend, release or external send.
- Python standard-library in-process policy verifier is not an OS sandbox. Production deployment requires independently provisioned signing keys, verified owner identity, durable anti-rollback storage, trusted time, external audit anchoring and separately reviewed execution isolation.
