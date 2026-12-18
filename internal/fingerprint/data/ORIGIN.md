# Fingerprint reference artifacts

The bundled detector and shortlist WebAssembly kernel come from [Ikaleio/dubias](https://github.com/Ikaleio/dubias) under the original MIT license (copyright xqy2006). Scoring is offline; the binary bank supplies data only, never executable code.

## Pinned upstream version

- Commit: [99c77bca4a9e07c9d17b9f3e44fd0c274e3356b7](https://github.com/Ikaleio/dubias/commit/99c77bca4a9e07c9d17b9f3e44fd0c274e3356b7)
- Bank build: 2026-12-17T10:18:43.421Z (shared-detector-v2).
- 83 model identities and 3,925 reference responses, up from 3,565. Ten batches add xhigh and max answers for GPT-6 Astra, 6.1 Sol, 6.2 Sol, 6.2 Astra and 6.3 Astra. GPT-6 Astra and 6.1 Sol share one identity.
- The ranker adjusts the four highest base candidates using the bundled upstream kernel. It applies the shortlist calibration temperature and the corresponding sequence gate. Three complete responses remain mandatory; Guard's match/mismatch thresholds and routing rules are unchanged.

| Artifact | SHA-256 |
| --- | --- |
| shared_detector.bin | a209ffa4f8b88620c884bbb3ae4494308b2a81d95996672f034413cb759ebf0f |
| rerank.wasm (from sdk/go) | de671313926e779dfd4e89fdb67428011b3bcaa88fadec5f4827bd708a507f4e |
| model_metadata.json | c9ef5dfc8ac30d4140b59b1b1768e3bd0415a73b3cf9c2c8ec2c5a1cee054cc9 |
| unified_bank.json (upstream only) | 866ae73584299f1a443399d70ca410a9c3590057a14ee642aa1625f0ae15ed89 |
| unified_reference.jsonl (upstream only) | 7421147ce74aff1bb66d467a75c494634bed3eb3cc51fb021a38c325b86abe0a |

Run the following from the repository root:

    python3 scripts/sync-fingerprint-bank.py --check
    python3 scripts/sync-fingerprint-bank.py --write

The sync script verifies the checked-in kernel and pins the data download by commit and digest. The frozen Go parity fixtures come from upstream JavaScript's decodeDetector and analyzeSharedOutputs, not from Go. Only import extensions were resolved for Node 24. The comparison checks rank order, scores, and probabilities to 1e-6.

Reference rankings are not identity verification. Updated scores may change Guard's decisions even when its policy stays unchanged. Validate existing mappings and results in observation mode before using this bank for automatic routing.
