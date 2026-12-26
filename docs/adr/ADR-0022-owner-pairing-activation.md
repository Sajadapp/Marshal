# ADR-0022 — Owner review and runtime activation are separate decisions

December 25, 2026. Defensive source preparation only. No authority to provision.
Retain the existing
public PE record, signature algorithm, one-shot broker protocol and
[unsigned preview gate](ADR-0021-preview-reproducibility.md).

## Decision

Use an offline owner-controlled hardware signer with a dedicated non-exportable
key, per-request approval on a trusted display and recovery by rekey. Exclude
agent, CI, builder, administrator and runtime signing routes. Reject local
software key files, unattended network signing and trust based on a receipt alone.
The owner authenticates the public anchor through a separate channel. A custodian
installs a separately reviewed verifier and protected public policy. Five distinct
account SIDs identify owner ceremony operator, administrator custodian, reviewer,
builder and agent. Only the ordinary reviewer's process SID and file digest are
matched locally. Verify all identities and effective rights externally.

Freeze source, measured builds and three distinct final hashes before approval.
Canonical ApprovalV2 binds these inputs, reviewer digest, identities, key, release,
version, epoch and UTC validity (inclusive start, exclusive end, at most 90 days).
Hash the approval into the signed Marshal pairing payload v2. Include the raw
public blob fingerprint, three named hashes and release fields. Require compact
sorted ASCII JSON and lower-case hex. The signed file contains only payload and
signature. Retain RSA-3072 PKCS#1 v1.5 SHA-256 verification and MSHPAIR1 layout.
Reject legacy manifests. The new pairing format does not change IPC framing.

Use fixed read-only 64-bit HKLM keys under SOFTWARE\Marshal. PairingReview holds
ApprovalV2 for candidates. PairingRuntime holds ActiveV2 for one exact manifest
hash, absolute installation directory and epoch. Each leaf has a separate
nonzero MinimumEpoch. Read bounded REG_BINARY and REG_QWORD values, check owners
and grants throughout and reopen on revalidation. No caller-selected store,
policy override or write API. Hold all three executable names and the manifest
with protected ancestry. Check every embedded record and exact role hash.
Revalidate activation and time before launch, handoff and helper execution.
The unprovisioned default refuses before store I/O. Keep Windows APIs and
private test doubles inside marshal-platform.

Quiesce processes before changes. The administrator advances the floor first at
cutover, leaving no valid match until the exact record is installed last. Revoke
by advancing beyond the active epoch and removing ActiveV2. Preserve floors.
Never lower or recycle epochs. Recover through higher externally witnessed epochs
and fresh approvals. Retain externally pinned history heads outside builder
custody. Local checks cannot detect whole-machine rollback. Clock integrity,
blocking older verifier generations and actual separation require owner/VM
acceptance. Admin, SYSTEM, kernel and equivalent reviewer compromise are excluded.

## Alternatives and validation

A portable mutable policy, common review/activation switch or a v1 signature
alone cannot provide distinct pending and active decisions with expiry. Reject
automatic fallback and installer privileges in the agent environment. Use
read-only native review before and after signing plus public offline planning.
Keep paired handoff separate from preview ZIPs. Test with synthetic identities,
mock stores and isolated in-memory test signatures. No live machine changes.

## Offline evidence boundary — December 25, 2026

Use a dedicated local evidence directory with exactly three executables, the
unchanged controlled source inventory and the raw controlled release build
record. Bind source_sha256 to the exact source-inputs.json bytes and
build_evidence_sha256 to the exact per-build JSON bytes, including line endings.
Treat recorded paths as data. A builder may inventory these public inputs
before an approval exists. Compare native pre-signing and returned-manifest
receipts against the measurements and each other. Only the separately trusted
native reviewer checks the fixed protected approval, token, effective file
handling and signature. Require the public archival copy of ApprovalV2 to
match the native receipt digest before comparing its five roles and bindings.
This copy never supplies an authoritative floor, caller identity or trust pin.
Keep Python output as unsigned comparison data with no signing payload,
policy selection, launcher or activation writer. Neither a comparison nor a
matching receipt proves origin, freshness, effective rights or owner consent.

Keep the local candidate inventory outside the protected stores. Require a
fresh owner decision if anything changes. No external witness client, monotonic
writer, hardware integration or deployment automation is implied by this ADR.

## References

- [Microsoft public blob layout](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_rsakey_blob)
- [Registry permissions](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) and [64-bit view](https://learn.microsoft.com/en-us/windows/win32/winprog64/accessing-an-alternate-registry-view)
- [Provider properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers) and [signature API](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsignhash)
- [NIST key lifecycle guidance](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
