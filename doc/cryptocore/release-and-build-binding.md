# Release acceptance, executable identity and provider-policy binding

## Accepted objects

An approved deployment must bind the running ELF executable, the actually mapped
libcrypto and libssl objects, the validated-provider image, its integrity
configuration, operating environment, individual service scopes and key origin.
Matching only a provider digest is insufficient.

The native loader identifies `/proc/self/exe`, resolves the actual OpenSSL/TLS
symbols and checks their mapped device/inode against opened library objects.
All three must be distinct native ELF files; library roles require shared
objects. Root ownership, no symlinks in the resolved trust path, no group/world
writes and single-link regular files apply. A replaced executable/library on
disk cannot inherit a running process's qualification. Dynamic-loader injection
variables are refused. Hash caching requires unchanged inode, metadata and
nanosecond timestamps; a cache is not an alternative trust decision.

The qualifier binds these exact SHA-384 values and the library version through
`build-binding.schema.json`. Each approved request/frame rechecks its applicable
qualification and service scope. Self-test health, algorithm selection and
per-operation approved indicators remain required independently.

## Noncircular provider-policy digest

New qualified releases use `BTXCC-RELEASE-2`. The historically named
`provider_manifest_digest` field contains this explicitly versioned construction:

```
SHA384("BTXCC-PROVIDER-POLICY-1" || 00 ||
       canonical_json(provider_manifest excluding only qualification_claim_sha384))
```

The release also carries
`provider_policy_digest_algorithm = "BTXCC-PROVIDER-POLICY-1"`.
The full candidate manifest must already specify approved mode, qualification
enabled, its qualification file path, and a syntactically valid placeholder for
the eventual qualification hash. Only that hash is excluded. Module/configuration
hashes, paths, profile, import provenance, expected peers, key references,
qualification ID and every other field remain inside the digest.

This resolves the dependency between a qualification record and the release it
qualifies. It does not allow mutable policy. Changing an endpoint, approved-key
origin rule, trust reference or another included field requires an authenticated
new release/policy acceptance, even if the executable bytes stay the same.
Shared JSON vectors test byte-for-byte Python/C++ agreement, including UTF-8,
escaped strings, nesting and signed 64-bit integers.

The installer-specific provider manifests, qualification records, release
envelopes and accepted-release records live outside the immutable signed file
payload. The runtime recomputes the policy digest from its actual loaded manifest
and compares it with the pinned acceptance record. A caller-supplied digest is
not accepted as proof of the candidate policy.

## Provisioning sequence

1. Establish an independently authenticated bootstrap installation. Its exact
   verifier, libraries, root keys and qualification come from the institution's
   initial trusted installation/laboratory process. A new candidate cannot
   qualify itself.
2. Build a new immutable, root-owned versioned payload. Include native binaries,
   cryptographic libraries, the selected Python interpreter and all imported
   application code where relevant, plus signed fixed entrypoint descriptions.
   No service account can modify this tree. Do not use a mutable `current` link.
3. Prepare the candidate's root-owned provider manifest outside the payload.
   Set all actual policy fields, including its future qualification file path,
   and a zero placeholder for `qualification_claim_sha384`. Compute the
   versioned policy digest with the qualified bootstrap.
4. Create and threshold-sign a version-2 release manifest binding all payload
   files, that policy digest, product/channel, expiry and an increasing counter.
   Distinct authority IDs backed by the same key cannot form a quorum.
5. Run `btx-cryptocore-deploy accept --config ...`. The command reads the trusted
   candidate manifest itself, verifies its projection, verifies threshold release
   signatures and all payload bytes, and atomically publishes accepted state.
   It rejects old counters, equal-counter equivocation and circular record paths.
6. The independent qualifier issues the version-2 deployment record for the
   actual accepted build, services, module, operating environment and key origin.
   It pins the acceptance record's SHA-384 and the accepted release identity.
   TLS and hardware services require their additional construction/device records.
7. Fill the sole excluded provider-manifest hash with that qualification record's
   SHA-384. This does not change the accepted policy digest. The native runtime
   checks the claim, acceptance, actual policy and actual mapped build before use.

Use separate accepted deployment channels/records for distinct service policies
and executable claims. A single immutable binary payload may be reused across
these reviewed installations. The release counter is not a blockchain height.

## Launch control

The supplied systemd units invoke a fixed, independently trusted bootstrap Python
interpreter with isolated mode and a fixed deployment entry script. The launch
configuration is administrator owned. It references an entrypoint description
inside the signed payload, not arbitrary executable/argument input from a remote
client.

`BTXCC-ENTRYPOINT-1` selects a native ELF program or an isolated Python program.
Python entrypoints specify an accepted ELF interpreter, an accepted script and
fixed arguments; the launcher inserts `-I -B` before the script. Application
imports live in the reviewed payload. Shebang scripts are not executed through
the descriptor launcher.

Before launch, the verifier checks the accepted manifest and every file, hashes
the exact descriptor bytes it parses, opens the selected executable and verifies
its final descriptor bytes again. It executes that opened inode with a controlled
environment. This closes pathname replacement between verification and exec.
The immutable administrator-owned payload remains the boundary for subsequent
interpreter imports and shared-library loading. Never modify it in place.

## Evidence and limits

Actual-provider negative matrices exercise modified applications/libraries,
wrong policy digests, unqualified service scopes, altered acceptance records,
expiry, counters, and unauthorized imported-key policy changes. The isolated
fixtures explicitly use synthetic qualification records to test enforcement;
they are not a production qualification ceremony.

Root-controlled acceptance records and durable counters protect against ordinary
service compromise and isolated state rollback. An administrator who can replace
all trusted bootstrap files and independent state is outside this local software
guarantee. Retain signed release history and independent monotonic/checkpoint
evidence according to the deployment's threat model.
