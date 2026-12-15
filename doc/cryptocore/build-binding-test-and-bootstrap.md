# Executable binding, bootstrap trust and qualification tests

The qualified Linux service layout uses a native ELF application, a separately
mapped ELF `libcrypto`, and a separately mapped ELF `libssl`. The runtime binds
their exact paths and SHA-384 digests to the accepted release. It identifies the
application through `/proc/self/exe` and the libraries through their actual
loaded symbols and `/proc/self/maps`; a pathname replacement cannot relabel an
older mapped object. The three files must have different device/inode pairs.
Static linking is outside this version of the approved deployment profile.
Public BTX builds remain independent of this optional service layout.

Build hashes are cached only while device, inode, length, owner, group, mode,
link count and nanosecond modification/change times remain identical. A
changed object is rehashed. Named service authorization is checked separately:
a qualified TLS endpoint does not automatically authorize signing, storage or
another service.

The deployment launcher verifies the bytes of the final opened ELF descriptor
against its signed release entry and executes that descriptor. A shebang is not
accepted. Python services use an accepted native interpreter and a signed
`BTXCC-ENTRYPOINT-1` descriptor selecting the isolated script invocation and
fixed arguments. Every script/package file belongs in the signed release
manifest. Publish releases in new versioned directories and preserve accepted
payloads without in-place modification.

## Provider policy without a hash dependency cycle

`BTXCC-RELEASE-2` binds the digest of the candidate's provider policy using the
explicit algorithm `BTXCC-PROVIDER-POLICY-1`. The digest is SHA-384 over the ASCII
domain `BTXCC-PROVIDER-POLICY-1` followed by one zero byte and canonical JSON of
the entire provider manifest, excluding only its top-level
`qualification_claim_sha384` field. The qualification-claim path, approved-mode
flag, module and integrity hashes, operating environment, approved import
policies, service configuration and all other fields remain covered.

This permits the installation sequence to finish without a circular hash:

1. Prepare the complete candidate provider policy with the final claim path,
   `deployment_qualified: true`, and a syntactically valid placeholder claim
   digest. Keep it unavailable to protected services until finalization.
2. Compute the domain-bound policy digest using the established bootstrap
   verifier. Sign the immutable release payload and that policy digest.
3. Accept the release using the actual candidate policy file. Acceptance records
   the policy algorithm and digest, exact build and monotonic release state.
4. The deployment authority provisions the reviewed qualification claim binding
   the accepted release and permitted named services.
5. Fill the candidate manifest's excluded claim digest with the exact claim
   digest. The projected provider policy is unchanged. Runtime startup still
   verifies the actual pinned claim and acceptance before protected operations.

Candidate provider policy, qualification claim and acceptance record reside
outside the immutable signed application payload. A policy change other than
the excluded claim digest requires new authenticated policy/release evidence.
Legacy version-1 release records remain readable by historical verification;
new qualified deployment acceptance requires version 2.

## Initial trust provisioning

The first qualified installation requires an independent trust anchor. The
deployment authority authenticates the bootstrap verifier, release-signing
keys, module and operating environment, and provisions its reviewed acceptance
and qualification records through a controlled installation procedure. The
ordinary `accept` operation then uses that established verifier to authenticate
new release payloads and advance monotonic release state.

The bootstrap verifier must not be the unqualified candidate it is being asked
to approve. There is no command that infers deployment qualification from
successful algorithm tests. An administrator-generated test flag is not
laboratory evidence. The containing product does not obtain its own module
certificate by loading a validated provider.

## Repeatable enforcement matrix

The native test runner is
`contrib/cryptocore/qualification/run_build_binding_acceptance.py`.
Build a test copy of `btx-cryptocore-tool` with:

```bash
cmake -S src/cryptocore -B build-qualification \
  -DBTX_SOURCE_ROOT="$PWD" -DBTX_CRYPTOCORE_TESTS=OFF \
  -DCMAKE_BUILD_TYPE=Release '-DCMAKE_BUILD_RPATH=$ORIGIN/../lib'
cmake --build build-qualification --target btx-cryptocore-tool
```

Use the test runner in an isolated administrator identity, with a private
fixture parent whose complete ancestry satisfies the production ownership
checks. A Linux user namespace can provide that isolation on a capable test
host. Pass the exact provider installation and explicit library files:

```bash
python3 contrib/cryptocore/qualification/run_build_binding_acceptance.py \
  --binary /absolute/build-qualification/btx-cryptocore-tool \
  --module /absolute/test-fixture/fips.so \
  --integrity-config /absolute/test-fixture/fipsmodule.cnf \
  --libcrypto /absolute/qualified-library/libcrypto.so.3 \
  --libssl /absolute/qualified-library/libssl.so.3 \
  --fixture-parent /absolute/test-fixture
```

The runner copies the application, both libraries and provider into its own
fresh private directory. It confirms the copied libraries were actually mapped,
generates expressly synthetic test records, performs approved key generation
and signatures, and tests incorrect hashes, unauthorized service scope, invalid
provenance policy, revoked/expired records, acceptance counter/hash mismatch and
actual application/library replacement. It deletes the fixture. Its JSON report
always states `deployment_qualification: false`.

The historical `run_native_qualification.py` runner has also been updated to
v2 records and uses isolated application/library copies. It retains its native
key lifecycle, qualification failure-before-mutation, external-signer
no-fallback and retirement regressions. Supply the same test binary built with
the relative library RPATH above.
