# MAVRIS 1.1.0.dev40 · source preview

**Source only.** There is no stable release, signed installer or public
package download. [Install from a reviewed checkout](README.md#install)
in a clean user account. Keep an existing legacy Mac deployment in place.

## What changed

For a package with a `.index.json` shard map, rerun
`mavris --full --model "/path/to/package"` on the folder. Earlier previews
could return PASS despite an instruction in index metadata. A missing
shard could also hide a separate tensor mismatch, depending on entry
order. [Full now checks annotations and retains both findings](docs/platform-support.md#dev40-shard-index-checks).
This does not establish that a runtime used the metadata.

If a downloaded folder has custom code but no weights, scan the folder
again with `mavris --model "/path/to/package"`. Earlier previews could miss
the package when a loader key used JSON escapes or appeared late in a
large configuration. Discovery now retains candidates when the initial
read is inconclusive. The scanner still decides whether a loader exists.

Earlier Full scans could miss instructions under token-related field names,
even when Quick flagged them. Full now checks those fields in Safetensors
metadata and nested configuration. If you relied on an earlier PASS for
such a package, use dev40 in a separate account and rerun `mavris --full --model "/path/to/package"`.

Quick catches markers split between adjacent windows. It checks
sampled Safetensors header text for instruction patterns without searching
tensor bytes for those phrases. The read budget stays the same. A Quick
lead calls for inspection, not a malware verdict.

On macOS, managed installations keep their enrolled history even when
a shell sets XDG_DATA_HOME. Standalone wheels refuse a conflicting
location instead of creating another registry. No records are migrated.

MAVRIS checks the YARA extension and its bundled libcrypto against pinned
SHA-256 digests before scanner use and cache reuse. On a mismatch,
`mavris --doctor` returns 40. Stop and verify the installation source
before repair. Matching bytes identify the reviewed build, not its patch
status. The native advisory review remains open.

The CLI now checks the same macOS 15 minimum as setup. If the OS or
glibc version is missing or malformed, MAVRIS stops before opening
the registry. Check your environment with `mavris --doctor`.

Full scans no longer report a header twice at a read boundary. The
artifact's JSON checks include the total number of candidate headers.
The doctor command now applies worker limits to scanner imports.

Setup and scans now reject linked, shared or replaced lock files. If a
second request is active, wait for it to finish. Do not delete the lock.
Signature management never creates a missing registry.

Custom source findings now show where a marker appears and whether it
matches Python call syntax. Use [the source review guide](README.md#understanding-custom-model-code)
to prioritize mapped code. A textual match still warrants review.

Duplicate local names now produce a package-specific explanation. MAVRIS
skips the upstream template request for that file. This does not disable
other online checks.

Online comparison checks which text belongs to each template name.
Builds before dev27 could report a text match after a swap. If you relied on
that comparison, recheck the affected package with an explicit upstream
reference and `mavris --full --online --model "/path/to/package"`.
The offline `--targeted` mode cannot fetch an upstream reference.

Use `mavris` for new commands. The old checkout link is gone. The installed
compatibility command still uses the same application and audit history.
No state migration, scanner upgrade or change to active indicators is needed.

This preview includes the [Mac framework Python fix](docs/platform-support.md#dev24-framework-python).
If an earlier fresh install stopped at scanner controls, retry with the
current source. Never disable isolation to make setup pass. A managed
installation uses [upgrade or repair](docs/experimental-setup.md#verification-and-maintenance)
instead. Back up the entire state directory with the auditor stopped.
If a state check fails, restore the original environment rather than
substituting another registry or editing its binding.

## What to try

- [See why matching weights can still lead to a block](docs/preview/README.md).
- [Check one package](README.md#check-one-model). Quick helps choose what
  to inspect first. It returns 30 and cannot approve a package.
- [Read the evidence for a modified model](README.md#reading-the-evidence-for-a-modified-model).
  A suspicious instruction does not prove execution.

## Limits

Use a disposable account for evaluation. The Mac and Linux YARA wheels
include native libraries with OpenSSL version markers that [match published
advisory ranges](docs/licensing.md#openssl-advisory-comparison). We have
not verified all patches or which issues apply to MAVRIS. Keep these
preview builds out of production.

Apple Silicon and Linux ARM64 are experimental. A [comparison on two
ARM64 environments](docs/platform-support.md#dev24-arm64-equivalence)
does not establish native Windows, Intel Mac or Linux x86-64 support.
Do not treat matching results as proof of equivalent isolation.

The [archive checksums](docs/licensing.md#dev40-packaging) identify unsigned
test builds. Native dependency review and Mac installer-wide observation
of network attempts remain open. No production trust keys or candidate
intelligence are activated by this preview.

[Changelog](CHANGELOG.md) · [Platform support](docs/platform-support.md) ·
[Security reporting](SECURITY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)
