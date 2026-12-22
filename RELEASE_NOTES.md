# MAVRIS 1.1.0.dev24 · source preview

**Source only. No stable release or downloadable installer.** Dev24 fixes scanner startup with Homebrew CPython 3.12.16 on Apple Silicon. Dev23 adds a worked example and stricter checks for third-party notices. Dev22 shows dependency verification progress and plain-language scan summaries. Dev21 guides you from setup to a first quick scan. Test bundles are unsigned and not cleared for redistribution.

Dev20 stops same-group helpers that keep the output pipe open after a supervised process exits and the scan times out.
Dev17 added the Apache-2.0
license for original code only.
The installed macOS 1.0.0-rc15 baseline is separate. Do not replace it
with this build.

Dev16 adds [state binding checks](docs/experimental-setup.md#managed-registry-binding)
for managed wheel installations. Restore the original environment if
startup refuses a changed state path. Do not copy a different database
into place or modify the markers to get past a failed check.

Dev15 [explains reference coverage by component](README.md#reading-the-evidence-for-a-modified-model)
and separates earlier findings from targeted results. A matching local
pin and a different online LFS digest produce a conflict, not a verified
reference. An actual local file mismatch still blocks. The cache key now
includes the parsed configuration. No change to prior records.

The [Windows path filter](docs/platform-support.md#windows-discovery-preflight)
is development code only. No Windows scanner or installer is enabled.

Since dev13, discovery ignores commented JSONC paths and reports invalid settings
instead of extracting paths from partial files. LM Studio inventory matching
uses the same index snapshot as discovery. See [the controls](docs/platform-support.md#discovery-snapshots).

Package assessments distinguish configured source files, relative import
markers and other utilities. No matching link is not proof of isolation.
The [offline commands](signatures/README.md#offline-management) manage
reviewed signed packs in a fresh test installation, not legacy state.

The [offline review tools](signatures/README.md#installed-review-controls)
now ship inside the wheel. The verifier accepts a caller-supplied public
key and checks one signed JSON pack. It does not activate signatures.
In dev10, audits also consult previously approved signed content when
present in a test registry. [Scope and limitations](signatures/README.md#signed-assessment-controls)
include restricted sidecar YARA. With [selective refresh](signatures/README.md#selective-refresh-in-dev10),
--new can compare changed signed predicates to historical evidence without
rereading weights. A historical non-match is not a new verification.
No publisher keys or candidate intelligence ship with this build.

Retained from dev7: macOS ARM64 discovery now checks kernel mount flags instead of relying
on a Python constant unavailable on the test Mac. Snapshot links must
point directly into the repository's local blob directory. Indirect or
ambiguous locations can therefore reduce coverage. This check is not a
guarantee against mount changes or metadata I/O.
Use complete option names and absolute configured roots. The bundled
guide and CLI were checked together on both ARM64 test environments.

The scanner worker checks the dispatched file identity against the open
file and its current path on entry and exit. It refuses a mismatch.
Startup now tests opening a disposable input for update and changing
its permissions, not just creating a new file. Linux requires libseccomp
with the fchmodat2 syscall definition. This does not provide an atomic
snapshot or guarantee that untrusted files are safe.

The [ARM64 test record](docs/platform-support.md#mount-policy-and-cache-links)
covers macOS and a local Debian container. It does not establish native
Windows, x86-64, other Linux distributions or security equivalence across
all hosts. Earlier offline setup tests passed on those ARM64 environments; Mac outbound
attempts were not fully observed. See [setup and recovery](docs/experimental-setup.md)
and [archive checksums](docs/licensing.md#dev24-packaging).
Verify the exact archive before use in a disposable account. Rebuilding
may change the SBOM serial number and timestamp, and thus the archive hash.

No scanner versions or production indicators changed from dev9. The candidate intelligence register is **not active**. The private
[license review](docs/licensing.md) still has open rights and native
dependency questions. No package publication or automatic upgrade.
See [changes](CHANGELOG.md) and [security reporting](SECURITY.md).
