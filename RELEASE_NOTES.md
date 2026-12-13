# MAVRIS 1.1.0.dev6 · private engineering build

**Unsigned. Not a stable release. Do not redistribute.** Application
source: [c1e2b42](https://github.com/RobLe3/mavris/commit/c1e2b42).
The installed macOS 1.0.0-rc15 baseline is separate. Do not replace it
with this build.

An empty model selector no longer expands to general discovery.
Use complete option names and absolute configured roots. The bundled
guide and CLI were checked together on both ARM64 test environments.

The scanner worker checks the dispatched file identity against the open
file and its current path on entry and exit. It refuses a mismatch.
Startup now tests opening a disposable input for update and changing
its permissions, not just creating a new file. Linux requires libseccomp
with the fchmodat2 syscall definition. This does not provide an atomic
snapshot or guarantee that untrusted files are safe.

The [ARM64 test record](docs/platform-support.md#scope-and-packaged-instructions)
covers macOS and a local Debian container. It does not establish native
Windows, x86-64, other Linux distributions or security equivalence across
all hosts. Offline setup passed on those ARM64 environments; Mac outbound
attempts were not fully observed. See [setup and recovery](docs/experimental-setup.md)
and [archive checksums](docs/licensing.md#offline-installer-refresh--b362db0).
Verify the exact archive before use in a disposable account. Rebuilding
may change the SBOM serial number and timestamp, and thus the archive hash.

No scanner versions, production indicators or database schema changed from
dev5. The candidate intelligence register is **not active**. The private
[license review](docs/licensing.md) still has open rights and native
dependency questions. No package publication or automatic upgrade.
See [changes](CHANGELOG.md) and [security reporting](SECURITY.md).
