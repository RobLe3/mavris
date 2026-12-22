# Source preview setup

This is a test procedure for the development branch, not an upgrade path for
the existing rc15 source deployment. Use a disposable user account or the
temporary-home test below. For the unsigned Apple Silicon managed prerelease, use the
[installer instructions](../README.md#install) instead. Offline archives remain private. The trust anchor is the independently reviewed source
checkout, **not** a checksum supplied alongside an unknown installer.

## Requirements

* macOS 15+ ARM64 with sandbox-exec and /bin/ps or Linux ARM64 with glibc 2.28+, procfs,
  Landlock ABI 3+, libseccomp.so.2 with fchmodat2 support and a recognized local state filesystem.
  See [tested environments and restrictions](platform-support.md).
* CPython 3.12 with venv and ensurepip. Use python.org on macOS or the
  distribution's matching Python and venv packages on Linux. No root,
  inference runtime, Homebrew or manual scanner installation is needed.
* Allow at least 700 MiB free in the temporary and installation locations.
  Each retained environment also consumes space. The installation prefix
  must be inside the user's home. Use a private, canonical directory without
  symlinks. Keep the same HOME and Linux XDG_DATA_HOME across invocations.

## Source checkout

From the checkout root, check the target without installing:

    ./install.sh --dry-run

Set MAVRIS_PYTHON to the absolute path of a trusted CPython 3.12 interpreter
if python3.12 is not on PATH. A dry run checks native prerequisites,
dependency locks, source lists and supplemental notices. It verifies
local wheel hashes and counts the downloads still needed. It does not
download files, test access to the package host, build the application
or run scanner probes. On Linux the distribution ID is informational. A kernel
or library version alone does not demonstrate enforced isolation.

If you have used MAVRIS before, [check the existing data](#retained-state-preflight)
before reinstalling. The installer will not recreate a missing audit lock.

If setup stops before staging:

* On macOS, the pinned yara-python 4.5.4 wheel targets macosx_15_0_arm64.
  A Mac running an earlier OS needs a different approved wheel set.
  Do not bypass the minimum by renaming the file.
* On Linux, check the exact diagnostic for glibc, procfs, Landlock or
  libseccomp. Use the distribution's libseccomp runtime package if absent;
  ask the system administrator if a required kernel control is unavailable.
  The installer never elevates privileges or changes kernel settings.
* If Python lacks venv, ensurepip, SQLite, SSL, ctypes, resource or fcntl,
  select a complete CPython 3.12 installation. If lock checks fail, restore
  the reviewed checkout. Do not copy hashes from unverified downloads.
* Free the requested space on the actual prefix and temporary filesystems,
  then repeat the dry run. A cancelled prompt or closed standard input
  stops with exit 40. Use --yes only for intentional unattended setup.
  If setup says “confirmation required”, run it from a terminal. Removing
  history or resetting configuration always requires typed confirmation.
* For an offline checkout, provide the reviewed wheel directories with
  `--wheelhouse`. A missing application wheel needs the correct `--wheel`
  path. Setup checks local file availability before asking you to install;
  it verifies the staged bytes against their pins before use. To check the
  hashes without installing, add `--dry-run`.

    ./install.sh

After confirmation this mode uses only pinned files.pythonhosted.org wheel
URLs for missing build and runtime wheels. It does not query a package index,
follow redirects or fall back to source packages. To reduce setup time,
it can [reuse the HTTPS connection](#dev35-connection-reuse) within each
stage. Each wheel must pass its own hash check before setup continues.
Local builds require the
reviewed MAVRIS source. The build environment uses eight universal wheels
in the historically Mac-named build lock. Setup checks the resulting
application wheel against its own approved SHA-256. A changed README, source,
toolchain or resource can invalidate this pin. Stop and review the build;
never substitute a locally computed digest just to bypass a mismatch.

## Private offline archives

The two [internal ARM64 archives](licensing.md#dev40-packaging)
include MAVRIS, all locked scanner wheels, rules and default configuration.
No source checkout or network download is needed at installation time.
The host still needs CPython 3.12 and the native prerequisites above.
Use only a disposable account, not the rc15 workstation installation.
These unsigned test artifacts are not cleared for distribution.

1. Select the matching archive. On macOS use
   `shasum -a 256 mavris-1.1.0.dev40-macos-arm64-experimental.tar.gz`;
   on Linux use `sha256sum mavris-1.1.0.dev40-linux-arm64-experimental.tar.gz`.
   Compare against the exact trusted review record **before extraction**.
   Stop on mismatch. The inner manifest cannot authenticate its own installer.
2. Extract into a fresh user-only directory. Open the extracted directory
   in a terminal and run `./install.sh`. Keep the tree unchanged for later
   maintenance. Extra files such as Finder metadata can invalidate verification.
   Use `--yes` for unattended operation, or `--dry-run` to validate the
   archive and prerequisites without installing. Do not supply external wheels.
3. Run `mavris --doctor` using the command path printed by setup.
   The same archive supports `--repair`, `--upgrade` and `--uninstall`.
   Removal keeps audit data. Use a fresh verified archive if a file is missing.

### Offline archive tests

From the reviewed checkout, pass the archive and the separately trusted
hex digest to `python3.12 -IB tests/offline_cli.py ARCHIVE SHA256`.
For dev17 the [previous archive checks](licensing.md#dev17-separate-source-notices)
cover 216 manifest entries each on macOS and a local Debian ARM64 container.
In the earlier macOS 27.2.1 ARM64 and Debian 13 ARM64 rehearsals, the
then-current archives passed 212/212 internal hash checks each. Missing, changed
and external wheels were refused before installation. Both fresh installs
worked from outside the checkout, passed doctor via both commands and
had empty history before an explicitly requested synthetic QUICK scan.
Removal left the model bytes and registry intact. No live model was used.

A second Debian run used `--linux-egress-control` in the same unprivileged,
network-disabled disposable container with core dumps disabled. A loopback
connection succeeded before the filter and the same subprocess was terminated
by SIGSYS afterwards. Setup and the remaining tests completed with an inherited
filter terminating processes on connect, sendto, sendmsg, sendmmsg or
io_uring_setup. Doctor still probes local bind. This is denial evidence for
those operations, not a complete trace of every descendant or a macOS
network-attempt test. Offline qualification remains open.

## Offline or prebuilt from the checkout

To check an offline source build before you start, point setup at your
local build and runtime wheels. These can be in the same directory.

    ./install.sh --dry-run --offline --wheelhouse /path/to/build-wheels \
        --wheelhouse /path/to/runtime-wheels

Exit 40 means setup could not verify the inputs or prerequisites.
For missing wheels, it reports how many and lists up to three examples.
Use the same arguments without `--dry-run` to install. Setup rechecks
the files it actually stages; a prior dry run never grants approval.

If you already have the matching private application wheel, you only
need the runtime dependencies. Add `--dry-run` to check without installing:

    ./install.sh --yes --offline --wheelhouse /path/to/wheels \
        --wheel /path/to/mavris-1.1.0.dev40-py3-none-any.whl

Repeat --wheelhouse for separate directories. To build from source offline,
omit --wheel and include the eight build dependencies in the wheelhouse.
Missing local files stop offline setup. This mode requires a prepared
checkout and compatible Python. The archive procedure above is separate.
Do not place wheels or environments under version control.

### Local installer inputs

Use regular files for the application wheel and local dependencies.
If a wheel filename is a symbolic link, even a broken one, replace it
with a verified copy of the wheel before retrying. Setup stops rather
than silently looking for that linked dependency online.

Setup checks each file before opening it, compares the opened file
with that identity and checks again after reading. It reads at most
the original size plus one byte to detect growth. The application wheel
must be smaller than 4 MiB and each dependency at most 128 MiB. The
staged copies must still match their pinned hashes. These checks do
not authenticate a checkout or protect against an untrusted installer.

### Installed native notices

With the default prefix, look in
`~/.local/lib/mavris-wheels/current/share/mavris/licenses/`.
These are additional reference texts for the native libraries, separate
from notices inside the Python packages. You can read them without
keeping the installer. If setup reports a missing or altered notice,
restore the reviewed checkout or archive rather than substituting a
different license file.

Both source and offline setup verify the texts before staging a new
release. The bundle builder compares the pinned set to the target's
native component records, excluding notices already inside the
corresponding wheels. The extra files belong to the managed release,
not the audit registry. Installing the application wheel alone does
not install them.

| ARM64 target | Shared notices | Additional target-specific notices |
|---|---|---|
| macOS | CRC32C, OpenSSL 3.5.0 and six YARA credits and notices | libquadmath license text and two Sun notices |
| Linux | Same eight texts | OpenSSL 1.1.1w |

These references document the [native dependency review](licensing.md#generated-yara-parser-notices).
They do not resolve whether every notice applies to the shipped binary
or whether all redistribution conditions have been met.

## Verification and maintenance

The default prefix is ~/.local. Both commands point into one active
environment under the prefix. Use --prefix with the same absolute prefix
for every operation. Setup does not edit shell profiles. If the prefix's
bin directory is not on PATH, invoke the absolute command it prints.

    mavris --doctor
    mavris --history
    mavris --quick --model "/path/to/a/model"

Only the last command inspects a model. Quick screening cannot approve it.
For maintenance, supply the same offline and wheel options when appropriate:

    ./install.sh --upgrade
    ./install.sh --repair
    ./install.sh --uninstall

Use --yes to suppress confirmation. Setup refuses unrelated commands and
does not adopt the existing Mac source deployment. A new environment is
staged at its permanent path. Setup runs doctor in a disposable home and
then against the intended state before switching the current symlink
under the registry lock. A failed pre-activation check leaves the previous
command target in place. This is not a transaction over the database:
doctor may initialize state. Old environments are retained on replacement.
Repair reinstalls the environment and can restore missing managed commands;
it cannot recover a missing registry, missing configuration or a broken
management pointer. Do not remove the registry to resolve setup errors.

### Managed registry binding

In dev16, a managed release records the state path in `.mavris-state`
and the database device and inode in `.mavris-registry`. Before creating
state, the CLI checks these private markers. It checks again under the
audit lock and opens the enrolled SQLite file without create permission.
Only an unactivated staging environment can initialize a missing registry.
The source deployment and unmanaged development wheels do not use this
enrollment mechanism.

### Retained state preflight

If setup reports missing files, **stop and locate the original state
directory**. Check your home directory and, on Linux, `XDG_DATA_HOME`.
Do not create empty files or delete the remaining reports to get past
the check. If another audit holds the lock, wait for it to finish.

Before staging, setup checks the permissions of an existing state
directory, its configuration, registry and audit lock. It tries to
acquire the existing lock without creating a new one, then releases it.
A successful dry run does not reserve the lock, parse the configuration
or verify SQLite contents. The installer repeats checks during setup.
Doctor still verifies the registry before activation.

On 22 December 2026 a temporary Mac home containing reports but no audit
lock previously passed `--dry-run`. The real offline install stopped only
after creating a setup directory. With the revised installer, both
commands returned 40, named the missing lock and left the installation
prefix absent. The [setup tests](../tests/test_setup.py) also remove the
configuration and registry one at a time, check both modes, and verify
that a held lock prevents preflight until released. The tests passed on
Mac ARM64 (34/34) and Debian 13 ARM64 (33/33 applicable, Mac sandbox
test skipped). The [revised archives](licensing.md#dev36-packaging) use
the same application wheel. On Mac the offline installation, repair and
default uninstall passed. On Linux the offline archive passed reset,
reinstall with history retained and explicit removal of synthetic data.

### Dev36 Mac state selection

On macOS, the installer registers the database under
`~/Library/Application Support/mavris/`. A managed wheel verifies that
binding even if your shell sets `XDG_DATA_HOME`. A standalone wheel has
no such binding. If the setting points elsewhere, the command stops
with exit 40 instead of creating another history.

If you used a standalone wheel before dev36, check
`~/Library/Application Support/mavris/registry.sqlite3` and, if set,
`$XDG_DATA_HOME/mavris/registry.sqlite3` before changing the setting. If only the
standard location contains your history, try
`env -u XDG_DATA_HOME mavris --history`. If you find two histories or
only a custom one, keep both directories intact. This preview cannot
merge or migrate them. Linux still respects its original XDG location.

If startup returns 40 after an environment change, check HOME and, on Linux,
XDG_DATA_HOME against the original installation. Restore those settings
and the original file at its enrolled path. Run `mavris --doctor` and
`mavris --history` and compare against known records. If the file is lost
or only a backup copy remains, preserve it and stop. A backup restore or
volume change can change file identity. Repair cannot re-enroll it, and
this release has no verified migration procedure. Do not edit the private
markers, purge data or retry with a different prefix.

The check guards against accidental substitution. It is not a content
digest, proof against inode reuse or atomic protection against concurrent
replacement. It cannot protect against someone who controls the account.

**Verification on 22 December 2026.** In a temporary Mac home directory,
three standalone doctor runs used the default path, a custom XDG path,
then the default path again. Dev35 returned 0 each time and left two
databases. Dev36 returned 0, 40, 0 and left one. The
[wheel test](../tests/wheel_cli.py) also checks history and signature
listing before an alternate directory can be created. The
[upgrade test](../tests/setup_cli.py) checks managed history through
`mavris` and `python -m mavris`, and doctor through `model-audit`,
with the override set. All three kept the registered location.

### Uninstall choices

Use the installer that created the managed release, with the same account,
prefix and state location. Stop all audit processes first. These actions
apply to the shared user state, not just the command name. Do not use
data removal if another installation depends on that state.

* **Application only (default):** `./install.sh --uninstall` or
  `./install.sh --uninstall --keep-data` removes managed commands and
  matching installed files. Configuration, rules, registry and reports
  remain. Modified, multiply linked or unrelated files can remain in the
  install directory. If setup reports a change during removal, stop other
  activity in the installation directory and inspect it before trying
  again. See [removal checks](#dev35-removal-checks).
* **Application and personal settings:** `./install.sh --uninstall --reset-config`
  replaces config.toml with verified defaults. Confirm by typing
  `RESET MAVRIS CONFIG`. This loses configured trust references, custom roots
  and evidence source settings. Signed publisher pins and pack activation
  records remain in SQLite and can still apply on reinstall. Resetting the
  configuration does not revoke them. It does not erase the registry, previously
  imported indicators or historical reports, which can still contain
  information derived from old settings.
* **Application and managed audit history:** first preview with
  `./install.sh --uninstall --purge-data --dry-run`. Only if you intend
  permanent removal, repeat without --dry-run and type
  `DELETE MAVRIS HISTORY` when asked. This removes configuration, the
  registry including imported indicators and incident records, recognized
  reports and the active rule snapshot. It does not traverse model roots,
  external evidence locations or backups. It is not secure disk erasure.

Neither --yes nor a normal affirmative answer substitutes for the exact
data confirmation. The installer reads one line of input; do not pipe
confirmation into unattended jobs. Removal is not an atomic transaction:
interruption or I/O failure once removal starts can leave a partial
installation or partially removed history. There is no automatic backup
or undo. Preserve any records you still need before proceeding.

Before deleting anything, the revised dev18 installer checks the active
release and older releases that still have a file manifest. Each state
marker and manifest must be a private, single-link regular file owned by
the installing user. The manifest must record the marker's digest. Setup
checks for changes again after any confirmation prompt. If an old record
fails these checks, stop and inspect the installation rather than editing
the manifest to force removal. A dry run alone does not check every record.
These local records are not signed and cannot protect against someone
who controls the same account.

Reset and purge require a matching managed registry identity recorded
by the new installer. Old unbound releases, replaced registries, state
outside HOME and nonprivate files are not eligible. Purge additionally
requires the exact reviewed SQLite catalog (base or signed-pack variant),
no extra state entries, private
regular files without extra links, recognizable reports tied to registry
run numbers and no unfamiliar logs or rule files. Report headers and
metadata checks do not prove that reports are unedited. Stop on any
unexpected contents. Do not remove unknown files to force eligibility.
Use the default uninstall to retain the data instead.

## Reproduce the lifecycle test

    python3.12 -IB tests/setup_cli.py /path/to/mavris-1.1.0.dev40-py3-none-any.whl /path/to/wheels

The test creates its own home, prefix and synthetic inputs. Without --previous it
exercises same-version replacement. See the [dev2 upgrade](#dev2-upgrade) below. It needs room for three environments
and temporary staging. Use only a reviewed candidate and approved wheel set.

To test a **live download** from the pinned wheel URLs, explicitly pass
`--download-source` instead of `--previous`:

    python3.12 -IB tests/setup_cli.py --download-source /path/to/mavris-1.1.0.dev40-py3-none-any.whl /path/to/wheels

Only the initial interactive install uses the network. The test answers
the confirmation prompt and supplies no wheel, wheelhouse or offline flag
for that step. It verifies the source build against the application pin
and checks that audit history is empty. The local wheel and dependencies
are still required for the subsequent offline maintenance tests. Without
this option, the lifecycle test uses only local wheels.

## Test record · 992449b

Private 1.1.0.dev1 candidate from 939cde6. The app wheel SHA-256 was
`82ca9ba13ce49bd081cd78d066a4867caa76a1779aea43d4f7d363a38eb9f309`.
Rebuilding on macOS at 992449b gave identical bytes. The Linux source
installer independently produced that digest using the same build pins.
These observations concern this wheel, not future builds, installers or
the reproducibility of the entire distribution.

On macOS 27.2.1 arm64 CPython 3.12.8 and the unprivileged Debian 13
arm64 CPython 3.12.13 container described in [platform support](platform-support.md):

* tests/test_setup.py passed 4/4 on each. Unsupported interpreter/CPU,
  offline missing and mismatched dependencies, redirect refusal and
  managed-file removal boundaries were exercised with synthetic controls.
* tests/setup_cli.py passed end to end on each. It used the real wheel
  and local dependencies, Unicode and spaces, a disposable HOME and a
  separate prefix. It checked non-interactive setup, dry run, rejection
  of an altered application wheel and unrelated command, both entry points,
  doctor and a synthetic QUICK run. An active audit lock stopped replacement
  and removal. An intentionally invalid configuration prevented staged
  activation and the old command worked after the fixture restored that
  configuration. Same-version replacement retained the previous environment.
  Repair restored a missing application entry point and missing legacy
  link. Removal retained the fixture, report, configuration, registry and
  unrelated marker.
* The first Linux lifecycle trial hit a redundant 700 MiB free-space
  requirement after staging. Setup now checks the budget before staging
  and rechecks ownership, paths and binding before activation. The same
  bounded container passed the repeat. A separate Linux source-mode
  installation, doctor, history and removal passed with networking disabled.
  Mac source-mode setup and doctor also passed during development.

No earlier-version packaged migration, interactive confirmation flow,
live download, complete data removal, native Windows or x86-64 setup
has been qualified. Offline tests did not trace every child's network
syscalls. Doctor intentionally probes loopback bind; a successful run
without external connectivity is not evidence that no network calls
were attempted. No real model or incident data was used.

### Attribution refresh · c4942a2

The [private evidence record](licensing.md) supersedes the earlier wheel
hash for setup. The only wheel changes were two notice files and RECORD.
The new wheel passed the full disposable setup_cli.py exercise on macOS
arm64. The Debian arm64 container rebuilt it from source offline to the
same pinned digest and passed installation, doctor, history and removal
with the registry retained. No cross-version migration is claimed.

### Source notice refresh · ad0c481

Use the latest [reviewed pins](licensing.md#updated-notices-and-private-artifacts--ad0c481).
The new source build passed offline installation, doctor, history and
state-preserving removal in the Debian arm64 container. The matching
wheel passed setup_cli.py on macOS arm64. These tests do not clear the
native dependency review.

### Prerequisite verification · 7c33717

On macOS 27.2.1 ARM64 and the unprivileged, network-disabled Debian 13
ARM64 container, `python3.12 -IB tests/test_setup.py` passed **9/9 on each**.
Both accepted the real host in dry run. Simulated failures covered root,
interpreter and processor mismatch, missing Python modules, Mac wheel floor
and tools, libc, procfs, libseccomp, Landlock, space and missing lock files.
Shell tests exercised missing Python, declined confirmation and closed input
in disposable homes with no installation writes. No actual host restrictions
were removed. Simulated version checks do not qualify older OS releases.

The offline wheel lifecycle test above also passed on both hosts with
the same reviewed build13 application wheel. It verified startup, quick
screening, active-lock refusals, recovery from failed activation, same-version
replacement, repair and retention after removal. This is not a previous-version
upgrade or qualification of another architecture. No user state was migrated.

## Dev2 upgrade

The source installation at rc15 is still protected. This exercise covers
managed **wheel to wheel** upgrade only, not conversion of a source
installation. Start with a trusted export of d145d9c as the previous
checkout, its reviewed build13 wheel and 6b78c14 as the current checkout.
The [private hashes](licensing.md) distinguish the approved builds.
The test executes the previous install.sh, so never use an untrusted
checkout. It supplies both installers a new temporary home and prefix.

    python3.12 -IB tests/setup_cli.py --previous /path/to/previous-checkout \
        /path/to/mavris-1.1.0.dev1-py3-none-any.whl \
        /path/to/mavris-1.1.0.dev2-py3-none-any.whl /path/to/wheels

Verified on macOS 27.2.1 ARM64 with CPython 3.12.8 and the offline
Debian 13 ARM64 container with CPython 3.12.13. In both tests:

* The first doctor reported dev1. A synthetic QUICK run established
  history before replacement. The audit lock prevented both replacement
  and removal. Invalid configuration stopped a staged upgrade. Restoring
  the test configuration allowed the previous command to read its history.
* Successful upgrade switched the managed release pointer and retained
  the previous release. Both commands reported the same dev2 diagnostics.
  The original history output, customized configuration bytes and report
  bytes matched. This checks preservation of the fixture, not arbitrary
  database migrations. There was no schema change.
* Doctor reported format scope, package drift checks, private state
  permissions and SQLite quick_check. It returned 40 for an extra package
  file, a same-length change to NOTICE.md, a group/world-readable
  configuration or an extra registry hard link. The test restored only
  synthetic files. Missing launchers were repaired and removal preserved
  the fixture and its audit data.

On a drift failure, stop using that environment and repair from a reviewed
checkout and verified wheel. For state failures, check ownership, links and
permissions and verify the original registry before trying again. Do not
discard history, blindly change permissions or treat a matching local
RECORD as independent proof that the installed code is authentic.

Separate fresh dev2 offline installs on both hosts used scripted affirmative
responses to the install and removal prompts. In between, tests/wheel_cli.py
checked the primary command, legacy launcher and python -m mavris from an
unrelated directory. All five normalized fixture outcomes matched between
hosts, including INCOMPLETE for QUICK and TARGETED and BLOCK for the
digest change. This does not qualify network denial during setup.

On macOS, the source regression suite passed 143/143, evidence checks
14/14, installer controls 9/9 and release controls 4/4. The isolated rule
CLI checks passed. In the Debian container the nine installer controls
also passed. Two local builds produced byte-identical wheels and source
archives; this observation does not establish reproducibility elsewhere.

## Removal verification · 95bf0a1

For each review17 archive the disposable offline test ran twice: once
with the default uninstall and once with --test-removal. Both passed
on macOS ARM64 and in the unprivileged Debian ARM64 container with
--linux-egress-control. No installed workstation application or user
registry was involved.

The default left a registry behind. The second test reset a customized
configuration to the original bytes, retained the JSON report and read
the same history after reinstall. An active audit lock, empty input and
a generic affirmative answer prevented history deletion. Dry runs rejected
an extra inert GGUF, a fake report, symlink, hard link and substituted
registry. Exact confirmation then removed the test state directory and
both commands. The separate synthetic model still contained its original
bytes. On macOS, 9/9 installer controls and 4/4 release controls passed.
The tests do not establish atomic recovery from an interrupted purge.

## Troubleshooting and recovery

Use these steps for the ARM64 source preview or an authorized test build. Keep the same account,
prefix, state path and verified wheel sources. For an offline checkout, add
the [same wheel options](#offline-or-prebuilt-from-the-checkout) to setup
commands. For a verified archive, use its own installer without extra wheels.
Never use setup to change a model or bypass an isolation failure.

| Symptom | Action and successful control |
|---|---|
| Unsupported interpreter, architecture or native prerequisite | Run `./install.sh --dry-run` and follow [prerequisite diagnostics](#source-checkout). A supported host must pass preflight before installation. Windows and Intel are not tested targets. |
| Unsafe directory permissions or owner | Stop. Setup refuses linked, shared-writable or differently owned installation directories. If you have the original Mac installation, leave its commands and registry alone. For a first preview use a clean non-administrator account, then retry `./install.sh --dry-run`. Do not change permissions recursively. |
| Missing wheel or digest mismatch | Stop. Reacquire the approved set through a trusted channel. Check the [release record](licensing.md#dev40-packaging). Retry only with a verified set. Do not edit pins. |
| Doctor reports `yara-python native files` | A scanner file is missing or differs from the reviewed build. This is an installation problem, not a finding about the model. [Check and recover the installation](#recover-a-damaged-scanner) before relying on a previous PASS. |
| Command conflict or missing command | Check `command -v mavris` and `command -v model-audit`. Do not overwrite another program. Use the absolute managed path printed by setup. For a missing managed launcher run `./install.sh --repair` then `mavris --doctor`. |
| Active audit or failed upgrade | Let the audit finish. Never remove the lock. After a rejected activation verify the previous command and history. For invalid TOML restore your own last known valid configuration, check `mavris --history`, then retry `./install.sh --upgrade`. Verify doctor and compare prior reports. |
| Homebrew Python and “Scanner controls control failed” on older Mac previews | Use dev24 or later from a reviewed checkout. A failed fresh install needs a fresh install retry, not an upgrade. If the error persists, stop. Do not remove the sandbox. See [framework Python](platform-support.md#dev24-framework-python). |
| Doctor exits 40 | Stop using the installation. For drift, use a separately trusted installer. Check ownership, links and private permissions before restoring known-good state. Do not delete the database. If tampering is suspected preserve evidence before repair. Require matching diagnostics from both commands. |
| Scanner or isolation unavailable | Check doctor and the specific coverage failure. Restore verified dependencies or use a host with working restrictions. A prior PASS does not qualify the changed environment. |
| Unreadable model, unsupported mount or missing shards | Check the selected local root and package manifest. Use an authorized complete local package, not a redirected network root. Retry `mavris --full --model "/path/to/package"` only on the affected package. |
| Unexpected memory use, timeout or interruption | Stop competing work and inspect recorded limits. Retry an interrupted run with `mavris --new` and the same scope. Completed eligible groups may be reused; unfinished groups need fresh work. A repeated timeout remains incomplete. |
| Missing trusted digest | Obtain an independent, revision-specific reference. Do not paste the locally calculated digest into the trust list to clear the finding. |

### Recover a damaged scanner

If a change is unexplained, stop using the installation. Preserve the
reports and installation for investigation before making changes.
Repair is for known damage, not for establishing that the host is clean.

For a **managed preview** with a known missing library, use a separately
verified copy of the same offline test archive. Extract it into a fresh
directory, then run these commands from that directory. Use the same
account and prefix as before. Do not apply this procedure to the legacy
Mac installation.

    ./install.sh --repair
    mavris --doctor
    mavris --history
    mavris --new --model "/path/to/affected/package"

Stop if doctor fails or the expected history is missing. To require a
fresh assessment regardless of earlier results, use `--full` instead of
`--new` on that package. No workstation-wide rescan is necessary.

In the [dev35 offline test](../tests/offline_cli.py), a trusted GGUF
fixture had a cached PASS. Removing YARA's bundled libcrypto in the
disposable installation made `--new` return INCOMPLETE (30) with zero
reused assessments. Repair restored both pinned native files in a new
installation directory. Doctor passed and the next `--new` hashed all
68 bytes of the fixture. The input, prior PASS report and INCOMPLETE
report stayed byte-identical. This passed on Apple Silicon and in the
Debian 13 ARM64 container with the [dev35 builds](licensing.md#dev35-packaging).

### Recovery controls

For source 77f99f2 use the [lifecycle test](#reproduce-the-lifecycle-test)
with `--previous /path/to/594ebbb /path/to/dev3.whl` before the current wheel
and wheel directories. Use the actual pinned dev3 wheel filename. The
test deliberately damages disposable state only. It checks refusal before
overwrite, failed activation, restored configuration and prior history,
successful upgrade, missing command repair, retained reports and default
uninstall. It restores known test bytes for tamper controls, not unknown
production files. It does not simulate forensic recovery or total disk loss.

Related tests: tests/test_setup.py for prerequisite and download failures,
tests/offline_cli.py for damaged bundles, tests/test_audit.py T12, T19–21,
T25, T114–115, T129–130 and T143 for packages, resumption and worker failures.
These are bounded checks, not a demonstration of safe recovery on Windows.

Dev3 to dev4 passed these lifecycle checks in fresh private homes on macOS
27.2.1 ARM64 and local network-disabled Debian 13 ARM64. Both rejected
an invalid wheel, an unrelated command, an active lock, invalid configuration,
an extra package file, overly broad config permissions, a linked registry
and a modified notice. After restoring the test inputs, both preserved the
earlier history across upgrade and repair. Default uninstall retained the
configuration, registry, prior report, synthetic model and unmanaged marker.
See [platform results](platform-support.md#discovery-and-setup--77f99f2).

### Linux offline observer controls

Use the [dev40 offline archive and separately verified digest](licensing.md#dev40-packaging)
in a disposable, unprivileged Debian ARM64 container with networking
disabled and both loopback families available. This test is not part
of normal setup. It requires libseccomp notification support.

    python3.12 -IB tests/offline_cli.py --linux-egress-observe ARCHIVE SHA256

The [observer](../tests/offline_cli.py) now replies with a permission
error using [libseccomp notifications](https://man7.org/linux/man-pages/man3/seccomp_notify_alloc.3.html).
It does not authorize requests or rely on killing a stalled probe.
It checks each expected syscall and grandchild PID, the caller's error
and the absence of a connection or datagram at the receiver. A control
also discards the return value of `connect_ex` and exits successfully.
The observer must still report that call. In a separate synthetic
rehearsal a caller ignored a refused UDP send and exited zero; the
observer failed the rehearsal and identified `sendto`.

22 December 2026 · dev39 preflight and dev40 archives, local Debian ARM64 container.
The unfiltered grandchildren delivered all six controls (TCP connect,
UDP sendto and UDP sendmsg over IPv4 and IPv6). The observer refused
all six before and all six after the rehearsal. It saw the intentionally
ignored connection error. It reported no covered attempts from the
rehearsal itself, which verified 234 checksums and 90 wheels, installed
the scanner, ran Doctor and inert model checks, repaired a missing native
library and removed the application.

The test monitors `connect`, `sendto`, `sendmsg`, `sendmmsg` and
`io_uring_setup`. Direct controls cover the first three only. A stricter
inner filter can reject calls before the notification listener sees
them. The listener cannot see unrelated processes or services outside
the test tree. No matching notifications is therefore a limited result,
not proof that no network operation was attempted. The separate
`--linux-egress-control` mode deliberately terminates a test process;
it is not needed for this observer.

### Dev4 offline connection checks

Run only in the disposable, unprivileged, network-disabled ARM64 Linux
container described in [platform support](platform-support.md). Use the
verified archive and digest from the [dev4 record](licensing.md#discovery-build--77f99f2).
With core dumps disabled, run each control in a fresh container:

    python3.12 -IB tests/offline_cli.py --linux-egress-observe ARCHIVE SHA256
    python3.12 -IB tests/offline_cli.py --linux-egress-control ARCHIVE SHA256

The first test requires seccomp user notifications. A synthetic loopback
connection worked without the filter. With the inherited filter, the
observer saw a blocked grandchild connect both before and after the
rehearsal. It never authorizes a request. Any notification during the
rehearsal fails the test, even if a subprocess would ignore the error.
The second test independently terminates callers on the same five syscalls.

Both tests completed with the dev4 archive. No notification was observed
during manifest and tamper checks, installation, doctor, history, synthetic
quick scan or default removal. Coverage: connect, sendto, sendmsg, sendmmsg
and io_uring_setup in the filtered tree. This is not a packet capture or a
complete syscall trace. A stricter inner filter can reject calls before the
listener sees them. It does not cover services outside that tree. The doctor
control deliberately binds a loopback socket; it does not contact a server.

**Mac limitation.** In an independent disposable test an outer sandbox-exec
profile denying outbound IP connections blocked a loopback connect that
worked without the profile. Setup passed the archive checks, then stopped at
doctor with exit 40. An isolated nested sandbox-exec invocation also failed
at sandbox_apply (exit 71). This configuration cannot verify an installation
with the required worker controls. It is not evidence of an attempted
download. Do not disable doctor or the worker sandbox to make the test pass.
C05 remains open pending independent Mac observation and target coverage.

### Dev5 upgrade

Source dbfa7f3 and [dev5 wheel](licensing.md#worker-identity-build--dbfa7f3)
with the previous installer from c5b3ec5 and the pinned dev4 wheel. On both
ARM64 hosts in the [worker test](platform-support.md#worker-identity-controls),
tests/setup_cli.py --previous passed the staged upgrade, lock refusal,
failure recovery, doctor tamper checks, repair and removal controls. History,
configuration, reports and synthetic model bytes were retained.

Setup unit tests passed 9/9 on each host, including the missing fchmodat2
diagnostic. An initial partial Linux test checkout omitted the build lock
and source list, so two setup tests stopped at the lock check instead of
their intended assertions. Repeated all nine with the complete requirements
directory and unchanged code. Use the complete reviewed checkout.

### Offline mode binding · c3da17b

The old script selected archive mode by its filename. A renamed script
could enter the source installer path. That did not demonstrate a download.
The new archive sets BUNDLE_ONLY at build time. Manifest checks, missing
wheel handling and the download function enforce it independently of the
filename. A source installer refuses a directory with the archive TARGET
marker. Use complete options; abbreviations are rejected. This protects
against accidental mode changes, not malicious replacement of installer
code. Always verify the outer archive before starting the installer.

On macOS 27.2.1 ARM64 (CPython 3.12.8) and the network-disabled Debian 13
ARM64 container (CPython 3.12.13), tests/test_setup.py passed 11/11
per environment. Mocked HTTPS exercised a successful source download,
redirect refusal and archive-mode refusal before connection creation.
Mac release tests passed 11/11. Both [refreshed archives](licensing.md#offline-installer-refresh--c3da17b)
rejected renaming offline_setup.py to setup.py (40), abbreviated uninstall
(2), altered and absent wheels, and external wheel directories.

After restoring each disposable archive, install, doctor under both names,
explicit synthetic QUICK, inventory, FULL, incremental reuse, history and
default uninstall passed. The Linux container also rebuilt and installed
offline from source. The [Linux observer](#dev4-offline-connection-checks)
reported no covered calls during the archive test and detected the
grandchild controls on both sides. Mac outbound attempts were not traced.
No claim of OS-level network containment follows from build-mode checks.

### Mac build-step network restriction

Installer 1389c06, [private review31 archives](licensing.md#provisioning-rehearsal--1389c06).
On macOS, setup runs venv (including its child processes), pip install,
pip check and source builds under a deny-network sandbox. All pip installs
use verified local wheels. There is no unrestricted retry. Online acquisition
of pinned wheels by the parent remains separate. This does not sandbox
the installer itself, the two doctor processes or every operating system
service. Doctor still starts its own restricted scanner workers. Wrapping
the entire installer in a second sandbox prevented those workers from
starting in the earlier test.

Run `python3.12 -IB tests/test_setup.py` and the existing disposable
`tests/offline_cli.py ARCHIVE SHA256` rehearsal. On macOS ARM64 27.2.1
(CPython 3.12.8), 13/13 setup tests passed. A grandchild could read the
test marker on every attempt. Its loopback connection succeeded outside
the provisioning sandbox, returned a permission error inside it, and
succeeded outside again. A simulated sandbox failure stopped provisioning
on the first call. A separate disposable offline source install reproduced
the pinned wheel, passed doctor, retained empty history and preserved
the registry on default removal.

On local Debian 13 ARM64 (CPython 3.12.13), 12 setup tests passed; the
Mac-only loopback control was skipped. The [Linux observation
test](#dev4-offline-connection-checks) saw both expected grandchild
controls and no covered calls during the rehearsal. Both archives passed
manifest, tamper, installation, doctor, CLI, inert scan, reuse and default
removal checks. These tests do not establish the absence of connection
attempts across all Mac processes. C05 remains open.

### dev8 rehearsal

The macOS ARM64 disposable dev7 to dev8 upgrade at 605fd1f passed the
active-lock and failed-activation checks, staged replacement, integrity
negatives, repair and history comparison. Uninstall preserved the synthetic
model, configuration, report, registry and unmanaged marker. This was not
an upgrade of the installed rc15 auditor. For both ARM64 offline archive
results see [the build record](licensing.md#offline-review-build--605fd1f).

### dev9 rehearsal

The same disposable macOS ARM64 setup_cli.py exercise passed for
dev8 to dev9 at b205db4, including failed activation, repair, retained
history and uninstall. This tested ordinary state, not migration of
experimental publisher approvals. The installed rc15 auditor was not
upgraded. See [dev9 archive results](licensing.md#signed-assessment-build--b205db4).

### dev10 rehearsal

The macOS ARM64 disposable dev9 to dev10 upgrade at 50b1268 passed
the failed-activation and active-lock controls, staged upgrade, integrity
negatives, repair, retained history and default uninstall checks. No change
to the installed rc15 auditor or live registry. See the [dev10 archive
results](licensing.md#selective-refresh-build--50b1268).

### dev12 rehearsal

Both [ARM64 archives](licensing.md#package-assessment-build--eec2cd7)
passed offline setup, both doctor checks, inert QUICK, command scope,
missing/modified/external wheel rejection and removal. Linux observed
the positive and denied controls and no covered egress attempts during
setup. macOS still lacks whole-tree attempt observation. On macOS,
the disposable dev11 to dev12 upgrade passed lock refusal, rollback,
integrity checks, repair and history retention. Uninstall preserved the
configuration, registry, reports, inert model and unmanaged marker.
These checks do not authorize migration of an existing rc15 deployment.

### dev12 removal regression

The original installer checked only table names. It rejected the six
additional signed-pack tables after publisher enrollment and could miss
an unexpected view. The [corrected installers](licensing.md#native-openssl-notice-bindings)
check the ordered table, index and view definitions against two reviewed
catalog digests. A future schema change needs explicit review. A matching
catalog is not proof of database contents or ownership: the existing
managed identity, permissions, lock and confirmation checks still apply.

Run `python3.12 -IB tests/offline_cli.py --test-removal ARCHIVE SHA256`
only with the verified experimental archive in a disposable environment.
On macOS ARM64 and local network-disabled Debian ARM64 the test accepted
both catalog previews, rejected an extra view, retained a synthetic
publisher pin and history through reset and reinstall, then confirmed
explicit removal without deleting the inert model. The first test run
mixed stderr diagnostics with JSON. The corrected test reads stdout
alone for signed operations; both reruns passed. The separate setup and
release suites passed 13/13 and 15/15 on macOS. No live registry was used.

## Setup process groups

Each venv, pip, build and doctor invocation has a separate POSIX session
and a 600-second deadline. While the command is active, Ctrl-C or SIGTERM
requests cancellation. Setup checks this at most 250 ms apart while
waiting, signals the command group if the leader is still unreaped, waits
for the leader, and propagates the failure into the existing staging
cleanup. A nonzero exit is still an error. This change does not install
a persistent signal handler or change scanner isolation.

This is not a guarantee of transactional rollback. A detached process
that starts a new session, a helper outliving a reaped leader, a forced
kill of setup itself or an interruption outside the supervised command
is not covered. The installer does not signal a reaped command's group ID
because it may have been reused. After interruption verify both launchers
with `--doctor`, check history, and follow the existing recovery
instructions before retrying. Do not remove audit state to fix an upgrade.

The [tests](../tests/test_setup.py) first verified a live helper could
hold a synthetic lock. Timeout then had to release the grandchild's lock
before its own sleep elapsed. A disposable interpreter received SIGTERM,
reported cancellation and restored its previous handler. The Mac suite
passed 15/15. Linux passed 14/14 applicable tests; the Mac sandbox
control was skipped. No production installation or registry was targeted.

For the [lifecycle test](../tests/setup_cli.py) at eb1c2fb on macOS
27.2.1 ARM64 and local network-disabled Debian 13 ARM64, use the dev11
checkout 0b4a91c and its reviewed wheel as the previous pair. Both runs
sent SIGTERM after the new venv configuration appeared. Setup exited 40
and removed the incomplete stage. The previous pointer, doctor output,
legacy command history, configuration and saved report matched. Both
then completed the dev12 upgrade, detected resource drift, repaired a
missing launcher and retained data on default uninstall. These are
disposable previous-version tests, not an upgrade of installed rc15.

### dev13 rehearsal

At 124026d, both [ARM64 offline bundles](licensing.md#dev13-discovery-build)
passed the 215-entry manifest and 90-wheel checks, damaged dependency
refusal, doctor, inert QUICK and default removal. The local Debian egress
observer recorded its positive controls and no covered setup attempt.
Mac whole-tree observation remains open.

The disposable macOS dev12 → dev13 upgrade refused an active lock, recovered
from failed activation and interrupted staging, then completed replacement
and repair. Uninstall preserved the test registry, reports, configuration,
model and unmanaged marker. No change to the installed rc15 baseline.

### dev14 rehearsal

At d38e931, both [ARM64 offline bundles](licensing.md#dev14-path-filter-build)
passed verification of 215 entries, 90 wheels, bad dependency rejection,
two doctor calls, inert inspection and removal. The local Debian container
observer saw its controls and no covered egress attempt during installation.
The Mac check does not observe every process's network attempts. On a
disposable Mac installation, the dev13 → dev14 upgrade recovered from
activation failure and interruption, rejected an active lock, completed
repair, and preserved history and user files on removal.

### dev15 rehearsal

Both [ARM64 offline bundles](licensing.md#dev15-component-evidence) at
d7b36d5 passed the 215-entry and 90-wheel checks, damaged dependency rejection,
two doctor calls, inert inspection and removal. The local Debian container
observer saw its controls and no covered connection attempt during setup.
Mac whole-tree observation remains open. On the Mac the disposable dev14
to dev15 upgrade passed lock refusal, failed activation, interrupted staging,
repair, history preservation and uninstall checks.

### dev16 rehearsal

Application and installer 7864f9d. The dev15 → dev16 disposable upgrade
exercise passed on macOS and local Debian ARM64. Both launchers and the
module rejected an alternate home. Linux also refused a changed XDG data
directory. The alternate directory stayed empty. With the registry moved
aside, history refused to create a replacement. A byte-identical copy at
the old path failed the command, signatures, repair and upgrade checks.
Restoring the original file and markers restored access to the prior
history. The report and custom configuration still matched the test bytes.

Both [offline archives](licensing.md#dev16-managed-installations) passed the
215-entry and 90-wheel checks, tamper rejection, installation, doctor,
inert audits, default removal, reset, reinstall and explicit purge exercises.
These tests used disposable state, not the installed rc15 registry. The
Linux observer detected its controls before and after the normal setup
with no covered notification during it. The Mac whole-tree observation
limitation in [C05](#dev4-offline-connection-checks) remains.

### dev17 rehearsal

22 December 2026 · macOS 27.3 arm64 · CPython 3.12.8 · non-root.
Disposable homes only. The installer from e994ec6 and its pinned dev16
wheel supplied the prior installation. The replacement wheel and
[offline archive](licensing.md#scipy-runtime-notices-on-apple-silicon)
were the dev17 artifacts reviewed at 3015794. No real user registry was
upgraded or purged.

Evidence against the existing [setup scenarios](qualification-plan.md#setup-regression-matrix-b-14-not-yet-qualified):

- 01, 03–12, 14–16, 18: tests/setup_cli.py --previous exercised a fresh
  installation and staged upgrade from local wheels, with spaces and Unicode
  in paths. Both launchers passed doctor from outside the checkout. The
  installer refused command conflicts, a bad wheel digest and an active lock.
  Failed activation and interrupted staging left the prior release usable.
  Repair restored the missing command. Default removal preserved the synthetic
  registry, configuration, report, unmanaged file and inert model bytes.
- 02, 17: tests/test_setup.py passed 16/16, including an actual missing
  interpreter path and simulated incompatible Python, missing modules and
  unknown CPU. These do not qualify another architecture.
- 13, 14, 18: tests/offline_cli.py --test-removal verified 216 manifest
  entries and 90 wheels. Reset and reinstall retained test history and a
  pinned test key. The installer refused unsafe or unconfirmed removal.
  Confirmed purge removed the disposable state but left the fixture intact.
- 19 remains open. The controlled provisioning grandchild failed to connect
  between two successful loopback controls. This does not observe every
  process in the installation.
- 20 remains open. After installation, 141 notice files and 159 native
  files in site-packages matched the wheel inventory by SHA-256. A separate
  control rejected missing, changed and symlinked files in both categories.
  This verifies delivery of inventoried bytes, not whether all required
  notices were present in the input wheels. See C13 and C14.

### Live source installation on Apple Silicon

22 December 2026 · bfb5da2 · 1.1.0.dev17 · macOS 27.3 arm64 ·
CPython 3.12.8. The opt-in lifecycle test ran from an exported source
tree with a temporary non-root home, an explicit prefix containing a
space, and a Unicode home path. No dependency directory or application
wheel was passed to the initial install. After confirmation, setup
retrieved and verified the locked inputs (8 build pins and 89 runtime
pins, 96 distinct pins across both lists). The build matched the approved
application wheel digest. Doctor passed and history was empty before
the harness requested a synthetic QUICK check.

Subsequent steps used local wheels. Recovery after failed activation and
interrupted staging, same-version replacement, repair, refusal of state
drift and default uninstall all passed. The previous-version upgrade is a
[separate rehearsal](#dev17-rehearsal). The setup unit suite passed
16/16. The harness rejected abbreviated download consent and the conflicting
previous-version option before setup. This result is for one live Mac
installation, not independent network tracing or a claim about other hosts.

### Dev18 guide and installer checks

22 December 2026. Both [private ARM64 archives](licensing.md#dev18-packaging)
passed 217 manifest checks, 90 wheel checks and an installed-file comparison
(141 notices each, 159 Mac and 160 Linux native files). The disposable
macOS and Debian container runs verified both doctors, empty initial history,
synthetic QUICK, inventory, full, reuse, removal and agreement between all
17 help options and the README table. The Linux observer saw both controls
and no covered egress. This does not close the Mac observation gap.

A local GitHub-flavored Markdown rendering in Chrome loaded the SVG,
resolved internal anchors and opened and closed all eleven disclosure
sections at 375 and 920 CSS pixels without overflowing the page. This was
a local rendering check, not a test of GitHub's image proxy or mobile app.

The revised dev18 uninstaller passed a staged dev17 upgrade, interrupted
upgrade recovery, repair and removal with history retained. Both rebuilt
archives passed the checks above in disposable environments. The Apple
Silicon run also tested settings reset, reinstall with history retained,
refusal of unsafe deletion and confirmed removal of synthetic state.

### Dev19 guide and offline checks

22 December 2026. Both [ARM64 previews](licensing.md#dev19-packaging)
passed 225 archive checksum checks apiece, including the packaged SVGs.
Each rehearsal verified 90 wheels, the installed notices and native files,
both launchers, the 17 CLI options against the guide, initial history,
synthetic quick and full scans, inventory, reuse and removal. The Debian
container observer recorded both controls and no covered network attempts.
This does not establish equivalent macOS network observation. Setup passed
18/18 controls and release tooling passed 22/22. The browser-only desktop
concept is separate from both installers.

### Dev20 Apple Silicon checks

22 December 2026 · macOS ARM64 · [Dev20 hashes](licensing.md#dev20-packaging).
An isolated offline installation verified 225 checksums, 90 wheels, 141
notice files and 159 native files. The archive test exercised both commands,
empty history, synthetic quick and full checks, inventory, reuse, removal
and agreement between the guide and the 17 CLI options.

A separate disposable installation upgraded from the dev19 wheel with
the previous installer from 0948cf5. Lock refusal, failed activation,
interrupted staging, state substitution, integrity checks, repair and
history preservation passed. Default uninstall kept the sample model,
registry, settings, reports and unmanaged marker. No installed model
or live registry was used. Setup passed 18/18 controls and release
tooling passed 22/22. Full installer network observation is still open.

### Dev20 runtime notice refresh

22 December 2026 · [Current offline archive hashes](licensing.md#dev20-packaging).
The Apple Silicon archive passed 226 checksums, including the additional
[component notice](licensing.md#mac-scipy-library-comparison).
The local Debian 13 ARM64 container passed 225 checksums for both the
original and refreshed dev20 archives. The Linux inventory was unchanged;
the JSON SBOM differed in metadata and serial number.

Both refreshed installers passed the 90-wheel checks, rejected missing,
altered and external wheels, and verified 141 installed notice files
plus 159 native members on Mac and 160 on Linux. Both launchers passed
doctor, with no automatic audit. Synthetic quick, inventory, full, reuse,
CLI documentation and default removal checks passed. Both Linux runs
observed the grandchild controls before and after the rehearsal with
no covered egress during setup. These are the [same observation limits](#dev4-offline-connection-checks)
as before. Mac installer-wide observation and redistribution remain open.
The release suite passed 23/23, including changed and linked notice refusal.

### Offline Python guard

Bundled setup and the source installer's `--offline` mode register a
[CPython audit hook](https://docs.python.org/3.12/library/sys.html#sys.addaudithook)
after argument parsing and before checking the archive or installing.
Setup confirms registration with a local event. Missing registration
or a Python socket, HTTP connection or URL request event stops setup
with exit 40. Event arguments are not printed or saved.

This catches accidental calls in the setup interpreter. It is not a
sandbox. It does not cover interpreter startup, arbitrary native code,
child interpreters or the doctor's process tree. Build restrictions and
worker isolation remain separate. The Mac whole-tree observation gate
is still open.

22 December 2026 · dev20. Source-mode controls exercised both sides of
the flag with a stub install callback and isolated local listeners.
TCP and UDP delivery worked before and after the restricted run. With
the flag, both pre-existing sockets were denied, as were a numeric
address lookup and new socket creation. Refusal to register the hook
also failed closed. Setup passed 19/19 controls and release tests 23/23.

The [updated offline builds](licensing.md#dev20-packaging) confirmed
registration during preflight and installation. Mac ARM64 verified
226 checksums, Debian ARM64 in a local container 225. Both verified
90 wheels and passed both doctors, synthetic quick and full checks,
inventory, reuse and removal. The Linux observer saw both controls and
no covered egress during the run.

## First-use measurements

### When setup cannot proceed

Apple Silicon, CPython 3.12.16, dev39 checkout. Three invocations with
closed standard input in an empty temporary home, repeated before and
after the preflight change. No network download, installation or files
in the temporary home. All six returned 40.

| Case | Earlier setup (11bc09f) | Revised setup |
|---|---|---|
| Offline, no dependency wheels | One prompt, EOFError | No prompt, 96 of 96 missing and how to supply them |
| Offline, missing application wheel | One prompt, EOFError | No prompt, missing filename |
| Ready to request consent | One prompt, EOFError | One prompt, instructions to confirm interactively |

With valid local wheels in a disposable account directory, declining
the prompt left the directory empty. Accepting installed the application
with one confirmation. Repair restored a missing parser notice. Closed
input with `--uninstall --yes --purge-data` left the application and
registry in place. Ordinary removal then preserved the registry.

### First Quick report

22 December 2026 · Apple Silicon, CPython 3.12. Count shell commands
from a reviewed checkout with prerequisites present to the first scoped Quick
report. Count the installation prompt separately. Do not count cloning,
reading the source, preparing the account or installing Python as zero-cost
steps: they are outside this measurement.

| Task | Earlier guide (e444cd3) | Current guide |
|---|---:|---:|
| Commands through first Quick scan | 5 | 2 |
| Manual PATH changes before that scan | 1 | 0 |
| Installation confirmations | 1 | 1 |

The earlier count follows the four install lines plus Quick, without
repeating Doctor. The shorter path uses setup's own preflight and Doctor
and calls the installed executable directly. It still checks integrity and
isolation. For repeat use, put the command directory on PATH.

Two clean temporary homes with spaces and Unicode in the path, one per
build, ran online source setup with a preselected interpreter and a scripted
confirmation. Dev21 took 97.23 s and dev22 took 41.93 s. Network and cache
conditions were not controlled; this is **not** evidence of a speedup.
Dev22 printed 12 dependency verification checkpoints. Both Quick commands
took 0.11 s including startup on a deliberately truncated four-byte GGUF
fixture, returned 30 and prioritized inspection. This exercises the user
journey, not throughput on real weights or effectiveness against malware.

For each setup change, repeat with an empty test home, no MAVRIS command
on PATH and no real models. Record commands, prompts, retries, elapsed time,
whether the report opens and whether the next action is clear. Automated
checks cover the guidance, report contents and exit code. They do not measure
human comprehension or adoption. For voluntary feedback, tell us where you
stopped or which instruction you had to look up. Omit local paths and reports.

### Dev23 Apple Silicon check

22 December 2026 · [Exact build identifiers](licensing.md#dev23-packaging).
The same two-command test took 60.20 s for online setup and 0.11 s for
Quick in one disposable home. The installer reported 12 wheel verification
checkpoints. The test recorded exit 30 and an HTML report path, not a
human assessment of the interface.

The separate offline rehearsal verified 226 manifest entries, 90 wheels
including MAVRIS, 141 installed notice members and 159 native members. It
checked both launchers, no automatic model scan and removal with retained
state. The [template example](preview/README.md) returned PASS, targeted
BLOCK, full BLOCK and REVIEW in that order. The Linux archive was checked
as data only for this build. No new Linux execution result is claimed.

The separate dev22 → dev23 lifecycle rehearsal used the previous installer
from 62d7d97 in a disposable home. An active audit lock prevented replacement
and removal. Invalid configuration and cancellation of a staged upgrade left
the previous release usable. A subsequent upgrade and repair retained the
history and custom configuration. The CLI and module rejected substituted
state. Default removal kept the test model, reports, registry, settings and
unmanaged file. No existing user installation was upgraded.

Mac test results: 158/158 audit, 19/19 setup, 25/25 release and 28/29
evidence checks passed, with one Linux-only libseccomp test skipped.

### Dev26 first use and upgrade

22 December 2026 · macOS 27.3, Apple Silicon. To test the two commands
in [Install](../README.md#install) after reviewing the checkout, use
a standalone Python 3.12 with no MAVRIS command in its directory:

    python3.12 -IB tests/setup_cli.py --first-use-online

This option **downloads the pinned dependency wheels**. It uses a fresh
temporary home, a restricted PATH, a scripted confirmation and one
deliberately truncated four-byte GGUF file. It checks the suggested next
command, the exit-30 explanation, the terminal priority, the HTML report
and the original fixture bytes. The temporary installation and report go
away when the test ends. Running without this option still requires a wheel
and local dependency directories for the lifecycle test.

| Apple Silicon first use, CPython 3.12.16 | Setup | Quick | Result |
|---|---:|---:|---|
| Anonymous public clone of 755f82a | 32.77 s | 0.10 s | Expected priority in terminal and HTML; clean checkout |
| Repeat using the first-use test | 36.29 s | 0.11 s | Same priority; 12 wheel verification checkpoints |

Both runs took two commands and one confirmation after checkout, without
a PATH edit or retry. Quick returned 30 as expected. The anonymous clone
took another 0.82 s. These are individual timings, not throughput, typical
download times or evidence that a new user understands the result.

The [lifecycle test](#reproduce-the-lifecycle-test) exercised different
starting points in separate temporary homes:

| Starting build | Python | Outcome |
|---|---|---|
| dev23 (5fada9a) | Homebrew 3.12.16 | Initial dev23 Doctor failed, exit 40. No upgrade attempted. See [framework compatibility](platform-support.md#dev24-framework-python). |
| dev23 (5fada9a) | 3.12.8 | Upgrade to dev26, repair and removal passed |
| dev24 (e4b14ae) | Homebrew 3.12.16 | Upgrade to dev26, repair and removal passed |

In the two successful cases an active lock prevented changes. Invalid
configuration and cancellation during staging kept the previous release
usable. Both launchers retained history. Default removal left the fixture,
configuration, registry, reports and an unmanaged marker intact. This
does not exercise migration of a legacy source installation.

### Dev30 first use

22 December 2026 · On Apple Silicon, macOS 27.3 and CPython 3.12.16,
the [first-use exercise](#dev26-first-use-and-upgrade) against an anonymous
clone of 305a2c9 took **35.095 seconds for setup and 0.102 seconds for
Quick** after checkout. Two commands, one confirmation, 12 download
checkpoints and no PATH change. Terminal and HTML both prioritized the
inert truncated fixture. Quick returned 30 and left its bytes unchanged.
The checkout stayed clean. This is a scripted observation, not a usability
study or an estimate for large models.

Separate offline exercises verified 228 manifest entries on Apple Silicon
and 227 on Debian ARM64, including the podcast graphic. Both passed setup,
Doctor through both launchers, the synthetic template checks and removal.
The Linux observer saw both controls and no covered egress during setup.
The external podcast player is not part of offline installation.

### Dev31 evidence preservation

The [lifecycle exercise](../tests/setup_cli.py) now checks the contents
of the registry and reports, not just the list printed by `--history`.
Run it with reviewed local wheels in a disposable account:

    python3.12 -IB tests/setup_cli.py --previous /path/to/dev30/checkout \
      /path/to/mavris-1.1.0.dev30-py3-none-any.whl \
      /path/to/mavris-1.1.0.dev31-py3-none-any.whl /path/to/wheels

The first audit prioritizes an incomplete GGUF. The second matches the
configured weight digest but blocks a synthetic template with a matching
test indicator. An inert JSONL trace supplies a complete sequence of
events for the template finding. The resulting CONFIRMED label describes
the synthetic records. No model code or tool request is executed.

The test compares all rows in `runs`, `audits` and `indicator_updates`,
runs SQLite's quick check, and compares SHA-256 for ten files: both
JSON/HTML report pairs, three model-package files, the trace, the
supplement and a configuration with a discovery root and trusted
reference. It checks these after a rejected upgrade with restored
configuration, interrupted staging, successful upgrade, repair and
default uninstall. This verifies logical records and file bytes, not
byte-identical SQLite storage, every optional table or recovery from
power loss. It does not migrate a legacy source installation.

22 December 2026 · The [dev30](licensing.md#dev30-packaging) to
[dev31](licensing.md#dev31-packaging) test passed all five checkpoints
on Apple Silicon with CPython 3.12.16 and in an unprivileged,
network-disabled Debian 13 ARM64 container with CPython 3.12.13.
Both refused replacement during a simulated active audit. Both preserved
the unmanaged marker and removed the managed commands on uninstall.

## Dev32 offline checks

22 December 2026 · Both unsigned [ARM64 archives](licensing.md#dev32-packaging)
passed offline_cli.py in disposable homes. The test verified 228 checksums on
macOS and 227 on Debian, 90 wheels per target, two doctor runs, no automatic
scan, QUICK, template change detection and removal. Linux observed both
grandchild controls and no covered network attempt during installation.
The Mac test did not trace all child network attempts.

The [lock controls](platform-support.md#dev32-registry-and-lock-controls)
also apply to installation. Wait for any active audit or setup to finish.
If the error persists, check file ownership, permissions and link count.
Do not delete a lock to force an upgrade.

For source `931da37`, setup_cli.py --previous upgraded managed dev31
wheels to dev32 on both ARM64 hosts. The active-lock refusal, interrupted
upgrade rollback, state binding, repair and history checks passed. Removal
preserved the disposable configuration, registry, reports, model and
unmanaged marker. These checks do not migrate an rc15 deployment.

## Mac offline process observation

22 December 2026 · [Dev33 archive](licensing.md#dev33-packaging) built
from 4378231. On Apple Silicon, macOS 27.3, CPython 3.12.16 and Xcode
xctrace 27.3 (27C47), the System Call Trace instrument recorded the
following calls in four individually launched processes. Each trace
had to contain the expected process ID and file open, read and write
events. The check rejects unexpected socket, connect, connectx, sendto,
sendmsg and sendmsg_x events in the setup and doctor parents.

| Launched process | Recorded calls | Selected events |
|---|---:|---|
| Loopback control before setup | 1,688 | 4 sockets, 2 connects, 1 sendto |
| Offline Python installer, --yes | 212,425 | None observed |
| Installed Python module, --doctor | 7,271 | None observed |
| Loopback control after doctor | 1,684 | 4 sockets, 2 connects, 1 sendto |

Each control made one unsuccessful TCP connection attempt, one successful
one and a UDP delivery, all on loopback. A separate child also connected
successfully: the parent accepted both successful connections, but the
child's connect was absent from the trace. **This is not whole-tree
coverage.** The trace does not establish what pip, venv, scanner workers,
other descendants or OS services attempted. It also cannot exclude missed
events or communication through other interfaces. The
[provisioning restrictions](#mac-build-step-network-restriction) and
[Python guard](#offline-python-guard) are separate controls. C05 stays open.

To reproduce with full Xcode at /Applications/Xcode.app, run:

    python3.12 -IB tests/mac_egress.py ARCHIVE TRUSTED_ARCHIVE_SHA256

Use a reviewed test archive, not an arbitrary download. The harness
verifies the archive, invokes the bundled Python installer and installed
module via runpy in a disposable home and checks the completion markers.
It does not profile the shell launcher. It requests only the launched
target, not all processes. Raw traces and XML stay in temporary local
directories. Do not publish them. This is a developer check; normal use
does not require Xcode. Run the separate uninstrumented launcher rehearsal
with `python3.12 -IB tests/offline_cli.py ARCHIVE TRUSTED_ARCHIVE_SHA256`.

### Mac provisioning traces

The same harness also calls the verified archive's provisioning function
in a separate temporary environment. It checks the three commands and
their sandbox prefix, then launches each module through Xcode with the
installer's network prohibition and a Python wrapper. This test substitutes
the command runner only for the separate rehearsal. It neither edits the
installer nor traces unrelated processes.

On the dev33 Apple Silicon archive, the first run stopped at a socket
creation during pip install. The follow-up retained the system call
check and added a Python audit hook to identify the operation. With
CPython 3.12.16 and bundled pip 26.2.2, pip's vendored urllib3 called
`_has_ipv6` and attempted a local IPv6 bind to `::1`, port 0. No connect
or send was observed in that process. The check requires this specific
caller, socket type, address and event sequence. A different sequence
requires review, including when a new pip version drops the probe.

| Restricted process | Recorded calls | Selected events including bind |
|---|---:|---|
| Denial control before provisioning | 1,654 | Socket and refused connect |
| venv | 2,349 | None observed |
| pip install | 250,937 | Socket and local bind attempt |
| pip check | 12,251 | None observed |
| Denial control after provisioning | 1,654 | Socket and refused connect |

Both controls required a permission error, not merely an unreachable
listener. The separate installer and doctor traces recorded 212,118 and
7,271 calls respectively, with no selected events. These observations
cover the launched processes only. In particular, venv starts ensurepip
and ensurepip bootstraps pip in another process. The parent traces exclude these children and the doctor’s scanner workers.
See the [separate replays](#mac-bootstrap-and-import-checks) below.

### Mac bootstrap and import checks

The extended [Mac test](../tests/mac_egress.py) repeats the bootstrap
in two freshly created virtual environments with no pip installed.
The first runs the standard library's ensurepip with the venv options.
The second checks ensurepip's wheel selection and arguments, then runs
that pip step in the traced process instead of spawning an unobserved
child. This uses a CPython 3.12 implementation detail in the test only.
Both processes run under the provisioning sandbox. This is a replay,
not a trace of a single unmodified installation tree.

On 22 December 2026, the Apple Silicon run with CPython 3.12.16 recorded
2,883 calls for ensurepip and 27,561 for the replay. Only the replay
showed a socket and local bind attempt, again from urllib3's IPv6 probe.
Both installed all 452 files under `pip/` byte for byte from the bundled
wheel. That comparison alone would miss a modified interpreter bundle.

A separate comparison with [PyPI's pip 26.2.2 wheel](https://pypi.org/project/pip/26.2.2/#files)
found **different archive hashes**, but identical paths and bytes in
475 of 478 members, including all 452 package files. Both RECORD files
accounted for every member and matched their respective sizes and hashes
except the intentionally unhashed RECORD itself. The three differences
were WHEEL (Flit 4.1.0 locally versus 3.12.0), METADATA (2.5 with
`Import-Name: pip` versus 2.4) and the corresponding RECORD entries.

| pip-26.2.2-py3-none-any.whl | SHA-256 |
|---|---|
| Local interpreter bundle | `8128bd946c871c9e7bc3855b370ca17fb1c0155242a9800e38ea634a063046eb` |
| PyPI | `fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70` |

This comparison applies to the tested interpreter, not every Python
installation. The installer does not fetch a reference copy of pip.

The scanner import check replays the doctor's import list in the
installed environment, using the installation's scanner sandbox and
offline environment settings. The initial trace recorded three sockets,
two connect calls and a bind. Reviewing only the number of calls would
have obscured what happened:

- Both connects used Unix-domain datagram sockets. The immediate caller
  was the system logging routine `_simple_asl_connect_once`. The sandbox
  rejected both with EPERM. These were local IPC attempts, not IP
  connections. The trace did not identify a destination pathname.
- The remaining socket was IPv6. A Python audit hook identified
  urllib3's `_has_ipv6` check on `::1`, port 0. The bind returned EPERM.
  No IP connect or covered send call was observed.

The test checks the syscall sequence, families, types, descriptor pairs,
callers and denial codes as well as the Python event sequence. The
[negative controls](../tests/test_setup.py) reject, among other changes,
an IP connect, success instead of denial, an unexpected caller and
missing or additional events. This expectation is specific to the tested
OS and dependencies. A different trace requires investigation.

The replays do not cover every descendant in an unmodified setup, the
shell launcher, all IPC or all OS services. They do not prove that no
network attempt occurred elsewhere. C05 and setup case 19 remain open.

**Repeatability limitation.** Two separately recorded scanner imports
(160,882 and 161,660 calls) matched the native signature above. Both
rejected a substituted process ID. The second also passed the Python
event check. One combined run stopped on the caller-name check for
a Unix-domain socket pair. The temporary trace was not retained, so
the mismatch remains unexplained. Do not treat a later match as evidence
that the earlier check passed. All 21 setup unit tests passed, including
the import event controls. Unit tests do not establish offline isolation.

The combined repeat passed without relaxing the caller check (161,661
scanner import calls). It also verified 228 manifest entries, 90 wheels,
141 installed notices and 159 native members, both doctor commands,
the inert template cases, quick inspection and application removal.

### Dev34 first use and upgrade

22 December 2026 · [Source preview](https://github.com/RobLe3/mavris/commit/23faa25)
on Apple Silicon, macOS 27.3 and CPython 3.12.16. The scripted
[first-use exercise](#dev26-first-use-and-upgrade) ran from a clean
export of the staged checkout, not a published installer. After checkout,
setup took 60.723 seconds. Quick took 0.106 seconds on a four-byte
truncated fixture. It returned 30 and both the terminal and HTML report
prioritized the file for inspection. Its bytes stayed unchanged.

Two commands, one confirmation and 12 wheel verification checkpoints
were unchanged from dev30. This setup run took longer than the earlier
35.095 seconds. Each timing includes network downloads, and one trial
per revision cannot attribute the difference to the changes. No human
adoption rate was measured.

In a separate disposable home, the offline dev33 → dev34 exercise
checked interrupted staging, rollback after failed activation, repair,
history preservation and removal without deleting the inert input.
The [startup version tests](platform-support.md#dev34-startup-and-setup)
also cover launching the wheel without going through setup.

### Same-version YARA replacement on Apple Silicon

**Review only.** On 22 December 2026 a disposable managed installation
moved from dev34 to the [optimized local scanner build](licensing.md#mac-yara-scanner-comparison)
on macOS 27.3 with CPython 3.12.16. Both YARA wheels have the same filename
and version, but only the original ships a separate libcrypto. Comparing
versions cannot tell them apart.

The [setup exercise](../tests/setup_cli.py) now accepts a previous YARA
wheel alongside the previous application. Use only reviewed inputs. Supply
the replacement wheel in its own directory, ahead of the common runtime
wheels. This test option does not change what the installer trusts.

    python3.12 -IB tests/setup_cli.py \
      --previous PREVIOUS_CHECKOUT PREVIOUS_MAVRIS_WHEEL \
      --previous-yara PREVIOUS_YARA_WHEEL \
      TARGET_MAVRIS_WHEEL REPLACEMENT_DIRECTORY COMMON_WHEELS

The test deliberately offered the previous YARA wheel to the candidate
installer first. The installer rejected it by digest with exit 40 before
activation. After a configuration failure and an interrupted upgrade, the
previous release stayed selected and its YARA native files still matched
the original wheel. A successful upgrade then selected the replacement
extension without the old library. The previous release directory retained
its original native files. Repair restored both a missing launcher and the
missing extension. Registry rows, the trusted reference, synthetic incident
evidence, the supplemental rule and report bytes survived. Removal kept
the configuration, history, reports and inert model.

An earlier run used a wheel directory with symlinks. The installer refused
the inputs and the test never observed a staged environment. That run does
not count as a successful rollback test. The test now requires proof that
the isolated doctor completed before it credits a subsequent existing-state
failure. The repeat used regular files.

The candidate used a disposable copy of the dev34 installer. Its application,
lock and source list hashes were pinned to the test inputs. It accepted only
the exact local YARA filename for that entry, required offline mode and
refused downloads. The normal installer still requires the original PyPI
wheel. This was not a public download, a production upgrade, a rollback
after successful activation or a test of the minimum OS version.

As a control, the same test without the replacement option passed the
ordinary dev33 → dev34 offline upgrade, interrupted staging, repair and
removal using the unmodified installer and standard dependency wheels.
All 21 setup unit tests passed.

## Dev35 first quick scan

How much time did the scanner identity check add? On Apple Silicon
(macOS 27.3, CPython 3.12.16), the first quick scan took about **119 ms**
with dev35 versus **112 ms** with dev34. The medians differ by about
7 ms and the ranges overlap. These six pairs do not isolate the cost of
hashing or predict how long it takes to discover a large collection.

| Installed wheel | Wall time in milliseconds, in run order | Median |
|---|---|---:|
| dev34 | 111.06, 110.43, 129.41, 121.18, 113.64, 109.05 | 112.35 |
| dev35 | 111.83, 126.68, 129.33, 118.23, 118.59, 119.24 | 118.92 |

After one warm-up per build, the two commands alternated first position,
starting with dev35. Each ran once in a fresh temporary home:
`mavris --quick --model inert.gguf` on four bytes (`GGUF`). Timing ran
from process launch through exit, including state creation and reporting.
All 12 measured runs returned 30, directed the user to inspect the file,
produced JSON and HTML with no PASS, and left the input unchanged.
The new check reads 5,349,216 bytes from two installed Mac libraries,
separate from the input. Total process I/O and peak memory were not
measured. No model collection or prior registry was involved.

### Dev35 installation and recovery

The [upgrade exercise](../tests/setup_cli.py) used temporary homes on
macOS 27.3 (CPython 3.12.16) and Debian 13 (CPython 3.12.13, network
disabled container), both ARM64. Each upgraded dev34 from 0e344c0 to
[dev35](licensing.md#dev35-packaging).
An active lock prevented replacement. Failed activation and interrupted
staging preserved the previous release. The successful upgrade, repair
of a missing launcher and default uninstall preserved recorded history,
configuration, reports and the synthetic input. No existing deployment
was changed.

The [scanner repair exercise](#recover-a-damaged-scanner) separately
tested loss of a required library after installation. On Linux the
network observer detected its grandchild controls before and after the
exercise, with no covered notifications during the run. The Mac test
did not observe the whole process tree. Setup case 19 remains open.

Both dev35 archives passed the separate `--test-removal` run. Reset and
reinstall kept the synthetic history and pinned test key. The installer
refused unconfirmed deletion, an active lock, an unknown database view,
a substituted registry and unexpected files or links. Confirmed purge
removed only the managed test state and commands; the model fixture
remained. This exercised 235 archive checksums on Mac and 232 on Linux,
including 90 wheels each. Installed bytes matched 141 notices on each
and 159 Mac or 160 Linux native members. Matching the inventory does
not settle whether all required notices are present (setup case 20).


## Dev35 connection reuse

The [source installer](../scripts/setup.py) downloads wheels one at a
time. It now reuses a client for each phase (build and runtime) instead
of opening a new connection for every wheel. If an existing connection
breaks or resets before a response arrives, setup can retry that GET
once at the same address. It doesn't retry a timeout, redirect, partial
response body or failed hash. Neither an offline run nor a complete local
wheel set needs a download client.

On Apple Silicon, the revised installer averaged **24.6 seconds** versus
**39.2 seconds** previously. That’s about 15 seconds saved on this host
in two runs per version. Network conditions and caches can affect the
result. This is setup time, not scanner throughput or a human usability
study.

| Run order | Setup | Seconds to install | Seconds for first Quick |
|---|---|---:|---:|
| 1 | Original | 37.055 | 0.108 |
| 2 | Reuse | 23.619 | 0.105 |
| 3 | Reuse | 25.634 | 0.105 |
| 4 | Original | 41.299 | 0.104 |

22 December 2026 · macOS 27.3 ARM64, CPython 3.12.16. We ran the
[first-use exercise](#dev26-first-use-and-upgrade) on a clean export of
3d8c8ee and a second export with the revised installer and setup tests.
Both used the same application wheel digest, eight build pins and 89
runtime pins. Each invocation had a fresh temporary home. Both revised
runs finished sooner than their paired original runs. All four passed
the same checks: two commands, one confirmation, 12 hash-verification
checkpoints, Quick exit 30, the expected terminal and HTML priority and
unchanged four-byte fixture. These times include online retrieval, local
build, installation and doctor but exclude Git checkout. The test did
not count TCP connections or internal retries.

The [24 setup tests](../tests/test_setup.py) include simulated stale
connections, first-request failures, partial reads, failed hashes and
offline refusal. The successful retry control checks that the same
request is repeated and that only the complete response is saved.

## Dev35 dependency lock snapshots

Earlier setup code checked each dependency file, then opened it again
to read its contents. Pip also received the original lock path. A file
replacement between those steps could change the input after verification.

The [installer](../scripts/setup.py) now reads at most 128 KiB plus one
overflow byte per dependency lock or source list. It accepts regular files
only, refuses a final symlink and parses the same bytes whose SHA-256 it
checked. Before creating each environment, it verifies the lock again.
Pip receives a private temporary file made from those bytes, with the
approved application pin appended for runtime installation. A change to
the checkout lock during environment creation cannot redirect that pip
invocation. The temporary file is removed after pip returns.

The [setup tests](../tests/test_setup.py) replace the original during
simulated environment creation for the build lock and both ARM64 runtime
locks. They check the exact pip input, permissions, cleanup and rejection
on the next attempt. Separate controls reject a symbolic link and a FIFO.
These controls assume a trusted installer, interpreter and private working
directory. They do not protect against a compromised user account.

22 December 2026 · Apple Silicon passed 26/26 setup and 41/41 release
tests. The local Linux ARM64 container passed 25 setup tests and skipped
the Mac sandbox test. A fresh Mac source installation using only local
wheels in a disposable home passed all 12 progress checkpoints and
doctor. Both commands reported empty history before the first scan.

The [revised offline archives](licensing.md#dev35-packaging) passed the
[installation exercise](../tests/offline_cli.py) on both hosts: 235 Mac
and 233 Linux manifest entries, 90 wheels each, both CLI diagnostics,
synthetic template checks, refusal to reuse a result with a missing
native scanner library, offline repair, fresh verification and removal.
Linux observed both grandchild controls and no covered network attempts
during the exercise. The Mac exercise did not trace all descendants.

## Dev35 removal checks

Earlier installers checked the release manifest after a confirmation
prompt but could still remove files that had changed while waiting for
the answer. The installer now checks the active release link and the
identities of managed directories and files before detaching either
command. It compares device, inode, mode, size, change and modification
times and link count. Only directories listed in the manifest are
visited. Symlinks are compared as links, not followed to their targets.
Files with additional hard links are left in place.

During removal the installer opens each recorded directory again,
checks its identity and rechecks each selected entry relative to that
directory immediately before unlinking it. Only empty directories with
matching identities are removed. A change after deletion starts can
still leave a partial installation. Checking a name and unlinking it
are separate operations. Do not edit the installation while removing it.

The [setup regression](../tests/test_setup.py) tested an in-place edit,
replacement with identical bytes, a redirected directory and a changed
active link during simulated confirmation. All four controls failed on
1e29ee2 and stopped removal before command detachment on the revised
Mac installer. A separate control changed a file after the first check
and verified it was retained. Apple Silicon passed 28/28 setup tests
and 43/43 release tests. The Linux ARM64 container passed 27 setup tests
and skipped the Mac sandbox test.

Both [revised offline archives](licensing.md#dev35-packaging) passed
`tests/offline_cli.py --test-removal` in disposable ARM64 homes. The
exercise reset configuration, verified retained history and publisher
pins after reinstall, refused unsafe removals, then confirmed purge of
the test state while retaining the synthetic model. Linux also used
`--linux-egress-control`. Neither exercise touched a real user's registry.

## Dev35 scanner replacement

The [same-version YARA exercise](#same-version-yara-replacement-on-apple-silicon)
now checks what happens to incremental assessment after an upgrade.
On 22 December 2026 a disposable Apple Silicon environment moved from
dev35 to the [private trial](licensing.md#dev35-mac-yara-replacement-trial).
Both reported YARA 4.5.4. The dependency lock, native extension and
application build changed. This does not isolate a single cause of cache
invalidation.

The first pair of incremental scans followed a full investigation.
Turning investigation off changed the policy. MAVRIS hashed both fixture
files, then reused their metadata on the next identical request. After
upgrade and repair, the same request required fresh hashes for both
files despite unchanged file metadata. The next request again reused
the evidence with zero fingerprint bytes read. All four incremental
results retained the synthetic indicator and BLOCK decision.

The [test](../tests/setup_cli.py) checked the original four database
runs, assessments, HTML and JSON reports, supplemental rule and fixture
bytes against the recorded baseline after the two additional runs.
The previous release survived an interrupted upgrade and an invalid
configuration. Repair restored the missing extension and launcher.
Uninstallation preserved all six runs and the unrelated marker.

### Mac provisioning descendants

**For a desktop Mac, use the [nonfatal test](../tests/mac_offline_controls.py).**
It runs the offline installer in temporary storage and tests network
denial without asking macOS to terminate Python. Use the [reviewed
dev40 archive](licensing.md#dev40-packaging) and verify its digest first.

    python3.12 -IB tests/mac_offline_controls.py "$ARCHIVE" "$SHA256"

On Apple Silicon, macOS 27.3 and CPython 3.12.16, an audit hook in the
installer process confirmed that environment creation, pip installation
and pip check used the tested sandbox profile. The hook checked argument
lists without replacing the commands. Both doctor launches were separate
from those three stages. The offline lifecycle passed, including damaged
library repair and removal. A separate [event replay](../tests/test_setup.py)
accepted the expected sequence and rejected all six incorrect sequences.

Before and after installation, grandchildren tried TCP connect, UDP
sendto and UDP sendmsg over IPv4 and IPv6 against temporary local
listeners. Each restricted batch ran between two unrestricted batches.
Across both rounds, 24/24 unrestricted operations reached the listener.
All 12 restricted calls returned a permission error without delivery.
The controls test inheritance in separate processes, not whether pip
or a scanner attempted a connection. C05 remains open.

#### Live provisioning observation

On the test Mac, querying the log after a known denial missed it.
For live observation, run the same nonfatal test with a temporary
per-stage sandbox message. This does not change installed code,
sandbox permissions or system logging settings.

    python3.12 -IB tests/mac_offline_controls.py --observe-provisioning "$ARCHIVE" "$SHA256"

On 22 December 2026 the [offline Mac build](#apple-silicon-managed-installer)
with SHA-256 `c1355e7a11faec378624400e9f1c076991146df635982bb27362b6cd985675af`
ran on macOS 27.3 ARM64 with CPython 3.12.16. The installer audit hook
checked the actual sandbox arguments, then added a random message to
the existing network denial. The live log predicate selected only
kernel records with this run's tag. No administrator access was used.

| Tagged process trees | Observed network denials |
|---|---|
| Before and after controls | 12/12 outbound denials across IPv4/IPv6 TCP connect, UDP sendto and sendmsg |
| venv including pip bootstrap | One local bind to port 0 |
| pip install | One local bind to port 0 |
| pip check | None observed |

The binds are consistent with the [IPv6 checks](#mac-bootstrap-and-import-checks).
A bind is not an outbound transfer. The control listeners also received
all unrestricted test messages. The test rejects missing control events,
unexpected bind patterns and any observed provisioning outbound denial.
It cannot exclude dropped log events, and the absence of a pip check event
is not a positive observation of that process.

#### Combined Mac installer check

With full Xcode, use this instead of the standalone log check to
trace the Python setup parent in the same rehearsal:

    python3.12 -IB tests/mac_offline_controls.py --trace-parent "$ARCHIVE" "$SHA256"

Both observation modes now check the two diagnostic runs during setup.
The harness starts the installed Python module with its own interpreter
and an audit hook instead of executing its console wrapper. Each run
must launch the positive control, the restricted control and the import
probe in order. A Python socket event in the diagnostic parent fails the
test. Both restricted helpers retain their normal network denial with a
unique test label. The default uninstrumented launcher remains separate.

In the combined rehearsal of the archive above, all four restricted
helpers produced two denied connections to the local Unix syslog socket
and one denied bind to port zero each. None of these was an Internet
connection. The check rejects an IP destination, other socket path,
missing helper, reused process ID or changed event sequence. The
[scoped Xcode traces](#mac-offline-process-observation) cover the
setup parent and a separate post-install doctor, not all processes.
They recorded 211,977 and 7,439 system calls respectively, with no
socket, connect, send or bind events among the monitored operations.

C05 remains open. The shell launcher, native calls in the two in-setup
doctor parents, positive helpers, memory sampler and OS services do not
have continuous syscall coverage. Adding a sandbox to the memory sampler
prevented RSS measurement, so the test keeps the original sampler.
Do not use the historical crash test to fill these gaps.

#### Historical strict test on a dedicated host

The [provisioning test](../tests/mac_provision_tree.py) checks whether
the installer's network restriction reaches subprocesses such as the pip
process started by ensurepip. Unlike the individual Xcode traces, it runs
the archive's setup in a temporary home with the normal venv and pip
command lines. In the setup interpreter only, the test checks the three
sandbox prefixes and adds a fatal response to outbound IP attempts.
This makes a refused connection visible even when the caller ignores
the return value, provided the parent propagates the child's failure.
Neither the archive nor the installed application changes.

On macOS 27.3 ARM64 with CPython 3.12.16, the dev35 archive passed
venv creation, hash-locked installation and pip check. The test verified
235 checksums, 90 wheels, 141 installed notices and 159 native members.
Both launchers passed doctor. The existing offline tests also passed
the template-change example, damaged scanner repair and uninstall.

| Grandchild loopback probe | Allowed deliveries | Standard sandbox: permission denied | Test sandbox: terminated |
|---|---:|---:|---:|
| TCP connect, IPv4 and IPv6 | 8/8 | 4/4 | 4/4 |
| UDP send, IPv4 and IPv6 | 8/8 | 4/4 | 4/4 |

The controls ran before and after installation. Each restricted pair
was bracketed by successful delivery of an inert marker. Neither
restricted variant delivered data.

**Dedicated test host only.** The strict controls deliberately terminate
eight Python helpers per run. macOS can display multiple crash dialogs,
sometimes after the test has finished. Do not use this test for routine
desktop checks. Normal installation and scanning do not invoke it.
For a nonfatal worker check, use `tests/controls.py --installed --loopback`
in a disposable wheel environment. That does not verify installer descendants.
To repeat the strict test on a dedicated host with explicit approval,
supply the independently verified archive path and acknowledge the crashes:

```sh
python3.12 -IB tests/mac_provision_tree.py --allow-helper-crashes "$ARCHIVE" \
  f164e7f0ba368e0041bcf783636660235d492a6abb849cd9c501d96d91e9434f
```

This tests inherited denial, not a complete log of network attempts.
It cannot rule out ignored child failures or requests through system
services. The stricter profile does not cover the installer parent,
doctor or scanner workers. C05 and setup case 19 remain open.

### Dev35 local staging results

The [setup regressions](../tests/test_setup.py) passed on Apple Silicon
(30/30) and Debian 13 ARM64 (29/29 applicable, one Mac-only skip).
They include replacement, growth and truncation between chunks, an
oversized input, a linked application wheel and a dangling dependency
link. The previous installer copied the linked application wheel and
then rejected its digest. The new installer refused the link before
copying its contents. All 44 release tests passed on the Mac.

The [rebuilt test archives](licensing.md#dev35-packaging) passed the
Mac provisioning test above and the Linux offline removal exercise
with its inherited network filter. Linux verified 233 checksums, 90
wheels, 141 notices and 160 native members. Reset, reinstall with
retained history and confirmed removal ran in a disposable home.

On the same Mac, a separate offline checkout install with local build
and runtime wheels took 23.67 seconds. Both commands produced identical
doctor output from outside the checkout. Default uninstall kept the
single registry. This is one local run, not a download benchmark.

### Dev35 notice delivery checks

The [updated archives](licensing.md#dev35-packaging) passed the Mac
provisioning and Debian offline removal tests on ARM64. Each installation
retained 141 notice files inside Python packages. The Mac installation
also retained 10 distinct supplemental texts, and Linux retained 8.
The [offline exercise](../tests/offline_cli.py) checked their hashes
against the native inventory and the release's managed file list.
All 221 review checksums matched. The private-content check covered 593
text records and checked dependency wheels by lock only.

The [setup checks](../tests/test_setup.py) passed on Apple Silicon
(31/31) and Debian 13 ARM64 (30/30 applicable, one Mac-only skip).
They rejected changed, missing and linked supplemental texts and a
redirected installation directory. The 45 [release checks](../tests/test_release.py)
included refusal of a different target’s notice set and a native
component requiring an unlisted notice.

On both systems, the [upgrade exercise](../tests/setup_cli.py) started
from dev34 (0e344c0), upgraded to dev35 and compared each installed text
with its checkout copy. Repair restored a deliberately removed YARA
authors file and launcher. Uninstall removed the managed notice directory
and left the synthetic registry, reports, configuration and model intact.
Neither run touched a deployed installation.

### Offline preflight results

The earlier checkout returned zero for an offline dry run with an
empty wheel directory: it checked the locks but not wheel availability.
The revised checkout returns 40 for that case. An actual offline install
checks for missing inputs before creating a build environment, then
verifies the staged copies. It does not rely on an earlier dry run.

Single runs on Apple Silicon, macOS 27.3 and CPython 3.12.16, from a
temporary home outside the checkout:

| Dry run | Result | Seconds |
|---|---|---:|
| Online mode, no local inputs | 96 downloads needed, no install | 0.077 |
| Offline, empty directory | 96 of 96 missing | 0.074 |
| Offline, build wheels only | 88 of 96 missing | 0.080 |
| Offline source build, both sets | 96 unique wheel hashes verified | 0.111 |
| Offline with application wheel | 90 wheel hashes verified | 0.111 |

One dependency appears in both source-build lists. Neither successful
offline preflight wrote to the temporary home. Both counts also matched
in a network-disabled Debian 13 ARM64 container with CPython 3.12.13.
A separate offline source install took 20.30 seconds on the Mac.
Both commands returned identical doctor output. Default uninstall kept
one registry. These are local observations, not estimates of network
speed or a user's time to prepare a wheel directory.

Setup regressions passed on the Mac (33/33) and Debian (32/32
applicable, one Mac-only skip). All 46 release checks passed. The
[rebuilt archives](licensing.md#dev35-packaging) passed the Mac
provisioning and Debian offline removal exercises. All 221 review
checksums matched. The private-content check covered 593 text records
and checked dependency wheels by lock only.

### Restoring the original scanner after activation

A failed upgrade and a successful upgrade you want to reverse are
different cases. The [dev39 setup exercise](../tests/setup_cli.py)
tests the second case by reinstalling the reviewed original from pinned
wheels. It does not point the command at a retained directory or restore
an older database.

**Developer test only, Apple Silicon.** Use checkout `4f28a85` and the exact
[dev39 application and build inputs](licensing.md#reproducing-the-dev39-comparison-wheels)
and the approved Mac runtime wheel directory, including the original
YARA wheel. Do not mix the two YARA builds in one directory. They have
the same package version and filename.

    /opt/homebrew/bin/python3.12 -IB tests/mac_yara_build.py /path/to/inputs \
        --application /path/to/mavris-1.1.0.dev39.tar.gz /path/to/build-wheels \
        --restore-test /path/to/mac-runtime-wheels

The [harness](../tests/mac_yara_build.py) checks the original setup
script and the exact offline-only trial script against separate digests.
It uses only local wheels. Only the temporary copy accepts the trial
scanner. Unlike the default build check, this option installs and runs
both scanner builds against inert fixtures in a temporary home. It does
not signal an installer to simulate interruption. The installed user's
configuration, registry and reports are not test inputs.

The original and trial builds use the same schema. This test is not a
general downgrade procedure, a database rollback or permission to replace
the scanner in an existing deployment. The normal installer still requires
the published YARA wheel pinned by the checkout.

**22 December 2026 · macOS 27.3 ARM64, CPython 3.12.16.** Two runs
passed, first with prebuilt inputs and then with freshly reproduced
wheels. The temporary installer SHA-256 was
`13f39400483d819101ea0fbcbc04cdec87b2cb0a06ef6004b38243748a496190`.
The original was the [preflight revision](licensing.md#dev39-preflight-revision).

* The trial installer rejected the same-name original YARA wheel.
  A failed configuration check left the original application selected.
* After activation, repair restored the missing extension, launcher and
  two notices. Reinstalling the original then restored its exact YARA
  files and Doctor output without replacing the registry file.
* The first incremental scan after **each** switch read both fixture
  files again. The next reused that assessment without hashing the
  files again. The synthetic BLOCK finding survived both transitions.
* All eight runs remained after application removal. The test compared
  earlier database rows, JSON and HTML report bytes, configuration,
  supplemental rule, inert incident trace and fixture fingerprints.

### Apple Silicon managed installer

**Private qualification builds, not downloads.** Both variants use the
[dev40+yara15opt application and scanner](licensing.md#dev40-private-mac-installer).
Both require CPython 3.12. After verifying and extracting the appropriate
archive, run `./install.sh --dry-run` to check prerequisites or `./install.sh`
to install. No virtual environment activation or manual scanner setup is needed.

| Variant | Archive bytes | Included wheels | Setup downloads |
|---|---:|---:|---|
| Managed | 683,401 | MAVRIS and YARA | 88 pinned wheels, 88,759,327 bytes before transport overhead |
| Offline | 88,069,523 | All 90 | No dependency downloads required |

Managed setup connects to files.pythonhosted.org after confirmation. It
rejects redirects and checks each file against the same SHA-256 lock as
offline setup. Missing or modified bundled wheels stop installation instead
of triggering a download. Use the complete archive for offline installation.
Both inventories and SBOMs describe the installed software, including the
dependencies not shipped in the managed archive.

**22 December 2026 · macOS 27.3 ARM64, CPython 3.12.16.** Two fresh managed
installs in temporary homes took 20.93 and 21.65 seconds with `--yes`,
excluding extraction. Both commands passed doctor. Removal retained the
registry byte for byte. The second install and the offline rehearsal both
returned PASS for the trusted synthetic package, BLOCK for a changed template
in Targeted and Full, then REVIEW without an independent template reference.
The offline build also recovered from a missing scanner library. These checks
do not establish [process-wide network observation](#mac-provisioning-descendants)
or redistribution rights.

To reproduce, use the [private builder](licensing.md#dev40-private-mac-installer)
with a fresh output directory under evidence/. For the managed variant add
`--managed` and replace the filename suffix `-experimental.tar.gz` with
`-experimental-managed.tar.gz`. Verify each new build separately. The
[managed test](../tests/mac_managed_cli.py) requires explicit online access:

    python3.12 -IB tests/mac_managed_cli.py --online "$ARCHIVE" "$SHA256"

SHA-256 of the tested archives (unsigned):

* Managed: `be0407a1787ccb3138ef2019e6cb50feeabc9d208f7afe8d3fb8c38beafcf962`
* Offline: `c1355e7a11faec378624400e9f1c076991146df635982bb27362b6cd985675af`
