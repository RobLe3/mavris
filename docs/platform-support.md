# Host boundaries and qualification

The [qualification sequence](qualification-plan.md) defines the targets and
25 portability controls. The [ledger](qualification/definition-of-done.md)
tracks completion. This page records which assumptions must change, not a
second test matrix.

| Target | Observed runtime | Scanner isolation | Status |
|---|---|---|---|
| macOS arm64, rc15 source deployment | 27.2.1, CPython 3.12.8, [locked scanners](../requirements.lock) | sandbox-exec with tested controls | [Review reopened](#dev38-metadata-inspection); historical [A18 scope](../results/COVERAGE.md#a18--macos-engineering-qualification-13-december-2026) |
| macOS arm64, 1.1 development | 27.2.1 and [27.3](#dev16-regression), CPython 3.12.8 and [Homebrew 3.12.16](#dev24-framework-python) | same provider | EXPERIMENTAL |
| macOS x86-64 | No native result | Unverified | NOT_TESTED |
| Linux arm64 | Debian 13 container, CPython 3.12.13, glibc 2.41 | Landlock and seccomp worker controls | EXPERIMENTAL, source preview |
| Linux x86-64 | [Candidate wheel checks](#linux-x86-64-candidate-recheck) only | Unverified | NOT_TESTED |
| Windows x86-64 and arm64 | No native result, no approved target locks | No qualified provider | NOT_TESTED; ARM64 conditional |

Unknown platforms and architectures are UNSUPPORTED. Recognition does not
permit operation. In 1.1 development, unsupported host combinations stop
before opening the audit database. Linux arm64 requires CPython 3.12, glibc 2.28 or newer, procfs,
positional reads and no-follow support. Missing isolation prevents scanner
startup even on a recognized target. A simulated host
test is not native execution.

## Linux cache discovery

MAVRIS looks for model stores under both `~/.cache` and an absolute
`XDG_CACHE_HOME`. A home directory scan skips the `pip` and `uv` directories
under each cache root and lists them as exclusions. This keeps test fixtures
in dependency packages out of the model count without hiding nearby Hugging
Face snapshots. To inspect one of those directories, pass its path directly
to `--model`. Relative XDG settings are ignored.

## Source survey and first adapter

* **Identity and cache:** app/host.py normalizes arm64/aarch64 and x86_64/AMD64.
  The run context includes OS version, architecture, Python implementation
  and version, filesystem API availability and RSS provider. These feed
  the policy key alongside scanner versions, dependencies and isolation.
  API presence alone does not establish filesystem security.
* **Services:** the existing macOS state binding, runtime log locations,
  locking, process limits and RSS query now live in host.py. The installed
  legacy state location must never be selected by guessing from a new path.
  Keep a single registry. The source-test fallback is not a wheel state path.
* **Discovery:** host.py supplies scoped roots and exclusions, validates
  external Mac volumes, reads Linux mount metadata and invokes the LM Studio
  inventory command. Discovery retains package grouping, index reconciliation
  and validated cache link boundaries.
* **Files:** common no-follow reads, placeholder flags, identity snapshots and
  positional sampling are behind host.py. A missing inode prevents assurance
  reuse. The restricted worker keeps its own narrow file adapter,
  [WorkerInput](../app/worker.py), rather than broadening sandbox access
  to import neighboring files. Its current providers require POSIX descriptors
  with no-follow, nonblocking opens and positional reads. Native
  reparse point, ACL, separator and unreliable filesystem identity handling
  remain open. No Windows support is inferred.
* **Supervision:** host.supervised_output owns the process, pipe, resource
  limits, output cap, deadline and termination. audit.worker retains evidence
  normalization and mandatory-check policy. isolation.py selects the restricted
  worker. The LM Studio inventory uses bounded supervision but not the model
  worker sandbox. Its output remains untrusted.
* **Delivery:** the source deployment still assumes a Mac venv. The private
  wheel installer uses distinct ARM64 runtime locks. See [setup](experimental-setup.md).

No change to the installed rc15 executable is needed to run development
tests in the prepared environment. Do not deploy the experimental branch
over the installed copy.

## Development evidence · 7b72793

On macOS 27.2.1 arm64, CPython 3.12.8 with the unchanged rc15 pins,
142 shared tests and 11 host, binding and reporting tests passed without
skips. Independent sandbox controls, disposable rule and lock drift tests
and CLI tests passed. T137 forces a host-version change and verifies a fresh
inspection. T138–142 exercise modified templates, no prior result, failed
isolation, a weight-only package with a previous block and invalid CLI scope.
The disposable CLI used an inert GGUF, a Unicode directory and a template.
It hashed only the changed sidecar during TARGETED; the prior block remained
visible and --new ran fresh checks. These are inspection-scope controls,
not a performance comparison. No changes were deployed to rc15.

## Private development build

This is a test procedure for macOS arm64 with CPython 3.12.8, not a
redistributable installer. Use fresh environments and an empty output
directory. Do not use the installed scanner environment for build tooling.
Review build wheel URLs in requirements/build-sources.tsv and runtime URLs
in sources.tsv. Stage only those wheels in the corresponding local directories.
Installation refuses source archives and hashes outside the reviewed locks.

    python3.12 -IB -m venv evidence/build-env
    evidence/build-env/bin/python -Im pip --isolated --disable-pip-version-check install \
      --no-index --only-binary=:all: --find-links evidence/build-wheels \
      --require-hashes -r requirements/build-cp312-macos-arm64.lock
    evidence/build-env/bin/python -IB -m build --no-isolation --outdir evidence/build2
    python3.12 -IB tests/package_contents.py evidence/build2
    shasum -a 256 evidence/build2/*

The frontend builds a wheel from the sdist. Compare the output against the
reviewed build before installing. For the specific experimental artifact
below, create evidence/build2.lock with exactly this line:

    mavris==1.1.0.dev1 --hash=sha256:9aeeb075f821959125c110846c79e284ed993fb6ae101df1847d02cf53216ab4

Do not replace a failed hash with the local value. A different revision
requires its own reviewed manifest. For an isolated, offline test:

    python3.12 -IB -m venv "evidence/offline β/venv"
    runner="evidence/offline β/venv/bin/python"
    "$runner" -Im pip --isolated --disable-pip-version-check install \
      --no-index --only-binary=:all: --find-links evidence/runtime-wheels \
      --find-links evidence/build2 --require-hashes \
      -r requirements.lock -r evidence/build2.lock
    "$runner" -Im pip --isolated --disable-pip-version-check check
    python3.12 -IB tests/wheel_cli.py "$PWD/evidence/offline β/venv"

The CLI test substitutes a temporary home. Do not invoke development builds
directly against production state. A normal invocation uses the existing
registry where present. Third-party notices and redistribution rights are
not yet cleared. No signing identity or release authorization is implied.

### Build evidence · 08fa403

On the same macOS host two consecutive local builds produced matching SHA-256
digests. This is a same-environment observation, not a reproducibility claim
across toolchains. Wheel digest above; sdist digest:
`ffdce792e0629c68528916cfab644b07a0b2139926226e8d453b5f5cfd78a9a3`.
Both archives passed the file and resource checks. Verified eight build
and 89 runtime wheel hashes. Created a clean Unicode-path venv and installed
the wheel and runtime pins with --no-index under a deny-network profile.
pip check passed. All three entry points agreed on help, doctor and history.
The temporary-home test also verified trusted inert GGUF inspection, metadata
reuse, QUICK, TARGETED, legacy selection and ambiguity refusal. Shared suite
142/142, host/report tests 11/11 and both standalone controls passed. No
automated setup or native Windows or Linux qualification follows from this.


### Linux worker experiment · 1.1 development

The [candidate runtime pins](../requirements/) at c86296e pair each lock
with a TSV of PyPI wheel URLs. For CPython 3.12, checked SHA-256, wheel
and metadata identity, Python constraints and required dependency markers
for 89 wheels on each Linux target and 90 on Windows x86-64. These are counts
per target, not unique downloads. Linux selection used manylinux tags up to
glibc 2.28; it says nothing about musl. No matching wheel in the evaluated
set for cryptography 51.0.1 on Intel macOS, or google-crc32c 1.9.1,
grpcio 1.86.0, modelaudit-picklescan 0.2.0 and yara-python 4.5.4 on
Windows ARM64. Do not substitute source builds. Only the Linux arm64
candidate is included alongside the Mac runtime lock in this trial build.

Ran inert fixtures in an unprivileged arm64 container on LinuxKit 7.0.14,
without network, capabilities, host mounts or a writable image. The container
used a temporary working directory and an offline hash-locked venv. Image:
`python@sha256:a39549e211a16149edf74e5fdc9ef03a6767e46cd987c5048b6659b6c9904c94`.
The worker sets no-new-privileges before applying a
[Landlock](https://docs.kernel.org/userspace-api/landlock.html) file allowlist
(ABI 3 minimum, 8 observed) and a
[libseccomp](https://man7.org/linux/man-pages/man3/seccomp_rule_add.3.html)
syscall denylist before scanner imports. Missing controls stop that worker.
The parent samples resident memory through procfs.

In tests/controls.py the selected marker remained readable in both runs.
Sibling reads, file creation, loopback bind and fork worked in the control
and failed under confinement. Neither inherited the synthetic environment
marker. No external connection was attempted. This comparison tests worker
restrictions within the same container, not network egress on a bare host.
Runtime libraries and the venv remain readable. Metadata, IPC and all
possible syscall paths have not been independently verified. The Linux
CLI was disabled at d011b69 pending discovery, mount and state work. No Windows operation or general Linux qualification is implied.

**Test record, d011b69 development increment.** During development, all
142 shared tests passed on macOS arm64 and in the Linux arm64 container.
After tightening the target lock selector, reran T01, T02, T129 and T130
(4/4) and the host/report suite (12/12) on both, rather than counting a
second full run. Both systems passed the standalone controls. The Mac
also passed rules_cli.py. Linux pip check found no broken requirements.
The rebuilt sdist and wheel passed package_contents.py on macOS. This was
not a fresh installed wheel CLI test. No production registry or model
inventory was needed.

### Private arm64 wheel comparison · a8505c1

Same experimental wheel on the two arm64 environments above. Built from
the sdist. SHA-256, unsigned:

* Wheel: `d91949afd432a22484050c771a285234251d3766035829a251097edef24c9dd3`
* Source: `f2a79811db79391741b3d66c40d1a70ce28f5dcc3ba6643dcaadb6b23e7eb089`

Installed the wheel offline in fresh disposable environments from the
corresponding 89-wheel runtime locks. Both pip checks passed. The three
entry points agreed on help, doctor and history from a separate working
directory. Linux used an explicit XDG data home and discovered an inert
snapshot outside HOME via XDG_CACHE_HOME. The Mac retained its legacy
registry selection and refused ambiguous state in a synthetic home.
No existing audit data was migrated.

Compare the five lines starting with `normalized ` from tests/wheel_cli.py
in run order, including LF endings. The Mac and Linux records matched
byte-for-byte (SHA-256
`55f98a3130b5baa8cf07d8dda5ae37cb71a0bd567f8654e100ae7720cade5cfe`).
They include mode, exit, decision, incomplete flag, prior full decision
where supplied, and sorted finding IDs, levels, severity, confidence and
coverage classes. They do not compare the platform controls themselves.

| Inert GGUF scenario | Both systems |
|---|---|
| Trusted test bytes | FULL PASS, exit 0 |
| Unchanged file | Incremental reuse, exit 0, not fresh verification |
| Bounded windows | QUICK INCOMPLETE, exit 30 |
| Added instruction template | TARGETED INCOMPLETE, exit 30, TPL-001 plus provenance and scope gaps |
| Changed tensor bytes against fixed reference | FULL BLOCK, exit 20, INT-001 |

The development runs passed 143/143 shared tests on each host. After the
package coverage correction, reran the expanded T143 on each: an excluded
template mount invalidates a prior PASS, forces incomplete coverage, and
raises QUICK priority without reading the excluded file. Both final runs
passed 14/14 host and report tests, rules_cli.py and the wheel checks above.
These are scoped comparisons, not complete parity across all formats or OSes.

Linux data lives under `$XDG_DATA_HOME/mavris` (default
`~/.local/share/mavris`), including config.toml and the registry.
Discovery reads the current mount namespace from /proc/self/mountinfo.
Only recognized local types are eligible. Unknown types including overlay
and FUSE are excluded; the container used tmpfs for writable state and
fixtures. A mount snapshot is not protection against concurrent remounts.
The deny cases used synthetic mount records and a simulated inaccessible
mount, not a live network share. Other distributions, bare hosts, Linux
x86-64 and Windows still need their own evidence.

## Development evidence · e2c7b57

For 1.1.0.dev3, the same source passed 143/143 audit and 17/17
host/reporting tests plus the rule CLI checks on macOS ARM64 and in the
unprivileged offline Debian ARM64 container above. New controls exercised
a normal child, a child that closed stdout before sleeping, a simulated
over-budget RSS sample, missing file identity, no-follow handling and
simulated mount and inventory boundaries. The previous post-EOF wait
could exceed the configured deadline by allowing another five seconds.
The host supervisor now uses the remaining time and continues RSS sampling.
This is supervision of a direct child, not a general process-tree guarantee.

The private wheel and sdist passed archive allowlists; the macOS setup and
release controls passed 9/9 and 4/4 respectively. Both dev3 archives passed
the default offline CLI exercise. Linux ran with the additional egress
control. The LM Studio boundary test used a stub; it did not rescan the
workstation or requalify a live LM Studio installation.

## Discovery and setup · 77f99f2

On macOS 27.2.1 ARM64 (CPython 3.12.8) and local network-disabled Debian 13
ARM64 container (CPython 3.12.13), dev4 passed 146/146 audit regressions,
17/17 host and evidence checks, 9/9 setup tests and the rules CLI exercise
per host. T144–146 use inert samples only. The strengthened T146 exact-match
and coverage assertions were rerun separately on both hosts. The isolated
candidate test on each platform retained the documented two heuristic
limitations in 15 inputs; see the [review register](../signatures/candidates/README.md).
No production supplement or registry was changed by these tests.

Both hosts built from the offline source checkout with eight locked build
wheels and their respective locked runtime sets, matched the same application
wheel pin and passed doctor, history and default uninstall checks in fresh
homes. Both [offline archives](licensing.md#discovery-build--77f99f2)
passed the existing archive controls. Linux used the additional egress
filter; the Mac run does not establish absence of network attempts. The
four release tests and package allowlist checks also passed on macOS.
These are private development results, not native x86 or Windows evidence.

## Dev4 wheel comparison

Installed the independently pinned dev4 wheel from 77f99f2 in clean
CPython 3.12 environments with each host's runtime lock. Ran
`tests/wheel_cli.py /absolute/path/to/disposable/venv` from fd9fd6d on the
two ARM64 hosts above. The three entry points agreed on help, doctor and
history. Mac legacy-state selection and conflicting-state refusal passed;
Linux XDG cache discovery and inventory-only checks passed separately.

All eight normalized rows matched byte for byte. To reproduce, compare the
ordered stdout lines beginning with `normalized ` including LF terminators.
SHA-256: `d1d94b9e24cee7a45fbf0be09eed07c603de8d555822d8a39db6868b3c4fc84e`.
The comparison covers mode, exit, primary decision, incomplete flag,
prior full decision and sorted finding IDs, levels, severities, confidences
and coverage classifications. It does not compare the underlying OS controls.

The original five cases covered a pinned valid file, reuse, quick triage,
targeted template inspection and integrity mismatch. In three new cases:

1. A custom-loader package without weights returned INCOMPLETE (30) with
   both source and configuration review findings.
2. Adding an extensionless inert ELF marker retained INCOMPLETE (30),
   not a malware verdict.
3. After a disposable synthetic exact-digest update, --new reported
   BLOCK (20) with IOC-003 while retaining the unsupported-format gap.
   No candidate intelligence, live registry or actual model was used.

See also the [separate offline connection controls](experimental-setup.md#dev4-offline-connection-checks).

## Candidate lock validation

At f8da5b2 the release tool checks pinned source lists, filenames, hashes,
package names and versions, wheel descriptor tags, Python constraints and
dependency markers including extras. The x86-64 profiles use explicit
CPython targets: Linux 3.12.13 with manylinux tags through glibc 2.28,
and Windows 3.12.8 with win_amd64. This is a static consistency check;
no target interpreter, kernel controls or native linkage were exercised.

The eight-wheel Unix build graph matched for both Linux architectures and
macOS ARM64. It is not complete for Windows: build 1.6.1 requires Colorama
when os_name is nt. The [Windows build lock](../requirements/build-cp312-windows-x86_64.lock)
and [source list](../requirements/build-cp312-windows-x86_64.tsv) include the
same verified Colorama wheel as the candidate runtime. The regression test
rejects its omission on Windows but accepts the Unix graph without it.

See [candidate dependency evidence](licensing.md#candidate-dependency-review--f8da5b2).
Neither runtime candidate is in the installer target list. Native testing,
isolation and license review still precede any support claim.

## Worker identity controls

Source dbfa7f3 (1.1.0.dev5), macOS 27.2.1 ARM64 with CPython 3.12.8
and an unprivileged, network-disabled Debian 13 ARM64 container with
CPython 3.12.13. No native x86-64 or Windows result.

* tests/controls.py: the selected marker stayed readable. Reading a sibling,
  creating a file, opening the existing marker for update, changing its mode,
  binding a loopback socket and forking succeeded outside confinement and
  failed inside on both hosts. Marker bytes and modes were checked after
  the controls. This tests the observed paths, not all OS operations.
* Linux setup now rejects a libseccomp without the fchmodat2 definition.
  The Linux guard explicitly denies that operation in addition to the prior
  permission-change restrictions. The marker test exercises Python chmod,
  not every possible low-level variant.
* T147: a valid control passed. A changed inode in the dispatch snapshot
  stopped the worker with exit 2, no digest and an INCOMPLETE assessment.
  The additional descriptor-only mismatch, pathname-only mismatch and
  missing-path controls were run separately on both hosts. These are
  point-in-time comparisons, not an atomic snapshot of upstream reads.
* On each host: 147/147 shared audit tests, 17/17 host/evidence tests,
  isolated rule CLI, and all eight installed-wheel comparison rows passed.
  Their normalized digest matched the [dev4 comparison](#dev4-wheel-comparison).
  Mac release controls passed 7/7. See [archive identities](licensing.md#worker-identity-build--dbfa7f3).

Both offline archives passed tamper refusal, fresh installation, both CLI
doctors, no implicit audit, explicit inert QUICK and default uninstallation.
The Linux notification control observed blocked grandchild connections
before and after the rehearsal and no covered calls during it. The Mac
test did not trace outbound attempts. No real model files were needed.

## Scope and packaged instructions

Source 39d614e, 1.1.0.dev6. Local macOS 27.2.1 ARM64, CPython 3.12.8,
and a local unprivileged Debian 13 ARM64 container, CPython 3.12.13,
network disabled. Both remain experimental installer targets.

* On each: 148/148 audit regressions, 17/17 evidence tests, 9/9 setup
  tests and isolated rules CLI passed. On macOS, 7/7 release tests passed.
  Linux repeated the six allowed/denied isolation controls above.
* T148 rejects empty and repeated model selectors, blank roots, abbreviated
  options and incompatible requests before discovery. Use complete names.
  This prevents an empty variable from widening a requested single-model scan.
* tests/offline_cli.py exercised both [archives](licensing.md#scope-build--39d614e)
  from disposable homes. Missing and altered wheels failed before setup.
  Dry run, offline installation, both doctors and empty initial history
  passed. The bundled README matched all 17 long options, the installed
  defaults, version and filenames. Blank configuration roots failed with
  40; a valid absolute root succeeded. Empty model input returned 2.
* An inert truncated QUICK returned 30. A separate well-formed fixture
  and test reference exercised inventory without PASS, scoped FULL with
  PASS and unchanged incremental reuse. JSON outcomes, HTML presence,
  findings command, shared history, unchanged bytes and removal passed.
  The first test draft omitted required settings when changing the root.
  The successful rehearsal preserved all defaults except the setting under
  test. No production configuration was changed.
* Both dev5 → dev6 wheel upgrades passed failure recovery, repair and
  history checks. Linux also installed offline from source and retained
  state after uninstall. The Linux observer saw both blocked grandchild
  controls and no covered egress calls during the archive test. macOS
  outbound attempts were not measured.

The README limits qualification to the rc15 source deployment. Its decision
order matches audit.py; the threat model distinguishes detection, integrity,
execution and safety. Unsupported targets and incomplete evidence are not
approvals. Recheck these statements on each release. No native x86-64,
Windows, unrestricted outbound monitoring or public release was tested.

## Mount policy and cache links

Development 1.1.0.dev7, source 2b55a71. The installed rc15 is unchanged.
On the test Mac, CPython 3.12.8 lacks os.ST_LOCAL. The old fallback could
accept unknown storage outside /Volumes. Do not rely on that fallback
for discovery in environments containing remote mounts.

* The Darwin ARM64 adapter reads a bounded getfsstat snapshot. The installed
  SDK's sys/mount.h defines the LP64 statfs layout, MNT_NOWAIT and MNT_LOCAL.
  A missing local root, unexpected record or full buffer stops discovery.
  The check denies nonlocal ancestors and ambiguous case/Unicode mappings.
  External disks below /Volumes need a positive matching entry.
* On macOS 27.2.1 the snapshot matched the local flags of all 12 entries
  reported by /sbin/mount (11 local). The one nonlocal entry failed the
  path policy without opening it. This was not a live network-share test.
  Synthetic tests also cover nested mounts, a data-volume alias, composed
  and decomposed names, collisions and missing roots. Linux retains its
  separate mountinfo adapter.
* T149 accepts a direct relative Hugging Face blob reference but rejects a
  chained link and an intermediate detour. T16 and T118 cover shared blobs
  and explicit selection. T143 checks that an unverified location cannot
  supply a successful result. Mount changes after the snapshot, other
  aliases, remote-backed local filesystems and metadata I/O remain limits.

Both the Mac and network-disabled Debian 13 ARM64 container (CPython
3.12.13) passed 19/19 evidence tests, 11/11 setup tests, the isolated
rule CLI and six pairs of permission controls. Both [offline packages](licensing.md#mount-policy-build--2b55a71)
passed manifest, tamper, CLI, inert scan and removal checks. Both managed
dev6 → dev7 upgrades passed failure recovery, repair and history checks.
The Linux observer detected the two denial controls but no covered calls
during setup and rehearsal. This does not resolve Mac egress observation,
Windows or x86-64 qualification. Mac release controls passed 11/11.

The 149 shared audit tests passed without skips on each ARM64 environment
(93.961 s macOS, 133.547 s Debian). These are suite durations, not scan
speed comparisons. No full workstation rescan was performed.

## Portable wheel layout and offline selection

fbb1ff4, private dev7 application wheel from 2b55a71. Local macOS ARM64,
CPython 3.12.8 and pip 24.3.1. In the locked review environment, use the
same preverified wheel directories as the [release review](licensing.md):

    python3.12 -IB scripts/release_evidence.py --review-x86 \
        evidence/build23 evidence/review24b evidence/runtime-wheels \
        evidence/build-wheels evidence/linux-aarch64 evidence/linux-x86_64 \
        evidence/windows-amd64
    python3.12 -IB tests/lock_selection.py evidence/build23 \
        evidence/runtime-wheels evidence/build-wheels evidence/linux-aarch64 \
        evidence/linux-x86_64 evidence/windows-amd64

Choose a new output directory for each release review. The second command
was run under a Mac deny-network profile. It stages one lock at a time
and compares every local wheel filename and SHA-256 from pip's dry-run
report with the approved inputs. Runtime rows include MAVRIS for comparison
even when the target is unqualified. The candidate SBOMs still contain
only the candidate dependencies, not an installed application.

| Profile | Selected / expected | File destinations including command slots | Command slots |
|---|---:|---:|---:|
| macOS ARM64 | 90/90 | 8,849 | 25 |
| Linux ARM64 | 90/90 | 8,851 | 25 |
| Linux x86-64 candidate | 90/90 | 8,853 | 25 |
| Windows x86-64 candidate | 91/91 | 8,997 | 25 |
| Unix build | 8/8 | 214 | 3 |
| Windows build candidate | 9/9 | 231 | 3 |

The release check reconciles each ZIP file with RECORD, projects the
approved wheel schemes into a common namespace and checks both MAVRIS
commands point to mavris.audit:entry. No file or command collisions were
observed. The conservative comparison folds case and Unicode composition
and rejects ambiguous names, startup hooks and unreviewed installation
schemes. Thirteen release tests passed, including bad internal hashes,
unlisted files, path/command aliases and namespace shadowing. Six XML
SBOMs validated. All 197 manifest entries verified; SHA256SUMS digest
`7e71a77688bffa06cffd4977ecdd8beed6efff90fe950514b6e64d481ba064d3`.

These are candidate selection and layout checks. The pip rehearsal uses
--no-deps to avoid substituting host markers for the target; the release
review separately evaluates the pinned dependency graph. Neither simulates
every filesystem alias, generated file, installer action or runtime import.
No target code ran in the dry run. This does not qualify Windows or Linux
x86-64, approve extra installers or clear the native dependency review.

### Linux ABI requirements

Source aca20dc. Reproduce with the [native import command](licensing.md#native-import-evidence--dev6)
using Homebrew LLVM 23.1.7. This private review checked wheel and member
hashes, not a running loader. It inspected the version **requirements** of
each Linux dynamic member and matched each provider to its direct imports.
Do not infer a requirement from a library's exported version definitions.
Static archives do not participate in this check.

| CPython 3.12 target | Dynamic members checked | No GLIBC version recorded | Highest GLIBC reference | Highest GLIBCXX / CXXABI references |
|---|---:|---:|---|---|
| Linux ARM64 | 158/158 | 5 | 2.28 | 3.4.22 / 1.3.11 |
| Linux x86-64 candidate | 160/160 | 5 | 2.28 (weak only) | 3.4.22 / 1.3.11 |

On ARM64, modelaudit-picklescan, hf-xet and cryptography reference
GLIBC_2.28. On x86-64, only modelaudit-picklescan and cryptography do,
both flagged weak. The highest non-weak x86-64 reference was 2.27.
The review conservatively flags even weak references above 2.28 (exit 30).
Missing version references do not prove independence from glibc.

The first JSON pass could not parse eight library records. The text reader
instead checks the complete LLVM VersionRequirements table, including
dependency names, counts and flags. The initial text pass rejected two
x86-64 records. Explicit handling of the Weak flag resolved both without
dropping the requirements. Unrecognized flags remain unresolved. All
14 release tests passed locally, including numeric comparison, a requirement
above 2.28, a weak entry, a private ABI name and malformed tables. All
prior import and archive records across the four profiles matched the
earlier review after excluding the newly added fields. Local JSON SHA-256:
`89a823699d6ca72e969aba15ddbef30ca4f8b08ff8d9b1ea038c2e6cb917dc20`.

This supports retaining the glibc 2.28 prerequisite. It does not test an
actual 2.28 host, dynamically requested libraries, CPU features, musl,
sandbox enforcement or native x86-64 operation. No lock or support status
changed.

### dev9 signed assessment

Source b205db4, supplemental control 3af7358. macOS ARM64 CPython 3.12.8
and local Debian 13 ARM64 CPython 3.12.13 (network-disabled container)
each passed the 149 shared tests (99.362 s and 142.169 s respectively),
19 evidence tests, worker controls and 31 distinct signed-content cases
from both source and installed wheel. The eight normalized CLI control
results matched exactly. These are suite durations, not model throughput.
The Mac also passed 15 release, 13 setup and 3 historical candidate tests.
See [signed assessment controls](../signatures/README.md#signed-assessment-controls)
and [archive checksums](licensing.md#signed-assessment-build--b205db4).
Neither environment establishes native Intel, Windows or other Linux
distribution support. No change to the installed macOS rc15 baseline.

### dev10 selective refresh

50b1268 passed 149 shared cases on macOS ARM64 (CPython 3.12.8,
103.475 s) and the network-disabled Debian 13 ARM64 container (CPython
3.12.13, 154.539 s). Eight normalized synthetic CLI outcomes matched.
Both targets also passed the 32 pack tests from source and wheel,
the installed signed-update scenario, and the 22 evidence checks and
full-report reconciliation at 15105d5. See [byte counters and escalation
cases](../signatures/README.md#selective-refresh-in-dev10) and the
[offline record](licensing.md#selective-refresh-build--50b1268). Suite
times are not scanner benchmarks. No new platform is qualified.

### dev12 assessment explanations · eec2cd7

Experimental macOS ARM64 27.2.1 (CPython 3.12.8) and local Debian 13
ARM64 container (CPython 3.12.13). Each passed 151 shared tests, 22
evidence tests and the 32 signed pack cases from both source and wheel.
The installed [offline operations](../tests/packs_cli.py) and signed
assessment controls also passed on both. No hosted runners used.

Tests 150 and 151 distinguish mapped files from literal relative imports
and unlinked utilities, and check unresolved names without following
model-supplied paths. This is not a loader simulation: optional mappings
may be ignored and indirect links may be missed. Source markers are not
evidence of execution. Identical local digests are not publisher evidence.
No security decision or platform qualification was promoted by these tests.

### dev12 wheel equivalence

Compare installed dev12 wheel 7f795fda…d47c2f14 from eec2cd7 on macOS
27.2.1 ARM64, CPython 3.12.8 and the local network-disabled Debian 13
ARM64 container, CPython 3.12.13. The sample unit is one synthetic audit
outcome, not a model family or independent malware detection. Use the same
wheel, matching target dependency locks and [wheel test](../tests/wheel_cli.py)
on each host. With the reviewed wheel installed in a disposable venv:

    MAVRIS_TEST_WHEEL=1 "$VENV/bin/python" -IB tests/wheel_cli.py "$VENV" --signed > test.log
    grep '^equivalence ' test.log > comparison.rows
    wc -l comparison.rows
    shasum -a 256 comparison.rows

Require exit zero, all expected rows and byte-identical ordered output
(`cmp`) for these common properties. The eight earlier `normalized` rows
remain available separately. The extended rows compare decisions, gaps,
finding IDs, severity, confidence, coverage class, exit code, prior
decision, priority, replay and reuse evidence, bytes hashed, artifact
digests, numerical coverage, scanner results, provenance, targeted
assurance, source roles, process markers and execution linkage where
recorded. The comparison uses synthetic basenames, not absolute paths;
it excludes timestamps, ephemeral signing identities, performance and
host-specific isolation details. Each run separately verifies signed
manifest binding. Matching rows cannot establish equivalent sandboxes.

* Rows 1–8: GGUF, caching, quick and targeted checks, integrity mismatch,
  weightless loader and supplemental indicator.
* Rows 9–18: pending review, activation, policy change, historical replay,
  confirmed hash match, recheck after replacement and withdrawal.
* Rows 19–21: valid Safetensors, same-length corruption with both bounds
  and digest findings, then sidecar-only inspection retaining the prior
  restriction. Configuration names one module; it references a sibling.
  A separate utility has a process marker, not evidence of execution.
* Rows 22–23: the same valid Safetensors bytes without an independent
  reference produced REVIEW (PRV-001), not a cached PASS. A different
  file containing a known NaN matched its fixture reference yet produced
  REVIEW (WGT-001). Both use exit 10. Neither asserts malicious intent.

At test revision 5071a1d all 23 ordered records matched: nine PASS
(including reuse), seven INCOMPLETE, five BLOCK and two REVIEW. The
SHA-256 of each comparison.rows file, including the line prefixes and
newlines, was `cae6dae33e3cf04b4bd617f1f7cb9e9f241d06be12d3d0111bd029bfa28d3fd3`.
The first 21 records also matched the earlier 6d3cef7 trial. This is a
paired regression result, not a detection-rate estimate or evidence of
native Windows, x86-64 or additional Linux distribution support.

### Worker loopback delivery controls

At 02b1e21, [controls.py](../tests/controls.py) added an optional test of
outbound delivery, distinct from the existing local bind check. Run both
forms from a reviewed checkout using the matching disposable venv:

    "$VENV/bin/python" -IB tests/controls.py --loopback
    "$VENV/bin/python" -IB tests/controls.py --installed --loopback

Only literal local loopback addresses and synthetic markers are used. The
parent bound an ephemeral port and checked exact delivery before and
after each restricted attempt. The selected marker had to stay readable
in every worker. A missing positive control, an unavailable listener,
connection refusal or timeout does not count as a denial.

| dev12 ARM64 environment | Source and wheel controls | Point of denial |
|---|---|---|
| macOS 27.2.1, CPython 3.12.8 | 4/4 each | TCP connect and UDP sendto for IPv4 and IPv6 |
| Local network-disabled Debian 13 container, CPython 3.12.13 | 4/4 each | Socket creation for both protocols and address families |

Each test observed a permission error and no restricted connection or
datagram at the listener. These four combinations test the provider with
an inert probe, not every possible network path or arbitrary native code.
The setup observer and runtime doctor are separate checks. No external
network connection, live model or private log was needed.

At 025eb74, [test_linux_worker_rule_resolution](../tests/test_evidence.py)
exercised the guard's rule selection using the
[libseccomp architecture resolver](https://man7.org/linux/man-pages/man3/seccomp_syscall_resolve_name_arch.3.html).
Debian ARM64 libseccomp 2.6.0 returned unique nonnegative numbers for
41/41 AArch64 names and 49/49 x86-64 names. An injected unknown result
stopped both paths before filter loading. Only name resolution used the
native library in this test: filter creation, rule addition and loading
were mocked. It is not a native x86-64 test. The complete evidence suite
passed 23/23 on Debian ARM64, 22/22 applicable on macOS ARM64 (Linux
resolver skipped). Windows and x86-64 isolation are not qualified.

### Native offline dependency resolution

At b30278f, [lock_selection.py](../tests/lock_selection.py) gained a
native mode. Run inside the approved development environment, with
network denied and approved wheel directories for the host and build:

    python3.12 -IB tests/lock_selection.py --native DIST RUNTIME_WHEELS BUILD_WHEELS

Additional wheel directories are positional. The test verifies the staged
files and rejects direct URL dependencies before pip runs. Native mode
uses the current interpreter's supported tags, requests `mavris[scanners]`
and enables dependency resolution with all hashes pinned, ignoring installed
packages. It checks every selected local file URL and SHA-256 against the
reviewed input list, without installation. A dry run is not an import or
an ABI compatibility test. Only use reviewed wheels in a disposable host.

| Native dev12 run | Runtime including application | Build |
|---|---:|---:|
| macOS 27.2.1 ARM64, CPython 3.12.8, pip 24.3.1, network-denied process | 90/90 | 8/8 |
| Debian 13 ARM64, CPython 3.12.13, pip 25.0.1, network-disabled container | 90/90 | 8/8 |

Without `--native`, the earlier explicit tag selection still uses
`--no-deps`. On the Mac it matched all six file sets: 90 each for
macOS ARM64, Linux ARM64 and candidate Linux x86-64, 91 for candidate
Windows x86-64, eight Unix and nine Windows build wheels. Neither x86-64
result is native resolution.

Because listing every pin to pip can hide unnecessary dependencies,
[release_evidence.py](../scripts/release_evidence.py) also checks that
each included package is reachable from MAVRIS with its scanner extra,
or from build and hatchling for build profiles. All six graphs passed;
no disconnected pins were found. A negative fixture includes a pair
of packages that depend only on each other on Linux, but have a valid
incoming dependency on Windows. The 17 release tests, six XML validations
and 199 evidence-only manifest checks passed. This does not establish
whether each dependency's code actually runs, license clearance, or
bit-for-bit reproducible builds. The existing installer archives were
not replaced by this evidence-only rehearsal.

## Discovery snapshots

Dev13 (124026d) uses the platform location provider but parses settings
in shared code. T152 rejects ambiguous and oversized inputs while retaining
quoted and Unicode paths. T153 reports an invalid file as a run-level gap
(exit 30), then verifies a fresh inspection after correction. T154 simulates
LM Studio inventory and checks a single index read, matching and digest.
These are inert controls, not a live runtime compatibility claim.

In a temporary macOS home, the installed experimental CLI screened a
76-byte fixture from outside the checkout. Commented settings produced
zero discovery errors; duplicate keys produced one. Both screens returned
BEFORE_USE and exit 30. QUICK did not grant approval.

Local macOS and Debian container (ARM64, versions in the table above):
154/154 shared tests on each, 32/32 pack tests per source and wheel on each.
Evidence checks: 22 passed on Mac with one Linux-only libseccomp skip,
23 passed on Linux. All 23 normalized wheel cases matched one another and
the prior dev12 sample. This does not qualify other architectures.

## Mac deployment requirements

For the dev13 lock, the [native link review](../scripts/native_links.py)
read the ARM64 slice of each dynamic member in 24 native wheels. It
requires one macOS LC_BUILD_VERSION record. Missing or ambiguous records
and minimum OS versions above 15.0.0 produce review exit 30. The SDK
version is not the deployment target. The two static archives have
separate member checks and are not counted as loadable modules.

| ARM64 minimum (minos) | Dynamic members |
|---|---:|
| 11.0 | 25 |
| 12.0 | 2 |
| 13.3 | 1 |
| 14.0 | 127 |
| 15.0 | 2 |

YARA 4.5.4's Python extension and bundled libcrypto set the highest
declared minimum. Wheel filenames alone would miss two lower-level
differences: protobuf 7.37.0's universal2 tag says 10.9 but its ARM64
_message extension declares 12.0. ONNX 1.23.2's universal2 tag says 13.0
but its ARM64 extension declares 13.3. Neither exceeds the installer floor.

LLVM 23.1.7 reviewed all four profiles using the invocation in
[licensing](licensing.md). The private JSON had SHA-256
`7649bcd906519a8a717fdd9760b105838730f5b88e82b9a04c9cc37d29ada62f`.
Apart from the new deployment fields, all results matched the previous
review. For all 157 dynamic files in the disposable Mac wheel installation,
the installed bytes matched the member digest and the minimum printed by
`/usr/bin/otool -arch arm64 -l` agreed with LLVM. The 17 release controls
passed, including ambiguous platform, missing minimum and patch-level
boundary cases. This verifies declared requirements, not symbol resolution,
Intel slices or execution on macOS 15.

## Windows candidate DLL requirements

For dev13, the [native link review](../scripts/native_links.py) now
reconciles the LLVM needed-library list with the PE import descriptors.
This runs on the review Mac against hash-pinned Windows x86-64 wheels,
not against an installed Windows runtime. Use the existing [four-profile
command](licensing.md) with matching LLVM tools. Review exit 30 includes
unexpected ABI declarations, delayed or bound imports, unexplained DLL
names, ambiguous companion files and missing named exports.

| Observed declaration | Count |
|---|---:|
| CPython extensions naming python312.dll | 146 |
| abi3 extensions naming python3.dll | 6 |
| Bundled DLL files (four distinct SHA-256 digests) | 6 |
| Direct imports paired to DLLs in the importing wheel | 24 |
| Named import references matched to those DLL export tables | 7,175 |
| External import entries requiring native verification | 1,413 |

All 158 dynamic members declared AMD64. Bound and delayed import
directories were empty. The two import views agreed on 1,437 entries.
Each companion name matched within its own wheel, case-insensitively;
export names had to match exactly. Three wheels carry identical copies
of the renamed C++ runtime DLL. The 35 external names include CPython,
Windows API sets and the Visual C++ runtime. The list records prerequisites,
not their availability. This review cannot verify actual loader selection,
dynamic lookups, forwarded exports, calling conventions, isolation,
redistribution rights or native execution. Windows remains NOT_TESTED.

LLVM 23.1.7 private result SHA-256:
`387ce330067cc396ef3da7221c763947918f135617d0d7c401f607598805d9ad`.
Removing only the new Windows fields reproduced the previous four-profile
result. All 19 release tests passed, including denial controls for wrong
architecture, malformed tables, ABI mismatch, cross-wheel substitution,
missing symbols and conflicting same-name DLLs.

## Windows discovery preflight

Dev14 (d38e931) adds candidate roots in the user profile, LOCALAPPDATA and
APPDATA. These are fallbacks, not a verified inventory. The adapter
does not enumerate drives. It rejects UNC and device namespaces, drive-relative
paths, parent traversal, reserved components and alternate streams before
calling the OS. Only fixed and removable drive types proceed. Attribute
checks start at the drive root and stop at reparse points, offline or
recall flags, non-directory parents, missing paths and access errors.

API contracts: [GetDriveTypeW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getdrivetypew),
[GetFileAttributesW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileattributesw)
and [Windows file attributes](https://learn.microsoft.com/en-us/windows/win32/fileio/file-attribute-constants).
This is a discovery filter. Drive type cannot prove physical locality.
A path can change after the attribute check. Do not rely on this check
for handle identity, read confinement or protection from placeholder hydration.

Three HostIdentity controls in tests/test_evidence.py exercise Windows path
grammar, application roots, Unicode and long paths, allowed and rejected
drives, links, placeholders and failed lookups. The installed Mac wheel
also dispatched simulated Win32 calls for ordinary input, a reparse point
and access denied. No native Windows APIs ran. Windows remains NOT_TESTED
and blocked before registry access. Native handle checks, identity,
ACLs, isolation and real junction, mapped-drive and locked-file tests remain open.

Dev14 regression evidence (d38e931): macOS ARM64 and the local Debian
ARM64 container each passed 154/154 shared tests and 32/32 pack tests
in both source and installed forms. Host and evidence tests: 25 passed
on Mac with only the Linux libseccomp test skipped, 26 passed on Debian.
All 23 normalized wheel results were identical across those environments
and to dev13. [Installation tests](experimental-setup.md#dev14-rehearsal)
used disposable state; the rc15 deployment was not upgraded.

## Dev16 regression

On 21 December 2026 the interrupted shared suites were rerun from the
beginning against 7864f9d. macOS 27.3 ARM64 and the unprivileged,
network-disabled Debian ARM64 container each passed 156/156. Host and
evidence checks: 26 passed on Mac with one Linux-only skip, 27 passed on
Debian. The binding control accepts staging and the enrolled identity,
rejects missing or linked markers and refuses initialization for an
active release. The 23 normalized wheel records collected before the
pause matched each other and dev15. See [setup](experimental-setup.md#dev16-rehearsal)
for the disposable upgrade and archive results.

On 27.3 the installed experimental wheel's loopback controls delivered
IPv4 and IPv6 TCP and UDP before and after restriction, with no restricted
delivery. The setup, release and history-review unit suites passed 15, 19
and 2 tests respectively. Both installed rc15 commands also returned zero
for doctor from outside the checkout. This does not extend rc15's original
qualification to a different OS version or replace that installation.

### Timeout cleanup for helpers holding a pipe

1.1.0.dev20 · [Supervisor](../app/host.py) · [Regression controls](../tests/test_evidence.py)

A supervised command could exit successfully while a helper held the
output pipe open. The supervisor timed out but had already reaped the
original child. The helper retained its file lock. The inert reproduction
failed on the previous Mac implementation: the lock was still held
600 ms after a 1.2 second timeout. The helper had its own four-second
exit timer.

On the supported POSIX paths the command now starts a separate session.
The supervisor keeps the original process ID reserved while reading
stdout. If supervision fails before the leader is reaped, it signals
the process group and waits for the leader. A custom or ignored child
signal handler prevents launch. After reap, result validation cannot
signal a potentially reused process ID. The supervision record distinguishes
a requested group signal from the direct child's return code: timeout
can coexist with a zero exit from the original command.

The regression uses an actual helper and confirms release of its file
lock, separate group identity, timeout status and the original zero
exit. A separate control rejects launch without exclusive child handling
and rejects a synthetic invalid result without signalling after reap.

This is not process-tree containment. A helper can move to another
group or close the pipe and outlive a normally completed command.
RSS is sampled for the direct child. The worker's separate restrictions
on process creation remain necessary. The inventory command does not
inherit the scanner sandbox.

22 December 2026 · dev20 · local synthetic fixtures. Both targets passed
the first 30 acceptance scenarios within the same 156-test audit suite.

| ARM64 environment | Audit suite | Host and evidence suite |
|---|---:|---:|
| macOS 27.3, CPython 3.12.8 | 156/156 | 28 passed, one Linux-only libseccomp vocabulary test skipped |
| Debian 13 container, CPython 3.12.13 | 156/156 | 29/29 |

The Mac isolation controls confirmed permitted input reads, denied
unrelated reads, writes and forks, and no restricted TCP or UDP delivery
on either loopback family. Unrestricted delivery worked before and after.
The network-disabled Linux container ran the standard controls without
the additional delivery test. These results concern worker supervision,
not installer-wide network observation. Only the Mac offline archive
was exercised in this dev20 run; the Linux tests used the source tree
and pinned local wheels.

    app/host.py SHA-256  9b182c436442cec16a56f1a96e98344b5d57799e8ca9af389acbd71d65b5b5ca

## Dev24 framework Python

22 December 2026 · Apple Silicon, macOS 27.3. On an anonymous clone of
5fada9a, installation with Homebrew CPython 3.12.16 verified the wheels
but failed Doctor (exit 40). A marker-only probe ran outside the sandbox.
Inside it, the dynamic loader could not read the Python framework library.
The filename is `Python`, without a dylib extension.

Dev24 grants read access to that one file under the resolved interpreter
prefix for framework CPython. It checks the expected framework layout and
rejects a missing or symlinked library. It does not grant directory access
to the framework root. Other Mac builds reuse the interpreter path for
the extra literal. Linux uses its existing provider.

The same probe worked after the change. The installed control suite
confirmed selected-file access, denial of unrelated marker reads, writes,
permission changes and fork, and the environment marker check. Synthetic
IPv4 and IPv6 TCP and UDP delivery worked before and after each restricted
control, and failed inside it. These controls cover scanner workers, not
installer-wide network observation.

The [dev24 Mac archive](licensing.md#dev24-packaging) passed the offline
rehearsal with Homebrew Python, including both launchers, inventory, Quick,
Full, reuse, the [template comparison](preview/README.md) and removal.
Source setup in a clean staged checkout with spaces and Unicode in the
home path took 31.77 s. The four-byte Quick fixture took 0.11 s and returned
30 with a readable local report. This is one run, not a speedup estimate.
A separate anonymous GitHub clone of e4b14ae with normal checkout permissions
and Homebrew Python 3.12.16 on PATH reproduced first use without setting
MAVRIS_PYTHON. Setup took 32.43 s. Quick returned 30 in 0.11 s, its HTML
report contained the expected priority, and the checkout remained clean.
One scripted confirmation was supplied. The corresponding dev23 attempt
on 5fada9a stopped at the scanner control before any model scan.

The [Linux ARM64 archive](licensing.md#dev24-packaging) ran in a local
Debian 13 container with network disabled. Both target archives verified
226 checksums, 90 wheels and 141 installed notice members. Native members
verified: 159 on macOS, 160 on Linux. Both produced the same four results
on the inert template example: PASS, targeted BLOCK, full BLOCK and REVIEW.
Fingerprint byte counts were 146, 63, 147 and 147 respectively. The
[Linux observer](experimental-setup.md#dev4-offline-connection-checks)
saw both blocked grandchild controls and no covered egress during the run.
This does not establish whole-tree observation on the Mac.

### Dev24 ARM64 equivalence

Source e4b14ae, macOS 27.3 ARM64 and Debian 13 ARM64 (local container).
The audit suite passed 159/159 on both hosts. Evidence tests passed 28/29
on macOS CPython 3.12.8 with the Linux-only libseccomp test skipped, and
29/29 on Debian CPython 3.12.13.

The [installed wheel comparison](#dev12-wheel-equivalence) used Homebrew
CPython 3.12.16 on the Mac and CPython 3.12.13 on Linux. Both ran the same
[dev24 wheel](licensing.md#dev24-packaging) and their respective locked
dependencies. All 23 normalized outcomes matched byte for byte, including
the earlier dev12 comparison rows. Ordered SHA-256:
`cae6dae33e3cf04b4bd617f1f7cb9e9f241d06be12d3d0111bd029bfa28d3fd3`.
Both installed wheels passed the 32 signature, registry, reassessment and
YARA checks (6, 13, 7 and 6). No Windows, x86-64 or cross-sandbox
equivalence claim follows.

### Dev27 named template comparison

The dev26 comparison sorted the template text digests without retaining
their assignments. Two inert controls reproduced the problem: exchanging
the text assigned to two names did not raise TPL-003, and duplicate names
with identical text could receive PASS when both files matched their
trusted digests. The first case still had incomplete runtime selection.

The [regressions](../tests/test_audit.py) use synthetic local files and
a substituted registry response, not a live registry. Dev27 records SHA-256
of the UTF-8 name as the key and SHA-256 of the UTF-8 template as the value.
It keeps the existing digest list. A default GGUF template and the standard
standalone Jinja file matched their reference. Changing the order of named
templates preserved the match. Swapping or renaming them raised TPL-003.
Duplicate local names left coverage incomplete. Duplicate upstream keys,
duplicate list names and invalid entries could not establish a match.

These tests verify the comparison, not runtime precedence. Earlier reports
are unchanged. Recheck affected packages with an explicit reference as
described in the [release notes](../RELEASE_NOTES.md#what-changed).

The Mac audit suite passed 165/165 on macOS 27.3 ARM64 with CPython 3.12.8.
The [dev27 archives](licensing.md#dev27-packaging) passed the offline
installation, Doctor, synthetic template, history and removal tests on
Apple Silicon (Homebrew CPython 3.12.16) and Debian 13 ARM64 (container).
The four template demo outcomes remained PASS, targeted BLOCK, full BLOCK
and REVIEW. Neither archive is cleared for redistribution.

### Dev28 ARM64 equivalence

The [installed wheel comparison](../tests/wheel_cli.py) now checks six
additional named-template cases. Both local artifact digests match the
fixture references in every case. The tests call the installed entry
function and replace the registry transport with a local response. They
check the exact request path and count, not live service availability.

| Local versus reference | Template request | Result |
|---|---:|---|
| One matching default | 1 | PASS within fixture scope |
| Same assignments in reverse list order | 1 | INCOMPLETE: runtime selection unresolved; no mismatch |
| Two assignments exchanged | 1 | INCOMPLETE: selection unresolved, plus TPL-003 |
| Same text under a different name | 1 | REVIEW: TPL-003 |
| Duplicate name in local configuration | 0 | INCOMPLETE: local package |
| Duplicate name in reference response | 1 | INCOMPLETE: external provenance |

On dev27, both platforms reported the same incorrect reasons in the fifth
case: an implementation defect and an external provenance gap. Dev28
classifies the duplicate as a local package problem and skips that
template request. It does not suppress independent file digest checks.
The assessment remains INCOMPLETE. A separate [failure control](../tests/test_audit.py)
verifies that missing worker evidence cannot silently skip a comparison.

All 29 ordered equivalence rows matched between macOS 27.3 ARM64 with
Homebrew CPython 3.12.16 and the Debian 13 ARM64 container with CPython
3.12.13. Both installed the [same dev28 wheel](licensing.md#dev28-packaging)
with their respective locks. The first 23 rows retained the [dev24 digest](#dev24-arm64-equivalence).
Only row 28 changed relative to the expanded dev27 comparison. SHA-256 of
the 29 lines beginning with `equivalence `, including line endings:
`79b344e62553f970f463446817053965e231ec550bacfe433d1303bc0831a0f8`.

Both wheels also passed 33/33 signature, registry, reassessment and YARA
tests (6, 13, 7 and 7). The results do not qualify other architectures
or establish equal process isolation.

## Dev29 Apple Silicon source context

On 22 December 2026 the [dev29 wheel](licensing.md#dev29-packaging) passed
the installed CLI checks with Homebrew CPython 3.12.16 on macOS ARM64.
A comment mentioning a process API retained its review marker but had no
matching call syntax. The 29 normalized rows retained the [dev28
digest](#dev28-arm64-equivalence); those rows alone do not measure the new
syntax field. The wheel test separately asserts its value.

The Mac audit suite passed 167/167. T167 checks comments, strings, calls
inside an unused function, Unicode column offsets, CRLF, invalid syntax,
the source size cap and HTML output. T38 rejects malformed worker context.
The evidence suite passed 28 checks and skipped one Linux-only libseccomp
check. Release and setup suites passed 29 and 19 tests respectively; the
installed wheel passed all 33 pack-related tests. The offline exercise
verified 227 archive entries, installed the environment, ran both command
names and the synthetic template checks, then removed the test installation.
These are Mac results, not a Linux qualification or a network trace.

### Dev29 Linux ARM64 comparison

The Debian 13 ARM64 container passed 167 audit and 29 evidence tests.
The installed dev29 wheel passed 33 pack-related tests and the separate
source-marker assertion. All 29 normalized rows matched the Mac results.
The offline run verified 226 archive entries. The Linux observer saw both
grandchild controls and no covered egress attempts during setup. These
results do not cover native x86-64 or Windows.

## Dev32 registry and lock controls

The host adapter selects the state directory for scans and signature
management. Only scans and administrative setup can initialize a registry.
Signature commands require an existing wheel registry and open it in
SQLite read-write mode without creation. They refuse legacy Mac state.

On macOS 27.3 and Debian 13 ARM64 (local container), the 168-test audit
run passed on each host. A separate `test_signature_registry_must_exist`
control opened a real disposable database and rejected a missing one
without recreating it. The two `test_private_lock_identity` controls
in test_audit.py and test_setup.py accepted an ordinary private lock,
refused a competing request, hard link, symlink, public permissions and
replacement during acquisition, then reacquired the original file.
These are acquisition checks, not protection against a malicious account
owner changing files later.

Installed [dev32](licensing.md#dev32-packaging) wheels passed packs_cli.py
on both hosts. A missing registry stayed missing, a second hard link to
the audit lock stopped both signature listing and the legacy history
command with exit 40, and listing succeeded after removing the alias.
The 29 normalized wheel_cli.py rows matched across both hosts (SHA-256
`79b344e62553f970f463446817053965e231ec550bacfe433d1303bc0831a0f8`).
This does not qualify Windows filesystems or process isolation.

## Dev33 adapter verification

Source `4378231` · macOS 27.3 ARM64 (CPython 3.12.8) and local Debian 13
ARM64 container (CPython 3.12.13), 22 December 2026. B02 concerns where
the platform decisions live. It does not qualify another operating system.

| Boundary | Implementation and checks |
|---|---|
| Discovery and evidence | `host.runtime_locations` supplies runtime roots and settings. `host.runtime_logs` supplies runtime log candidates. Package membership and incident attribution stay in discovery and incidents. See T83, T88, T152–154 and the host location controls. |
| Files and state | `host` owns permission checks, mount boundaries, identities, no-follow opens and directory-relative pack reads. QUICK compares the full descriptor identity before sampling. The standalone worker uses `WorkerInput` without any extra import path or sandbox grant. See T147, T169, test_host_filesystem_controls and test_signature_pack.py. |
| Resources and isolation | `isolation.command` chooses confinement. `host.supervised_output` bounds scanner runs, including the doctor import probe. The YARA child returns its native peak; `host.peak_kib` normalizes units and rejects unknown providers. See test_worker_peak_units, closed-pipe, timeout and group ownership controls in test_evidence.py. |

Both hosts passed 171/171 audit tests. The evidence suite passed 31/31
on Linux and 30/30 applicable on Mac (Linux libseccomp vocabulary skipped).
Windows path controls use simulated inputs only. The worker has no Windows
file provider; native handle, ACL and sandbox enforcement are unverified.

**Header-count regression (T168).** Before the fix a synthetic header
starting at offset 4,194,176 appeared twice: the scanner inspected all
128 bytes before the 4 MiB boundary, then carried them into the next read.
Carrying 127 bytes retained every incomplete window. The fixture now
reports exactly four candidate offsets, including one split header, with
unchanged byte count and SHA-256. These markers are not malware samples.

The installed [dev33 wheels](licensing.md#dev33-packaging) passed the 33
signature tests and packs_cli.py on each host. The 29 normalized
wheel_cli.py cases matched across hosts and retained the dev32 digest
above. Both offline rehearsals passed two doctor runs, template change
detection, QUICK and removal. The Linux observer saw both controls and
no covered egress attempt. Mac child network attempts remain unmeasured.

## Dev34 startup and setup

The pinned Mac YARA wheel targets macOS 15 or newer. Before dev34,
the installer checked that minimum but a direct CLI launch did not.
The runtime also accepted an incomplete glibc version when the major
number alone exceeded 2. Setup and the CLI now reject unsupported or
malformed versions before taking the audit lock. Existing scanner and
dependency requirements still apply.

The [host tests](../tests/test_evidence.py) allow simulated macOS 15.0,
27.3.1 and glibc 2.28. They check that unsupported cases stop before
locking state, opening SQLite or probing scanners. In a separate dev34
wheel test, overriding Python’s macOS version with 14.7, an empty string
or 15.invalid caused Doctor, Inventory, Quick and signature listing to
return 40 in all 12 combinations. The disposable home stayed empty.
These are boundary tests, not runs on macOS 14 or 15.

On Apple Silicon, macOS 27.3, the source suite passed 171/171 with
CPython 3.12.8. The evidence suite passed 31 applicable tests with
the Linux seccomp resolver skipped. Setup passed 21/21 and release
controls 34/34. With CPython 3.12.16, the wheel passed 33 signature
tests and the CLI exercise. A managed dev33 to dev34 upgrade in a
temporary home preserved history. Interrupted staging, failed activation,
repair and removal passed. No existing deployment was upgraded.

The same [dev34 source](https://github.com/RobLe3/mavris/commit/23faa25)
passed 171/171 shared tests and 32/32 evidence tests in the Debian 13
ARM64 container with CPython 3.12.13. The installed Linux wheel passed
33 signature tests. All 29 normalized CLI records compared byte for byte
with the Apple Silicon records and retained the [dev28 digest](#dev28-arm64-equivalence).
These results cover the two ARM64 environments only. See the [build
fingerprints](licensing.md#dev34-packaging) and [first-use observation](experimental-setup.md#dev34-first-use-and-upgrade).

## Dev35 native scanner checks

[Source 4fa1a09](https://github.com/RobLe3/mavris/commit/4fa1a09)
checks the YARA extension and bundled libcrypto before starting a scanner
or reusing an approval. Two builds can share a version number and wheel
name. A mismatch now stops the affected worker even if package metadata
still looks correct. This check covers the selected files at startup,
not subsequent loader behavior, the whole environment or patch status.

| Local ARM64 environment | Shared tests | Evidence tests | Installed signature tests |
|---|---:|---:|---:|
| macOS 27.3, CPython 3.12.8 (wheel: 3.12.16) | 172/172 | 32/32 applicable; Linux seccomp resolver skipped | 33/33 |
| Debian 13 container, CPython 3.12.13 | 172/172 | 33/33 | 33/33 |

The [offline installer test](../tests/offline_cli.py) replaced the two
native files one at a time with inert files of equal size in disposable
installations. Both platforms rejected both substitutions with doctor
exit 40, and passed again after each restoration. The [audit regression](../tests/test_audit.py)
simulated a mismatch after a trusted fixture passed. The next assessment
was INCOMPLETE with no worker call or cached approval. The restored
fixture passed again.

The [wheel exercise](../tests/wheel_cli.py) produced 29 byte-identical
normalized records across the two platforms, matching the
[dev28 digest](#dev28-arm64-equivalence). The separate template example
went from PASS to BLOCK after a change, both targeted and full. Without
the reference, the same suspicious wording led to REVIEW. These are
synthetic controls, not findings about installed models.

Mac setup tests passed 21/21 and release controls 38/38, including a
cross-check of the runtime digests against both locked wheel inventories.
The Linux observer detected the grandchild control and no covered
installation network attempts. That observation does not extend to
macOS. See [build checksums](licensing.md#dev35-packaging). These tests
do not qualify other architectures or native Windows.

## Dev36 state selection and upgrade

The [Mac registry check](experimental-setup.md#dev36-mac-state-selection)
uses disposable homes. It neither migrates nor qualifies a change to an
existing legacy installation. On macOS 27.3 ARM64 with CPython 3.12.8,
172/172 shared tests, 32/32 applicable evidence tests (Linux resolver
skipped), 33/33 setup tests and 46/46 release tests passed.

The [dev36 wheel](licensing.md#dev36-packaging) passed 33/33 signature
tests on each of macOS ARM64 (CPython 3.12.16) and Debian 13 ARM64
(container, CPython 3.12.13). The 29 normalized CLI records matched byte
for byte across these two targets, retaining the [earlier comparison
digest](#dev28-arm64-equivalence). Both managed upgrades from dev35
preserved history through failed activation, interrupted staging, repair
and default uninstall. Linux continued to reject a changed data root.
These are targeted Linux checks, not a repeat of the entire dev35 suite.

On Mac, offline installation from the checkout took 21.92 seconds in
one fresh home with local wheels. Both commands produced identical doctor
output from outside the checkout. Uninstall left one registry. The Mac
archive passed the nested network controls and offline repair after a
missing native library. Those controls test enforcement, not a complete
trace of connection attempts.

The Linux ARM64 archive passed the offline removal test, including reset,
history retention on reinstall, refusal checks and explicit removal of
synthetic history. The loopback control connected before filtering and
was terminated after filtering. Neither archive is approved for release.

## Dev37 Quick windows

**Use Full before first use.** For rc15, [check the additional metadata limitation](#dev38-metadata-inspection). The previous Quick scan could miss an instruction or
script marker even when it read every byte of a small file. It searched
the leading and trailing windows separately. The rc15 source also has
that limitation. The preview fix does not update an existing installation.

Dev37 checks a single continuous region when the whole file fits in
the read budget. A larger file still has two separate windows. Quick
also applies its text patterns to the sampled portion of a plausible
Safetensors JSON header. It does not interpret tensor bytes as text,
decode JSON escapes or establish template precedence. It still returns
INCOMPLETE, not an approval.

[Regression tests 173–174](../tests/test_audit.py) ran on macOS and
Debian 13 ARM64. On Mac, the previous source missed the three adjacent-window
examples and all three header examples. Dev37 reported the expected
file offsets without increasing the byte budget.

| Inert test | Expected result | Mac | Linux |
|---|---|---:|---:|
| Split GGUF instruction, template instruction and script marker | NOW | 3/3 | 3/3 |
| Same markers interrupted by a one-byte sampling gap | No corresponding lead | 3/3 | 3/3 |
| Safetensors header marker at offsets 35, 65,535 and 140,035 | Exact instruction offset | 3/3 | 3/3 |
| Same text in declared tensor data | No instruction lead | 2/2 | 2/2 |

These are fixture counts, not a population detection rate. The budget
remains 128 KiB per weight file and 576 KiB per text sidecar. A marker
in the unsampled middle can still go undetected.

**First-scan comparison, 22 December 2026.** On macOS 27.3 ARM64 with
CPython 3.12.16, we used the 65,500-space header case from T174 as
`model.safetensors`. The inert phrase starts at byte 65,535. Each fresh
home received one `mavris --quick --model FILE` invocation, timed from
process launch through exit, including report generation. After one
warm-up per build, the two installed wheels alternated first position,
starting with dev37. Each read all 65,625 fixture bytes, returned 30,
created JSON and HTML and left the input unchanged.

| Version | First-scan times in ms | Median | Result |
|---|---|---:|---|
| dev36 | 106.33, 102.24, 102.49, 102.88, 106.39, 106.44 | 104.6 ms | BEFORE_USE, no lead, 6/6 |
| dev37 | 106.78, 103.73, 106.00, 105.45, 107.21, 105.03 | 105.7 ms | NOW, TPL-103 at 65,535, 6/6 |

The ranges overlap. The result shows a detection change on one fixture,
not a general speed estimate. Peak memory, storage type and total process
I/O were not measured.

The Mac shared suite passed 174/174, with 32 applicable evidence tests
passing and the Linux resolver test skipped. Setup passed 34/34 and
release checks 49/49. The Debian 13 ARM64 container ran the nine Quick
tests, not the entire shared suite. Both installed wheels passed 33
signature tests each and produced identical results on all 29 normalized
CLI cases. Both upgrades from dev36 preserved history through repair and
default uninstall. The [offline builds](licensing.md#dev37-packaging)
passed Mac provisioning and Linux removal checks. No deployed registry
or model collection was used.

## Dev38 metadata inspection

**22 December 2026 · Implementation defect.** Full returned PASS on a
synthetic Safetensors file with an inert instruction under four metadata
keys: `vocab`, `merges`, `tokenizer.ggml.tokens` and `tokenizer.ggml.merges`.
The reference digest matched exactly. Quick flagged the text on dev37
(8ed880d), but Full excluded fields by name before inspecting their values.
In a second package Full missed both a nested custom loader and a template.
An isolated copy of rc15 (5754e7d) reproduced both Full failures with its
original locks. This test did not use the installed registry or real models.

**What to recheck.** If an earlier PASS matters for a package containing
those fields, review it again with dev38 or a later corrected build in a
separate test account. Use the same independently trusted references.
Run `mavris --full --model "/path/to/package"` on that package, not the
whole workstation. Quick alone cannot clear it. Do not copy the development
build over an existing rc15 installation.

[Tests T175 and T176](../tests/test_audit.py) check all four metadata paths,
nested code and template findings, and a negative control containing the
same words in actual tokenizer data. Dev38 checks the location and shape
of token tables. It reports REVIEW for the marked file, not confirmed
malware or execution. This does not detect every instruction encoded as
tokens. The [A16 recheck](../results/STATUS.md#dev38-mac-candidate-recheck)
covers the corrected candidate. A18 remains open. The earlier records
still describe the versions that produced them.

The dev38 wheel also passed 176/176 shared cases with `--installed` on
Debian 13 ARM64 (CPython 3.12.13). The offline container had no checkout
of `app/` or `signatures/`. The installed control suite verified a readable
selected input, denied sibling reads, input modification, extra file
writes, socket creation and fork. Local IPv4 and IPv6 TCP and UDP delivery
worked outside the scanner restrictions before and after the denial
checks. This is not a test of another Linux distribution or architecture.

The shared suite passed 176/176 on Apple Silicon and 176/176 in a
Debian 13 ARM64 container with networking disabled. Mac setup passed
34/34, release controls 49/49 and evidence controls 32/33 with the Linux
resolver test skipped. After the README warning changed wheel metadata,
only METADATA and RECORD differed between the two wheel builds.
The [final builds](licensing.md#dev38-packaging) passed 33 signature tests
per platform and all 30 normalized [CLI comparisons](../tests/wheel_cli.py)
matched byte for byte, including REVIEW with a matching reference digest
and the exact metadata path. SHA-256 of the ordered `equivalence` lines:
`b76cb6a54a8b2dca8792c0b0dfdffd7aa6be1df9e1a703a39b09e56aa90ddf10`.

Offline installation, staged upgrade from dev37, repair and default
uninstall preserved test history on both targets. A separate Mac offline
source installation in a fresh temporary home took 23.83 seconds; both
commands returned identical doctor output and shared one registry.
This single trial used cached wheels, not a first-time network download.

## Dev39 loader discovery

**22 December 2026 · Implementation defect.** A model repository can ship
a configuration and Python code without weights. A scan that misses the
folder never gets to inspect that code. Earlier discovery recognized four
literal loader keys but stopped at the first MiB. The restricted worker
understood escaped JSON keys, but discovery could leave it nothing to read.

If you used an earlier preview on such a repository, check the directory
again with dev39 in a separate account:

    mavris --model "/path/to/downloaded/folder"

Discovery recognizes mixed literal and Unicode-escaped spellings of
`auto_map`, `model_file`, `custom_pipelines` and `_auto_class`. The selection
step reads at most 1 MiB in Quick or the configured sidecar budget otherwise,
plus a byte to detect truncation. An oversized configuration stays in scope.
Only the restricted worker interprets a selected model configuration.
A candidate is not a confirmed loader. Large unrelated configurations
may now appear as unresolved; unsupported layouts may still be missed.

[Tests T177–179](../tests/test_audit.py) cover all four escaped names,
a late key, Quick selection and a worker limit. On macOS, the installed
dev38 and dev39 wheels saw the same four inert directories:

| Configuration with inert Python sidecar | dev38 | dev39 |
|---|---|---|
| Literal loader key | INCOMPLETE | INCOMPLETE |
| Partly escaped loader key | Not discovered | INCOMPLETE |
| Loader after one MiB of whitespace | Not discovered | INCOMPLETE |
| Ordinary setting, no loader | Not discovered | Not discovered |

Each selected package produced both the custom-loader and source findings.
Both runs returned 30. Checking only the exit code would have hidden the
two omissions. Inventory also selected one versus three packages and
returned administrative success in both runs. No model code was executed.

**First Quick screen.** On macOS 27.3 ARM64 with CPython 3.12.16,
each installed wheel ran `mavris --quick --model DIRECTORY` six times
against the same 1,048,794-byte fixture tree. Separate temporary homes,
one doctor per version, alternating first runner, dev38 first in pair one.
Both returned 30 every time and gave the ordinary setting no finding
because that directory was excluded. The initial timing pass gave medians
of 117.5 and 142.3 ms. A second pass also recorded sample sizes:

| Wheel | Quick sample bytes per run | Elapsed ms in order | Median | Packages prioritized NOW |
|---|---:|---|---:|---|
| dev38 | 54 | 131.1, 119.3, 122.1, 123.0, 121.1, 121.3 | 121.7 ms | 1 of 3 |
| dev39 | 589,944 | 152.7, 145.2, 145.4, 145.6, 146.3, 144.1 | 145.5 ms | 3 of 3 |

The extra 23.8 ms in the second comparison accompanied greater coverage.
The same input does not mean the scanners did the same work. Sample
counts exclude discovery reads. These timings include CLI startup and
reporting, not installation. Storage type, peak memory and total process
I/O were not measured. This small control does not measure general recall.

### Dev40 shard index checks

If your package includes a shard index such as
`model.safetensors.index.json`, use dev40 or later and run
`mavris --full --model "/path/to/package"` on the folder. Scanning one
weight file alone may omit the index or other shards. Keep the old
report for comparison. There is no need to rescan unrelated models.

The following results come from the same five inert packages on Apple
Silicon. Each version ran from its installed wheel with matching test
references. The clean control matters: the new check should not flag
ordinary size metadata or treat an annotation as runtime configuration.

| Index contents | dev39 Full | dev40 Full |
|---|---|---|
| Valid map and ordinary metadata | PASS | PASS |
| Metadata requests credential disclosure | PASS despite Quick warning | REVIEW, TPL-001 |
| Missing shard before a tensor mismatch | INCOMPLETE only | BLOCK and incomplete coverage |
| Same entries in reverse order | BLOCK only | BLOCK and incomplete coverage |
| Invalid relative path and suspicious note | BLOCK with a gap, note missed | BLOCK with a gap and TPL-001 |

Full checks string values outside the tensor map for instruction patterns.
It does not interpret those annotations as an effective chat template,
architecture or quantization setting. A match does not show that a runtime
read or acted on it. For valid maps, MAVRIS now checks every reference,
reports each kind of coverage gap once and gives one reproducible example
of a tensor mismatch. A BLOCK takes precedence (exit 20) without erasing
coverage gaps. See [regressions 180–182](../tests/test_audit.py).

## Linux x86-64 candidate recheck

22 December 2026 · dev40, d904a33 · review host macOS ARM64, CPython
3.12.8, pip 24.3.1. **Not a native installation.** The offline
[wheel selection rehearsal](#portable-wheel-layout-and-offline-selection)
selected the expected 90 files for Linux x86-64: the current checkout
wheel plus 89 dependencies. All 89 cached dependency digests matched
the [lock](../requirements/cp312-linux-x86_64.lock), and their versions,
filenames and tags matched the candidate inventory and target profile.
65 files came from the shared cache and 24 from the x86-64 cache.

All 162 native member digests matched the dev40 candidate inventory.
160 were ELF files; two were static archives containing nine object
files. The ELF headers identified little-endian 64-bit x86 objects.
This checks architecture, not runtime linkage. In particular, the
yara-python 4.5.4 wheel contains both of these files:

| Candidate member | Bytes | SHA-256 |
|---|---:|---|
| yara.cpython-312-x86_64-linux-gnu.so | 2570385 | b2bd1fa69b19aea3d80dea6e235eb1a767a060d27f3007839096df74a0e73ee4 |
| yara_python.libs/libcrypto-0ec7d250.so.1.1 | 3481265 | 9e60dabfe281b78e463d0f6a0811320a0f9dcc16db927567b9fc54fa14cd4c76 |

The [native advisory review](licensing.md#openssl-advisory-comparison)
still applies. Neither member is authorized for production by this check.
Run the native lock rehearsal with `--native` on a non-root x86-64
host, then verify the installed files and combined confinement before
crediting any Full result.

`python3.12 -IB tests/test_evidence.py -v` on the Mac: 33 passed, one
Linux-only libseccomp test skipped. The new synthetic test distinguishes
a missing x86-64 lock from a substituted ARM64 lock, modified bytes,
version drift and a wrong native scanner. It does not enable the target.

### Reproduce the Linux host checks

Use a non-root account on a fresh native x86-64 Linux host with CPython
3.12. Run from a reviewed checkout, before downloading scanner wheels.
Use a new empty directory outside the checkout for the venv:

```sh
work=$(mktemp -d)
python3.12 -I -m venv --without-pip "$work/probe"
"$work/probe/bin/python" -IB tests/controls.py --linux-host x86_64 --loopback
```

Record the revision, exit status and output. The check rejects an unexpected
host and uses synthetic markers only. It reports the Landlock ABI visible to
the process, tests the installer prerequisites and checks the actual worker
policy. TCP and UDP delivery must work outside confinement before and after
the denied attempts. A failed positive control is not evidence of isolation.
If the ABI query returns ENOSYS, inspect the hosting environment rather than
assuming the kernel lacks Landlock. Do not disable sandboxing.

Repeat with the installed venv interpreter and `--installed` after provisioning.
For an ARM64 reference host use `--linux-host aarch64`. The architecture
check is a guard against accidentally testing the wrong system, not proof
of native execution: record the host and virtualization setup independently.
Passing these checks does not authorize an unapproved runtime profile.

### Rehearse native dependency installation

Run this from the locked packaging review environment, not the empty host
probe. Supply the checkout wheel directory and the local wheel caches
described in [wheel selection](#portable-wheel-layout-and-offline-selection).
Use a disposable non-root account. No network downloads are needed.

    python3.12 -IB tests/lock_selection.py --native --provision \
        DIST RUNTIME_WHEELS BUILD_WHEELS TARGET_WHEELS

On Linux this first requires the host and loopback checks above, then
enables the existing test-only inherited egress filter. The command
resolves the full scanner extras with pip, installs only the locked
runtime dependencies into a temporary venv, runs pip check and compares
installed versions, native files and notices with the staged wheels.
It also compares both YARA member hashes with the release inventory pins.
The temporary environment is removed on exit. This does not load YARA,
run a scanner, install MAVRIS or enable an unapproved host.

22 December 2026 · Mac ARM64 control, CPython 3.12.8 and pip 24.3.1:
89 runtime distributions, 159 native members and 133 notices matched.
The standard checkout profile differs from the public Mac preview.
Selection matched 90 runtime files including MAVRIS and eight build
files. The Linux x86-64 provisioning result is still outstanding.
