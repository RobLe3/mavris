# MAVRIS changelog

These are engineering builds, not signed public releases.
[Qualification status](docs/qualification/definition-of-done.md) is tracked
separately from features. Earlier reports retain their original identities.

## Apple Silicon managed preview 1 · 22 December 2026

[Install the unsigned prerelease](README.md#install) with CPython 3.12 and
internet access. The archive includes MAVRIS and a local YARA build without
the optional hash module or PE Authenticode parser. Setup verifies 88 more
wheels and runs Doctor. No model scan starts during installation. This
preview does not migrate legacy source installations.

## 1.1.0.dev40 · source preview

- Inspect shard index annotations for operational instructions without
  treating them as runtime configuration. Earlier Full scans could miss
  an instruction that Quick flagged.
- Preserve both a confirmed tensor mismatch and a missing-shard warning
  regardless of index entry order. Recheck affected packages with Full.

## 1.1.0.dev39 · source preview

- Keep weightless packages visible when custom-loader keys use JSON
  escapes or occur after the first MiB. A partial read is not proof
  that the configuration contains no loader reference.

## 1.1.0.dev38 · source preview

- Fix a false PASS when Safetensors metadata used token field names.
  Report the full metadata path and inspect nested configuration for
  instructions and custom loaders. Keep ordinary token tables out of
  instruction analysis.

## 1.1.0.dev37 · source preview

- Detect Quick leads across adjacent windows. Never treat a gap as contiguous.
- Look for instruction markers in sampled Safetensors header text, excluding
  declared tensor data. Keep Quick separate from full approval.

## 1.1.0.dev36 · source preview

- Keep managed Mac installations on their enrolled registry. Stop an
  unmanaged wheel if an XDG override would redirect macOS state.
- Check local dependency hashes during setup dry runs. Report missing
  offline inputs before building. Retain native reference notices.

## 1.1.0.dev35 · source preview

- Verify the YARA extension and bundled libcrypto by SHA-256, including
  before incremental reuse. Refuse mismatches even at the expected version.
- Keep existing runtime pins. This detects drift, not unpatched libraries.

## 1.1.0.dev34 · source preview

- Apply the installer’s macOS 15 minimum at startup. Reject missing or
  malformed macOS and glibc versions before opening audit state.
- Keep the existing dependency locks and registry format.

## 1.1.0.dev33 · source preview

- Count embedded header candidates once across read boundaries. Keep
  the total and the first ten locations in full scan results.
- Supervise the doctor import check with scanner resource limits. Isolate
  worker file access, pack directory reads and peak memory units from
  detection logic.

## 1.1.0.dev32 · source preview

- Verify that setup, scans and signature management hold a private lock
  on the expected file. Reject links and replacements during acquisition.
- Resolve signature management paths through the host adapter. Require
  an existing registry even if it disappears just before SQLite opens it.

## 1.1.0.dev31 · source preview

- Clarify the limits of sandboxing, hash verification and numerical
  findings beside the podcast. No change to scan policy or dependencies.

## 1.1.0.dev30 · source preview

- Listen to the MAVRIS podcast from the README. The linked graphic
  respects reduced-motion settings and works without animation.

## 1.1.0.dev29 · source preview

- Separate dynamic imports, dynamic evaluation and process API markers.
  Show line numbers and distinguish Python call syntax from textual
  matches without suppressing findings or inferring execution.

## 1.1.0.dev28 · source preview

- Report duplicate local template names as a package problem rather than
  an unavailable upstream reference. Skip the unnecessary template request.
  Duplicate names in an upstream response remain a reference problem.

## 1.1.0.dev27 · source preview

- Compare named chat templates with the upstream assignment, not just
  the collection of text hashes. Report duplicate template names as
  incomplete and retain unresolved runtime precedence.

## 1.1.0.dev26 · source preview

- On Linux, skip pip and uv fixtures in relocated XDG caches during broad
  discovery. Explicit model paths still work.

## 1.1.0.dev25 · source preview

- Use `mavris` in setup examples. Remove the redundant checkout-root link.
  The installed compatibility command and existing audit records are unchanged.
- Refresh the architecture notes with tested capabilities and current limits.

## 1.1.0.dev24 · source preview

- Fix scanner startup on Apple Silicon with framework builds of CPython.
  Allow the exact Python runtime file, not its surrounding directory.
  The installation still stops if any required isolation control fails.

## 1.1.0.dev23 · source preview

- Link to a worked example of unchanged weights and a changed template.
- Bind OpenSSL notices to four reviewed cryptography extensions. Reject
  exported notices that differ from their named application wheel members.

## 1.1.0.dev22 · source preview

- Show verified wheel counts during setup. Read scan priorities and next steps
  in Terminal and HTML without parsing raw counters. JSON retains the details.

## 1.1.0.dev21 · source preview

- Show the first scoped scan and explain exit 30 after successful setup.
- Document private vulnerability reporting and separate source access from binary releases.

## 1.1.0.dev20 · experimental

- Stop same-group helpers on a supervised output timeout, including when
  the original process has exited but its output pipe remains open.
  Keep process group cleanup separate from assessment and scanner isolation.

## 1.1.0.dev19 · experimental

- Explain when to scan a model, how package checks complement conventional
  malware detection, and how to contribute signatures, benchmarks and feedback.
- Verify older release records before uninstalling. Scanner behavior is unchanged.

## 1.1.0.dev18 · experimental

- Start with one model, then expand the README for CLI, trust, incident
  and setup details. Include a reduced-motion workflow diagram in source
  and offline archives. Scanner versions and decision rules are unchanged.
- Verify guide assets and the packaged CLI reference during release tests.

## 1.1.0.dev17 · experimental

- Apply Apache-2.0 to original code. Include the license in the source,
  wheel and offline setup archives. Third-party terms are unchanged.
- Update active revision references after replacing personal Git email
  metadata. Historical reports and model state are unchanged.

## 1.1.0.dev16 · experimental

- Managed wheel installs now check the state directory and database file
  identity at startup. A changed home, alternate data directory or missing
  registry cannot silently start a separate history.
- Upgrade and repair reject a substituted database. Existing installations
  need their original state and private binding files. No data migration.

## 1.1.0.dev15 · experimental

- Separate model, code and sidecar reference evidence. Show numerical
  scope and previous finding IDs without attributing old observations
  to a new targeted scan.
- Record conflicting online LFS digests. A local reference match no longer
  counts as verified when the configured online comparison disagrees.
- Bind cache reuse to the parsed settings and the exact configuration
  bytes read at startup, rather than reopening the file after discovery.

## 1.1.0.dev14 · experimental

- Added Windows application directory candidates and a discovery filter
  for drive type, reparse points and unavailable files. Tests use simulated
  attribute data. Native Windows scans remain disabled.
- The private release review now checks Mac ARM64 deployment targets
  and Windows Python DLL and bundled symbol declarations.

## 1.1.0.dev13 · experimental

- Ignore commented OpenCode paths. Decode JSON escapes and reject duplicate
  settings keys rather than silently expanding the discovery scope.
- Resolve LM Studio inventory matches from the same bounded index snapshot
  used for discovery. An unreadable or malformed snapshot now records a
  discovery gap. Missing optional settings do not count as errors.

## 1.1.0.dev12 · experimental

Terminal, JSON and HTML explain which sibling modules configuration maps,
which have one-hop relative import markers, and which remain unlinked.
Reports separate process markers, reference matches, package gaps and
execution evidence. These annotations do not change security decisions.

## 1.1.0.dev11 · experimental

Added offline signed-pack administration for fresh wheel installations.
[Operator instructions](signatures/README.md#offline-management) cover
key pinning, staging, review, activation, withdrawal and reassessment.

## 1.1.0.dev10 · experimental

--new can retain previous evidence when a changed signed JSON pack does
not match and all relevant fields are available. An isolated YARA update
can refresh only the applicable sidecars. Reports distinguish historical
comparisons from newly checked bytes. The offline full-report checker now
also reconciles signed scopes, member extents and gaps. No trust defaults,
dependencies or deployment changed.

## 1.1.0.dev9 · experimental

Audits now check active, reviewed signed content in disposable registries.
Reports preserve separate legacy and signed observations, scoped receipts
and unavailable coverage. Restricted YARA matches are REVIEW only. Cache
invalidation is per affected package, not yet per security property.
No production key, indicator, automatic update or deployment was added.

## 1.1.0.dev8 · experimental

The wheel now includes offline signed JSON verification and the private
registry, historical comparison and restricted YARA review modules.
The scanner extra declares the two already locked verification libraries.
No candidate content, trust key or new detector is enabled in audits.
See [review controls](signatures/README.md#installed-review-controls).

## 1.1.0.dev7 · experimental

Discovery checks a bounded Darwin ARM64 mount table and rejects unknown
external volumes, nonlocal descendants and indirect snapshot links.
The offline build keeps the mode binding introduced in the dev6 installer
refresh. Existing rules, dependencies and registry schema are unchanged.

## 1.1.0.dev6 · experimental

Blank scan paths, repeated model selectors, abbreviated options and
conflicting modes now stop before discovery. Use absolute configured
roots. Both private ARM64 installers include the CLI guide and security
policy. The installed rc15 baseline and existing audit records are unchanged.

## 1.1.0.dev5 · experimental

* Check the open descriptor and pathname against the dispatch snapshot at
  worker entry and exit. Reject changed or unavailable identities.
* Require positive and restricted controls for opening an existing input
  for update and changing its permissions. Linux workers now also deny
  fchmodat2. Setup rejects Linux libseccomp builds missing that syscall
  definition. No scanner pin, registry schema or active indicator changes.

## 1.1.0.dev4 · experimental

* Retain likely custom-loader packages without weights and include adjacent
  archives, generic binary sidecars and selected extensionless executable
  candidates in package inspection. Unknown formats remain incomplete.
  These are discovery changes, not new malware verdicts. No intelligence
  candidate is bundled or activated. No schema or dependency changes.

## 1.1.0.dev3 · experimental

* Moved inventory commands, volume checks, common reads and worker supervision
  into the host adapter. Enforce timeout and memory sampling after pipe EOF.
  No additional OS is qualified. Scanner pins and the registry schema are unchanged.

## 1.1.0.dev2 · experimental

* Installed-wheel doctor checks the 25 expected MAVRIS package files against
  local RECORD hashes, rejects extra package files outside the bytecode cache,
  checks SQLite with quick_check and describes the scope of format support.
  This detects drift. It does not authenticate a compromised installation.
* Wheel installations reject shared or linked configuration, lock and registry
  files, including SQLite sidecars, before opening application state. Review the
  ownership and origin of any flagged files rather than weakening checks.
* No schema migration, new configuration key, scanner version change or newly
  qualified operating system. The Mac rc15 source deployment is not upgraded.
  See [private setup](docs/experimental-setup.md) for the disposable test path.

## 1.1.0.dev1 · experimental

* Added Python packaging, a staged per-user installer, pinned offline wheel
  installation and tests on macOS ARM64 and a Debian ARM64 container.
  The Linux adaptation uses Landlock and seccomp. Windows and Intel targets
  remain unqualified. The installer checks the macOS 15 minimum of the pinned
  YARA binding, Python components and Linux prerequisites before staging.
* Added targeted sidecar assessment without implicitly refreshing weight
  assurances. See [platform evidence](docs/platform-support.md) and the
  [bounded scanner comparison](results/comparison-dev1.md).
* Expanded license notices and generated private component inventories.
  [Native linkage, license and redistribution review](docs/licensing.md)
  remains open. Development wheels changed during this iteration; use exact
  approved digests, not version strings alone.

## 1.0.0-rc15 · scoped macOS baseline

* Qualified the source deployment on macOS ARM64, retaining the historical
  registry, evidence, finding IDs and legacy command. See the
  [baseline review](results/COVERAGE.md#a18--macos-engineering-qualification-13-december-2026).
  This did not approve every model or qualify portable packages.
