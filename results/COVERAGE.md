# Release evidence and remaining work

Use this alongside STATUS.md and the executable tests, not as an approval list.
The original requirements remain the acceptance criteria. Scope gaps below are
not waived merely because the implementation calls them incomplete.

| Requirement area | Evidence to date | Not established |
| --- | --- | --- |
| Local installation and invocation | Isolated Python, pinned wheels, launcher, doctor and arbitrary-directory invocation. | No independent software supply chain certification. |
| Discovery and grouping | Inventory, LM Studio aliases, HF snapshots, Ollama blob relations, explicit roots, bounded links, shard checks. | Not a machine-wide census; unrelated artifacts can appear. Runtime overrides outside observed inputs and unconfigured storage remain unknown. |
| GGUF | Radar and ModelAudit, layout checks, ten quantized decoders, sampled and full numerical records. | Other quantization families, complete distribution baselines, hidden backdoors. |
| MLX / Safetensors | Official parser and independent spans, mixed-bit overrides, nested path validation, same-shard affine triplet sampling. | Architecture-specific consistency, unsupported packing, cross-shard factors, discrepancies between parsers. |
| Source and instructions | Static AST, imperative patterns, source and custom loading review, template digests, bounded YARA and full streaming binary signatures. | Complete runtime template selection and rarely activated, encoded or split instructions. |
| Other formats | Bounded NPY and streamed NPZ float checks, file-backed ONNX inspection, selected static serialization scanners. | No full compressed signature coverage, ONNX numerical analysis or whole-buffer ONNX detectors. Scanner failure remains visible. |
| Provenance | Offline reference comparison, manifest relationships, explicit immutable online lookup with mock controls, upstream text comparison. | No online claim for installed artifacts. File identity is not provenance of training or quantization. |
| Indicators | Pinned seed and Radar YARA data, local SHA-256-approved updates with rollback protection, scoped identity, digest and declared runtime matches. | The quality of future supplements and the completeness of runtime declarations are not established. |
| Incidents | Scoped native log leads and per-finding trace linkage with denial, session, source and ordering controls. | No historical investigation on this workstation. Some native stores need explicit exports. Authorization, causality and past permissions remain unresolved. |
| Security, resource limits and evidence | Lock, interrupted run reuse, sandbox controls, SQLite history, terminal/JSON/HTML reports, metadata-only reuse marked. | A child process is not a complete isolation boundary. See A18 below for tested controls and residual limits. |
| Thorough versus quick | Separate modes, escalation, cache invalidation and blind-spot tests. | No rapid scan can establish full integrity. |
| Final acceptance | All original scenarios executed; rc7 full reassessment and evidence reconciliation completed. | See A18 below. Later source changes require separate verification. |

The initial full run used an earlier release. Read corrections and later targeted
rechecks in chronological order. A clean retest of one format cannot be applied
retroactively to the entire inventory.

## Gap classification and corrections · rc9

The rc7 registry and reports were not rewritten. Mapping all 260 coverage findings
and 421 missing-reference findings by reason gives the following initial triage.
Groups overlap; these are not counts of defective models. One symptom can
require further attribution, as the corrections below illustrate.

| Class | Findings | Groups | Interpretation |
| --- | ---: | ---: | --- |
| IMPLEMENTATION_DEFECT | 3 | 3 | The generic ZIP check stopped before pickle inspection. Corrected below. |
| UPSTREAM_SCANNER_LIMITATION | 115 | 75 | ModelAudit and Radar checks that could not conclude under the approved static policy. |
| UNSUPPORTED_FORMAT | 116 | 109 | Non-weight files, unrecognized representations or unsupported numerical checks. Not all unknown blobs were actually unknown formats. |
| EXTERNAL_PROVENANCE_DEPENDENCY | 421 | 148 | No independent digest. Local hashes are not substituted for a reference. |
| INCOMPLETE_MODEL_PACKAGE | 16 | 10 | Six truncated downloads, their six unfinished markers and four missing index targets. |
| ENVIRONMENT_LIMITATION | 3 | 2 | One unavailable artifact (two findings) and one archive above the expansion budget. |
| INTRINSIC_DETECTION_LIMITATION | 7 | 7 | Initially unresolved runtime choices. Two were actually duplicate content, four included unrelated layers, and one had named alternatives. |

**Attribution refinements.** The 57 groups with inconclusive ModelAudit results
break down as follows. No scanner success has been inferred from another check.

* 40 ONNX: upstream limitation under the file-backed policy. ModelAudit 0.3.0
  omits whole-buffer detectors and full schema validation on that route.
  Test 100 and a targeted ONNX recheck confirmed file-backed operation.
* 14 Safetensors: ModelAudit rejected null metadata; safe_open accepted it.
  The [format specification](https://github.com/safetensors/safetensors#format)
  describes a string map. This is a package compatibility problem as well
  as a parser disagreement, not a reason to bypass either parser. Test 66 and
  one recheck retain the gap; STR-007 now separately flags null metadata.
* 3 PyTorch ZIP: an implementation defect. ModelAudit used gettempdir() to
  construct a validation path. Its writable-directory probe failed inside
  the sandbox. Providing a fixed, nonwritable lexical base avoided the probe
  without granting write permission. Test 111 verifies the inert case. All
  three real rechecks now reach a different, upstream pickle coverage limit.
  Serialization and numerical gaps remain.

Other implementation defects were identified behind broader reason labels:

* Missing inventory distinction: test 112 and the 16 GGUF worker checks
  establish vocabulary-only classification from a token array and zero tensors.
  The lack of weights is not itself a malformed tensor finding.
* False template conflicts: test 113 separates identical text from conflicting
  alternatives. Two LM Studio groups had matching sidecar digests. Test 119
  separates Ollama template/prompt layers from system, license, parameters and
  config. Five Docker JSON config blobs had been classified as unknown.
  One manifest recheck confirmed the fix. Go AST support remains unavailable;
  when GGUF and Go alternatives differ, runtime choice remains unproven.
* Ambiguous LM Studio suffix matches: test 116 and a live CLI inventory now
  distinguish a matching index identity from merely similar directory names.
  Test 118 verifies direct selection of a snapshot file within the recognized
  blob boundary and rejection of an escaping link.
* Worker isolation and supervision: tests 114–115 cover unavailable isolation
  after a PASS and timed-out child collection. The separate positive and
  denial controls cover read scope, write, fork and loopback bind. They do
  not prove all network operations or every read path are contained.

Test 117 checks reason categories. They are triage labels, not proof of cause.
Unknown internal failures default to implementation review. Release closure
still needs review of remaining discovery and runtime
edge cases, and confirmation that mandatory checks cannot silently disappear.
Neither missing publisher hashes nor a correctly reported unsupported format
is a software release failure on its own.

The [rc11 assessment](STATUS.md) closes A09 for supported representations.
T124–125 cover an IMPLEMENTATION_DEFECT in affine descriptor selection.
MXFP4 decoding, architecture equivalence and external trust remain outside that evidence.

rc12 corrected an IMPLEMENTATION_DEFECT in run coverage for explicit roots
and unreadable directory entries (T126–127). Five inaccessible directories
observed on the host are an ENVIRONMENT_LIMITATION. Their contents remain
unknown. Inventory completeness and assessment of discovered packages are
separate questions.

rc13: dependency drift during normal auditing and incomplete sandbox preflight
were IMPLEMENTATION_DEFECTs (T128–130, disposable CLI). Version and lock
checks are not installed-file attestation. The sandbox enforces a profile;
testing a local bind is not evidence that every network operation was exercised.

rc14: index-only parent grouping, linked template directory coverage and
extensionless discovery below explicit roots were IMPLEMENTATION_DEFECTs.
T131–134 and two reconciled inventories distinguish corrected synthetic
failures from unchanged workstation records. Use the package root for
ancestor configuration; a child-only request does not expand beyond it.

rc15: missing explicit new-versus-reused finding labels and remaining-work
counts were reporting IMPLEMENTATION_DEFECTs (T135–136). The installed
rechecks in STATUS.md compare full and incremental reports. A finding
absent from a later result is not necessarily resolved.

## A18 · macOS engineering qualification, 13 December 2026

> **22 December 2026:** The following decision is historical. T175–176
> reproduced a metadata inspection defect in rc15. The [dev38 recheck](STATUS.md#dev38-mac-candidate-recheck)
> covers the correction, not the existing installation. A18 is reopened.

**QUALIFIED for the existing per-user deployment only:** MAVRIS 1.0.0-rc15,
[15e8509](https://github.com/RobLe3/mavris/commit/15e8509), macOS 27.2.1
arm64, CPython 3.12.8 and the 89 release pins. This decision covers the
read-only assessment workflow under the tested policy. It does not qualify
an installer, a later source revision, other hosts or the models themselves.
No stable tag, public release, license grant or repository visibility change.

The [ledger](../docs/qualification/definition-of-done.md) remains authoritative.
The following review explains the disposition of the original v1 requirements,
not a new set of acceptance criteria.

* **§§1–4, 17–18: deployment and discovery.** A01–06, A15–16. Compared all
  seven deployed modules, launcher, lock and both rule files with the checkout.
  Both entry points resolve to one file. The two most recent inventories had
  identical groups and metadata, not necessarily identical bytes. T131–134
  cover nested, missing and excluded inputs. Five inaccessible directories
  are environment limitations, not negative scan results.
* **§5 A–C, F: exact identity, layout and numerics.** A06, A08–10, A13.
  T01–07, T20, T41, T50–54, T61–66, T92–103, T107–112 and T124–125,
  plus the 69-shard descriptor comparison and installed rechecks, establish
  the documented supported representations. Incomplete downloads are package
  limitations. Unknown packing, architecture equivalence and unsupported
  numerical representations do not acquire coverage. No distribution or
  backdoor inference follows from a sample.
* **§5 D–E, H and §16: static inspection.** A06–07, A10–11, A17.
  Reviewed the pinned scanner call sites against the worker allowlist.
  The ONNX metadata extraction method is not the selected file-backed scan
  path (T100); nested ZIP handling may request temporary storage, which
  remains write-denied. No dispatcher or permissive fallback. T08–11,
  T49, T66, T70–76, T111–113 and T119 cover indicators, source, templates
  and disagreements. See the reconciliation of the 57 inconclusive cases
  above. Distinct templates without a proven runtime choice remain a gap.
  Unknown instructions and payloads are intrinsic detection limitations.
* **§5 G and §6: trust and incident evidence.** A12, A14. T14–15,
  T28–29, T34–38, T56–57 and T77–88 test explicit trust, endpoint restrictions
  and synthetic event chains. No publisher reference is manufactured. Missing
  references are external dependencies. Native sources requiring scoped
  exports remain unavailable until supplied. No assertion about past host
  compromise or actual online verification of private artifacts.
* **§§7–13: decisions, registry and presentation.** A02–04, A10–13, A15–16.
  Reconciled the broad rc7 report and 11 subsequent full reports (34–40,
  42, 44, 47, 49) against SQLite and HTML with tests/evidence_check.py.
  Separate incremental and quick controls are in [STATUS](STATUS.md).
  T120–123 and T135–136 cover overlapping gaps, confidence and change labels.
  The registry passed its integrity check. Neither administrative success
  nor a previous cached decision creates a new approval.
* **§§14–15: resources and auditor safety.** A07, A13, A15. T21, T25–27,
  T114–115, T128–130 and the positive/negative controls exercise recovery,
  handling failures, restricted access and version drift. Checked user-only
  modes on state, configuration, database, report directory and all JSON/HTML
  reports. RSS sampling is not a hard cap; the parent retains inventory and
  report data. The profile does not guarantee complete metadata or IPC
  isolation. Keep these operational limits visible.
* **§§19–21: disposition.** The original 30 cases and 106 extensions passed,
  along with nine reporting/binding tests and independent controls. No known
  unresolved release-blocking implementation defect remains in this tested
  scope. Preserve the broad scan and subsequent targeted comparisons as
  distinct evidence. The [release record](STATUS.md) and [operating guide](../README.md)
  describe the limits. Reopen affected rows if contradictory evidence emerges.

## A18 review of dev39

**22 December 2026 · [36ce4e6](https://github.com/RobLe3/mavris/commit/36ce4e6) ·
Mac ARM64 wheel only.** The previous rc15 approval does not transfer.
The [candidate rechecks](STATUS.md#dev39-mac-candidate-recheck) and
[artifact record](../docs/licensing.md#dev39-packaging) identify what
ran. Do not upgrade the original installation from this test wheel.

* **Deployment and discovery (§§1–4, 17–18).** A01–06 and A15–17.
  Both entry points and the installed modules were exercised outside
  the checkout. The earlier discovery evidence covers the original
  integrations. T177–179 and the [matched experiment](../docs/platform-support.md#dev39-loader-discovery)
  address an IMPLEMENTATION_DEFECT: discovery omitted weightless
  packages with escaped or late loader keys. The correction includes
  those packages and preserves the ordinary-directory negative control.
  The 38-root comparison is not a new whole-machine inventory.
* **Inspection (§5 A–F, H and §16).** A06–11. The worker matches dev38.
  T175–176 cover the token-field IMPLEMENTATION_DEFECT; the two local
  full runs and the installed suite retain the structural, numerical,
  serialization and template controls. Static dispatch remains limited
  to the reviewed scanner classes. The earlier format and numerical
  limitations still apply. Unsupported representations and inaccessible
  files are not negative threat evidence.
* **Trust and incident evidence (§5 G, §6).** A12 and A14. T14–15,
  T28–29, T34–38 and T69–88 use independent fixture references, mock
  responses and synthetic traces. The real sample still lacks trusted
  references. No historical execution or attribution follows from
  finding a loader or a process call.
* **Decisions and evidence (§§7–13).** A03, A10–13 and A15. The
  precedence check, full report reconciliation, incremental retry and
  reuse cases and Quick non-approval controls passed. No earlier
  report was rewritten. Comparing aggregate exit codes alone would
  have missed the discovery defect.
* **Safety and release (§§14–15, 19–21).** A07 and A18. Worker
  isolation controls and resource regressions passed within their
  documented limits. The strict installer experiment is now opt-in
  because it disrupts desktop use. It did not establish the absence
  of network attempts throughout installation. That is a separate
  [C05 installation requirement](../docs/qualification/definition-of-done.md).

**Disposition: IN_PROGRESS.** The two reproduced inspection defects are
corrected in this wheel, not in deployed rc15. The Mac scanner still
uses native components with [unresolved version matches](../docs/licensing.md#openssl-advisory-comparison).
The release review needs evidence about the exact linked builds or a
qualified replacement. A version match alone proves neither exploitation
nor safety. Keep this candidate experimental; do not infer clearance
from synthetic test counts or the number of models approved.

## Dev40 shard index correction

**22 December 2026 · A18 still open.** Two IMPLEMENTATION_DEFECT cases
affect the [dev39 review](#a18-review-of-dev39), specifically §5 C–D
and §§8–9. Full skipped shard index annotations and stopped reconciling
a map at the first discrepancy. [Five matched controls](../docs/platform-support.md#dev40-shard-index-checks)
show the effect on both the decision and the coverage flag. T180–182
exercise the corrections. A genuinely absent shard remains an
INCOMPLETE_MODEL_PACKAGE, not an auditor defect. An older PASS does
not verify these properties. No historical assessment has been changed.

The [dev40 builds](../docs/licensing.md#dev40-packaging) retain the
same scanner dependencies. Nothing in these checks resolves the
native advisory review or installer network observation limits.

## Mac engineering baseline: dev40+yara15opt

**22 December 2026 · A18 satisfied for this private build only.**
The [dev39 requirement review](#a18-review-of-dev39) and [dev40 index
correction](#dev40-shard-index-correction) apply to the inspection code
from ffef5f4. The [replacement installer](../docs/licensing.md#dev40-private-mac-installer)
recorded at 484f8c0 removes the YARA library that kept that review open.
This assessment is for archive SHA-256
`d989ae4d78ca9c2d186275fbf6a9c5a52c8495557d9f640c3c8bc1a79732f2af`
on macOS 27.3 Apple Silicon, Homebrew CPython 3.12.16. It does not cover
stock dev40, deployed rc15, other interpreters or future builds.

* **Scanner dependencies.** The [client and verifier review](../docs/licensing.md#openssl-advisory-comparison)
  at 5a5b1a5 covers the remaining Low version matches for those paths.
  In a separate local check using [the worker probe](../tests/native_images.py),
  all 158 installed native files matched the trial inventory before and
  after eight inert scans: GGUF, Safetensors, Python, NPY, NPZ, pickle,
  PyTorch ZIP and ONNX. All eight loaded YARA and showed host libcrypto
  3.5.10, not the bundled 3.5.0 or the pack verifier's cryptography extension.
  A Python audit hook with before/after synthetic controls recorded only
  socket creation and urllib3's IPv6 loopback availability check on six
  inputs, no socket events for NPZ or Python. No DTLS or custom certificate
  verification path was identified in the selected adapters. This resolves
  applicability for the reviewed scanner paths, not all native library use.
  Python events cannot prove the absence of native network attempts.
* **Operation.** The trial passed 182 audit cases including T01–30, 33
  pack cases, offline pack CLI controls and 10 report checks. A fresh
  disposable install from the exact archive took 15.12 s. Both commands
  produced identical doctor output from outside the checkout. Selected
  file access succeeded; restricted writes, sibling reads, fork and
  IPv4/IPv6 TCP and UDP controls were denied with working positive controls.
  Removal retained the test registry.
* **Real inputs.** Six runs on two packages reconciled SQLite, JSON and
  HTML. Full matched the earlier six artifact hashes and both decisions:
  GGUF REVIEW (missing independent provenance), sharded Safetensors
  INCOMPLETE (including shard inconsistencies). Incremental reused only
  the first by metadata and reread the second. Both Quick results remained
  non-approving. The original 106 file digests were unchanged and the
  original registry passed its integrity check.

No unresolved v1 implementation blocker was identified for this scope.
Previously recorded coverage limits still apply. Installer-wide observation,
redistribution rights and exact release approval remain separate open
[distribution gates](../docs/qualification/definition-of-done.md).
