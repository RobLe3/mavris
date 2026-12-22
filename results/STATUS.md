# Verification · 13 December 2026

**Release candidate, not an approval gate.** The rc9 build passed 119 synthetic
tests including all 30 requested scenarios. See acceptance.txt. Registry responses
were simulated, not queried with workstation identities. No inference was run.
The macOS sandbox controls allowed reading an inert marker, denied creating a
marker and denied an ephemeral loopback bind; both operations succeeded outside
the sandbox. No outbound connection was attempted. This is not a containment proof.

## First full scan (rc1)

195 candidate groups; 463 unique worker fingerprints; 256,850,831,327 bytes hashed
in 4,662.43 seconds. The scanner counted fixtures, partial downloads and some
non-model files. The raw recommendations were 26 BLOCK, 151 INCOMPLETE, 18 REVIEW,
zero PASS. All 26 blocked candidates also had gaps (177 total with gaps).
One LM Studio virtual alias was unresolved. No campaign digest or YARA match,
payload finding or direct injected-command rule hit was recorded. This does
not exclude malware. No incident investigation or online verification was run.

* Six incomplete downloads had declared regions beyond available bytes.
* One empty negative cache marker group was misidentified. The revised discovery
  excludes this cache in recognized repositories.
* Sixteen vocabulary-only GGUF files triggered an incorrect alignment block.
  A targeted rc2 rerun returned 16 incomplete and zero blocked: no weight tensors.
* Three indexes referenced absent nested vision shards. Nested paths are not
  inherently invalid. Coverage remains incomplete without those artifacts.
* Four header-only rechecks of mixed quantization layouts using layer overrides
  checked 2,634 affine pairs without the original mismatch flags. Three other
  packages could not be rechecked because of the missing references. This was
  not a repeat full scan.
* Some scanner invocations returned incomplete, including on extensionless blobs
  and archives. Generic ZIP files named .bin inflated the original count. The
  revised filter has a regression test. Template URL/syntax and custom code
  findings require review, not attribution. A process invocation in a benchmark
  script is not evidence that the script ran.

Independent local shasum comparisons matched 3 of 3 chosen artifacts (one GGUF,
one Safetensors, one text). This checks fingerprinting, not publisher identity.
The original report remains historical evidence and contains the misclassifications
above. Do not treat its block count as compromised models.

## Quick screening (rc2)

The revised quick run matched all seven LM Studio entries; 56 groups, 276
artifacts, 27,873,471 bytes sampled in 1.75 seconds. 17 NOW and 39 NO_NEW_SIGNAL.
Quick never approves. Two initial phrase matches came from adjacent vocabulary
entries rather than instructions. The revised filter and regression test distinguish
those. Different discovery scope and warm caches preclude a general speedup claim.
All model names, local paths, private logs, reports and raw inventory stay local.

## Corrected inventory and matched timing

A new home/application inventory took 189.95 s: 148 candidate groups, all seven
LM Studio entries matched, no recorded discovery errors, 9,888 excluded entries.
All 148 group keys occurred in the initial scan; this is not a new full assessment.

On one 84,106,624-byte GGUF, CLI stage times in quick/full/full/quick order were
0.01 / 1.73 / 1.36 / 0.01 seconds (rounded, excluding startup). Both quick runs
reported no new signal and both full runs retained incomplete coverage for an
unsupported numeric representation plus a missing trusted digest. Neither mode
approved the artifact. One warm, small input cannot predict disk-wide performance.

## rc3 · numerical and cache checks

60 tests passed, including a nonfinite injection control at each fp16 factor
position in ten GGUF quantization formats, a late-tensor control with a small
budget, cache invalidation for runtime settings and a repeat quick-screen control.
On the same 84,106,624-byte GGUF, the digest matched rc2. The worker checked
11,275,776 of 136,727,040 values (8.25%) across all 112 tensors and 83,424
block scale/minimum fields. No numerical alert was triggered. GGUF Radar returned
CLEAN; ModelAudit completed. Review remains necessary: no trusted independent
digest. The full audit took 1.47 seconds. The following --new reused that REVIEW
without rehashing; --quick took 0.02 seconds and did not grant approval.
This was a targeted recheck, not a rescan of the entire inventory.

## rc4 · affine MLX, scanner diagnostics and sidecars

68 tests passed. The targeted 20,681,811,073-byte package scan took 145.90 s.
All 13 SHA-256 fingerprints matched the prior local records (not independent
publisher references). Samples covered 244 four-bit and 261 eight-bit affine
tensors, 25,343,424 reconstructed values and 791,982 scale/bias observations.
No numeric or payload finding was recorded for this package.

The result remains INCOMPLETE. The official Safetensors parser accepted a null
metadata value that ModelAudit flagged in its metadata structure check; a
synthetic null-metadata case reproduced the disagreement. The index referenced
a missing nested shard, other tensors were unindexed, and architecture-specific
coverage is not complete. A 19,989,325-byte tokenizer was checked successfully
under the separate sidecar limit. No file was modified to resolve a discrepancy.

A new quick run found 56 groups/276 artifacts in 6.81 s and matched seven LM Studio
entries. Priorities: 16 NOW, 39 BEFORE_USE, one NO_NEW_SIGNAL. Policy changes since
older full runs now trigger escalation. These are not counts of malicious models.

## rc5 · scoped indicators and historical evidence

88 tests passed. A separate CLI test in a disposable directory verified that a
bad rule pin does not replace the approved data, a correctly pinned synthetic
digest triggers a new full check and block, and a later rejected update preserves
that block. No synthetic rules were installed in production. The sandbox controls
also passed again.

The trace tests distinguish a mere load or history reference from a request
and a directly linked recorded event. Different files, sessions, calls, load
epochs, timestamps out of order, denied and unsuccessful events did not qualify
as confirmed execution. These are synthetic controls, not findings about the host.

On the same 84,106,624-byte GGUF, full inspection took 1.39 seconds and reported
only missing independent provenance. The hash matched the previous local record.
The incremental run reused REVIEW and hashed zero bytes. Quick screening took
5.93 seconds for 56 groups and 276 artifacts, returning 16 NOW, 39 BEFORE_USE and
one NO_NEW_SIGNAL. There was no inventory-wide full reassessment in this step.

## rc6 · speed and escalation

91 tests passed. The added controls cover digest changes, report visibility and
a simulated read failure followed by clean samples of unchanged files. The alert
persisted until a fresh inspection; only then did incremental reuse resume.

Same 84,106,624-byte GGUF, sequential quick/full/full/quick, elapsed wall time
including process startup and reports: 0.089 / 1.492 / 1.482 / 0.087 seconds.
Both quick runs sampled 131,072 bytes. Both full hashes matched the earlier
local hash. Both full decisions were REVIEW for missing independent provenance.
This is one local timing example, not a throughput guarantee or equal coverage.

Separate known-store screen: 1.29 seconds wall time, 56 groups, 276 successful
artifact probes, 27,873,471 bytes sampled. 16 NOW, 39 BEFORE_USE, one
NO_NEW_SIGNAL. Overlapping reasons included seven previous blocks, six groups
with unfinished files and one unreadable or unstable window. No quick executable
prefix or campaign digest hit. No new whole-inventory full scan.

## rc7 · baseline checks before inventory-wide reassessment

macOS 27.2.1 arm64, Python 3.12.8. 103 tests passed, zero failures or skips,
44.746 s. Includes scalar NPY size, literal shape, byte order, nonfinite,
object and packed-integer controls, NPZ inner values, traversal and corrupt
CRC, and a file-backed ONNX parse omitting 512 raw tensor bytes. A REVIEW
finding alongside a missing mandatory scanner check retained the finding
and returned INCOMPLETE. The sandbox marker and bind controls and the
disposable rule-update CLI regression also passed. Installation matched
source bytes, preserved the existing registry file and config digest, and
passed doctor from outside the checkout. This does not qualify a release.

## Full-run report reconciliation

Run the following with the project Python 3.12 environment. The second command
takes a finished full run number from local history; do not supply a model path.

    python -IB tests/test_evidence.py
    python -IB tests/evidence_check.py RUN_NUMBER

Seven separate reporting controls passed: one consistent synthetic run and
six rejected cases (registry drift, HTML drift, unverified PASS, hidden gap,
incorrect exit precedence and nonprivate JSON). Read-only checks on historical
full runs also reconciled the initial 195 groups / 476 artifact associations
(exit 20), a 13-artifact package (exit 30) and one GGUF (exit 10). A quick run
was rejected as ineligible. This compares the recorded decisions, coverage,
fingerprint extents, registry rows and report contents. It does not open model
files, independently verify hashes, attest to detector accuracy, or remove
the known limitations of those historical assessments.

## rc7 · completed broad offline audit, 13 December 2026

Scanner source: 839a7674077a0aa1684477af7c4fd0d99ef5ed96. The recorded
application digest matched the checkout. macOS 27.2.1 arm64, Python 3.12.8,
GGUF Radar 0.2.0, ModelAudit 0.3.0, Safetensors 0.8.0, gguf 0.19.0, NumPy
2.5.5, ONNX 1.23.2, yara-python 4.5.4. No registry network checks,
inference or historical investigation. The sandbox controls described above
test specific restrictions, not read isolation or complete containment.

The full run visited 1,583,368 directories, recorded 9,888 exclusions, resolved
7/7 LM Studio inventory entries and recorded no discovery errors. These are
candidates, not a census of installed runnable models. 148/148 groups received
fresh attempts: 422 artifact associations, 411 worker fingerprints, 254,740,584,394
bytes hashed in 4,257.62 s including discovery. This is not total I/O. Peak memory
and storage-specific timings were not measured. The earlier and current broad
runs differ in inventory and code; do not infer a matched speedup.

| Primary decision | Groups | With coverage gaps |
| --- | ---: | ---: |
| BLOCK | 6 | 6 |
| INCOMPLETE | 122 | 122 |
| REVIEW | 20 | 0 |
| PASS | 0 | 0 |

Exit 20. The legacy summary counts 128 groups with gaps, including six blocks.
All six blocks were incomplete downloads with out-of-bounds tensor spans. No
PAY, IOC, WGT or INT findings were recorded. Four groups had 11 Radar template
warnings (seven hardcoded URLs and four syntax anomalies); two had source
or custom loader findings. These are not evidence of execution. All groups
lacked independent digests. The 20 REVIEW groups had only provenance findings.

Of 422 paths also present in the first broad run, all 419 with usable hashes on
both sides matched. Two formerly unhashed ONNX files acquired fingerprints;
one artifact remained inaccessible. Acquiring a first fingerprint is not a
content change, despite the old report's changed_paths field. All 40 ONNX
files used file-backed structural inspection, not full numerical validation.
57 groups had inconclusive ModelAudit results. Of 24 GGUF files, 16 were
metadata-only, seven returned Radar CLEAN, and one used an unsupported tensor
layout. A bounded recheck found type ID 36 in 210 of its 333 tensors. The
pinned size table has no entry for that ID. Do not assign a guessed block size.
Other overlapping limitations included four missing index targets, unresolved
template selection, packed layouts, and a NumPy archive exceeding budget.

Full-run reconciliation passed for the registry, restricted reports, decisions
and exit code. This is evidence for an experimental macOS baseline, not a release
qualification or a finding that the models are safe.

## rc8 · corrections after the full audit

110 main tests and seven report controls passed, plus the sandbox and disposable
rule-update controls. New cases cover invalid shard numbers and conflicting
totals, partial downloads alongside complete packages, changes of fingerprint
availability vs changes of content, overlapping coverage totals and a template
finding retained despite an unsupported GGUF layout. The installed files matched
the checkout. Configuration digest and registry identity were preserved.
Doctor passed from an unrelated directory.

Rechecking the 1,844,472,032-byte GGUF with unknown tensor type 36 took 8.49 s.
Its hash matched the previous run. A single template was now examined by Radar
AST without a template finding. The directory was complete but the tensor
representation was not supported. The result stayed INCOMPLETE (exit 30), not
a full Radar clearance. Report reconciliation passed.

The known-store quick run took 6.85 s internally: 276 probes, 27,873,471 bytes,
48 model candidates, six partial downloads and two unresolved groups. 15 NOW,
41 BEFORE_USE, zero NO_NEW_SIGNAL. Prior results used an earlier code policy.
The change of policy is itself a reason to reassess before use. These are not
malware counts. The broad results above are rc7 evidence; rc8 was tested on a
specific real GGUF and in quick mode, not a second broad full audit.

## rc9 · scoped scanner and inventory corrections

119 main tests and seven report controls passed, plus the separate rule CLI
and macOS controls. Doctor passed from outside the checkout. The previous
installation was copied and verified before replacement, and the registry
identity and configuration digest were preserved. No dependency was changed.
The Python module name model_audit was unused in the dedicated environment;
this does not establish a public distribution name reservation.

Before the final layer-role correction, selected worker checks rehashed
22 files (2,107,484,880 bytes). All matched rc7. All 16 tensor-free GGUFs
had nonempty token arrays. A null-metadata Safetensors check and a file-backed
ONNX check retained their respective coverage gaps. The three ZIP checks
advanced to pickle inspection. A positive GGUF scanner control also completed.

With the final rc9 application digest, six targeted full CLI runs rehashed
2,273,223,994 bytes across 16 associations, all matching rc7. Reports reconciled
against SQLite. The three archives now warn that the static scanner could not
establish inert import initialization for an allowlisted tensor reconstruction
reference. This is not a confirmed payload or execution. All three remained
INCOMPLETE, as did a vocabulary-only GGUF and an Ollama package with distinct
embedded and Go template candidates. The operational GGUF remained REVIEW for
missing provenance alone. No models were executed. No inventory-wide rescan.

The known-store quick run took 1.21 s internally for 56 groups / 276 probes /
27,873,471 bytes. 11 NOW, 45 BEFORE_USE. Six LM Studio entries matched by
index identity and one by unique path. Two earlier suffix matches had actually
identified multiple candidate directories. The corrected seven mappings all had
unchanged file metadata compared with rc7. A separate sequential worker pass
rehashed the 66 text, source and index files in those packages (75,909,637 bytes);
all matched. Two groups had multiple template files but only one distinct text
each. Nine source-file alerts, eight custom loading references and one dynamic
invocation reference remained. These are not new execution evidence.
See [coverage and correction details](COVERAGE.md).

## MAVRIS identity migration · 1.0.0-rc9

The existing private repository was renamed in place. GitHub repository ID,
visibility, default branch, checked settings and permissions, branch/tag refs,
issue and PR identifiers, collaborator roles and workflow snapshot matched
before new commits. The working directory and isolated project memory stayed
in place. No publication or licensing change.

The two installed commands resolve to the same executable. From an unrelated
working directory, help, doctor, history and findings had identical output and
exit 0. Both rejected incompatible modes with exit 2 and a held audit lock
with exit 40. An initial path check caught a staging symlink issue; resolving
the worker from the code root fixed it. Staging now tests the symlink route.
The installed main suite passed 119/119, evidence and state binding controls
9/9. Sandbox and disposable rule-update checks passed. SQLite integrity was OK.
All 14,377 regular files under the original installation matched by SHA-256,
inode, mode and modification time, including configuration, registry, rules
and 78 historical reports (39 runs, 1,394 package records). No second registry
was created. These are compatibility checks, not a new workstation scan.
The code/policy digest changes with deployment; future incremental checks can
require fresh inspection. Previous fingerprints and findings remain on record.

No installed Python module or distribution collision was found for mavris
in the checked environment. The PyPI project JSON and simple index endpoints
returned 404 at migration time; this does not establish entitlement, availability
at publication time or trademark clearance. No name was reserved.

## MAVRIS 1.0.0-rc10 · ba34334

Two inert adapter faults reproduced on rc9: a BLOCK concealed missing ModelAudit
coverage, and a nominally successful response with zero checks on a trusted
fixture produced PASS. Neither demonstrates a real-world scanner exploit.
T120–121 now retain BLOCK plus the gap (exit 20) and return INCOMPLETE (30)
respectively. T122–123 verify a visible package finding limit, retention of a
later block and confidence independent of the requested action.

[123 shared tests](acceptance-rc10.txt) passed, including T01–30. Nine report
and installation-binding tests passed. The disposable rules CLI passed.
Selected marker reads succeeded; sibling reads, writes, loopback bind and fork
succeeded outside and were denied inside the macOS profile. The environment
marker was absent. These are bounded controls, not universal containment.

Staged and installed against the existing locked environment. From the filesystem
root both commands returned zero and identical doctor, help, history and findings
output. The original state snapshot matched after installation, including the
registry and historical reports. A read-only check of stored assessments from
run 29 through 39 found no successful ModelAudit entry with zero recorded checks
and no GGUF, Safetensors or NumPy artifact in a gap-free assessment missing the
new success/count/skip conditions. This does not requalify old results or change
their decisions. No inventory-wide scan, online lookup or model execution.

## MAVRIS 1.0.0-rc11 · 4bc0de6

**A09, descriptor interpretation.** In rc10, an incomplete layer dictionary
could inherit a package group size that the runtime would not pass. Disabled
layers, malformed modes and foreign quantizers could also receive a false
affine interpretation. All four inert reproductions failed before correction.
[MLX-LM passes layer-specific settings](https://github.com/ml-explore/mlx-lm/blob/main/mlx_lm/utils.py)
to [MLX quantization](https://github.com/ml-explore/mlx/blob/main/python/mlx/nn/layers/quantized.py),
which treats a dictionary as independent keyword arguments. MAVRIS now
requires explicit widths and groups for dictionary overrides instead of
guessing runtime defaults. T41 and T62 retain positive controls with explicit
dimensions; T124–125 check rejected interpretations. See the
[MLX packing table](https://ml-explore.github.io/mlx/build/html/python/_autosummary/mlx.core.quantize.html).
This verifies representation handling, not runtime equivalence.

A sequential sandboxed comparison covered all nine quantized Safetensors
groups identified in the rc7 report. The probe checked file identity before
and after reading, rehashed nine configs against rc7 and read only bounded
headers from 69 distinct physical shards. It compared independent shape,
dtype and group arithmetic with rc11 triplet matching and prior per-shard
numerical counts. The counts agreed: 2,054 four-bit, one six-bit and 1,850
eight-bit affine triplets. The 996 integer tensors under MXFP4 and six
other integer tensors remained unsupported. No cross-shard or architecture
equivalence claim; duplicate content across packages can contribute more
than once. Header agreement does not reverify weight bytes.

An installed, single-package full recheck hashed 314,671,521 bytes across
five artifacts. All digests matched rc7. Seven four-bit tensors contributed
1,376,256 sampled values and 43,008 scale/bias fields. Exit 30 was correct:
missing indexed data, null metadata with inconclusive upstream validation,
and an unverified architecture-specific layout. The missing independent
references also remain visible. JSON, HTML and SQLite reconciled. This
was not a new whole-machine scan or incident investigation.

[125/125 shared tests](acceptance-rc11.txt), 9/9 evidence and binding tests,
disposable rule activation and macOS control checks passed. Selected read
succeeded; sibling read, write, loopback bind and fork succeeded outside but
were denied inside. Both installed commands produced identical doctor, help,
history and findings output from outside the checkout. Before the new
assessment the legacy state snapshot still matched exactly.

## MAVRIS 1.0.0-rc12 · 92a3579

macOS 27.2.1 arm64, Python 3.12.8; doctor reported GGUF Radar 0.2.0,
ModelAudit 0.3.0, Safetensors 0.8.0, gguf 0.19.0, NumPy 2.5.5, ONNX
1.23.2 and yara-python 4.5.4. No dependency change.

T126–127 reproduced a run-level coverage defect on rc11. A missing relative
root or explicitly excluded root could leave status zero when another
package passed. rc12 tracks normalized required locations separately from
optional defaults and reports failed directory metadata reads as errors.
The positive control restores the missing directory and expects zero.

[127/127 shared cases](acceptance-rc12.txt), including the original 30, and
9/9 reporting and installation-binding tests passed without skips. Disposable
rules CLI and macOS sandbox-exec controls passed: selected reads succeeded,
sibling reads, writes, loopback bind and fork succeeded only outside, and
the synthetic environment marker did not propagate. Both installed commands
agreed on doctor, help, history and findings from outside the checkout.

A fresh inventory took 192.6 seconds. SQLite results and summary matched JSON.
There were 148 groups: 128 candidates, six partial downloads and 14 unresolved.
All seven LM Studio entries mapped. All 422 distinct artifact paths from
rc7 matched by filesystem identity and metadata; this is not digest
reverification. Five inaccessible directories in the home sweep outside
application stores were recorded as coverage errors. Inventory returned 30,
with zero model assessments and no new approval. No permission changes,
inference, external provenance requests or new workstation-wide weight scan.

## MAVRIS 1.0.0-rc13 · 803f9c7

macOS 27.2.1 arm64, Python 3.12.8, same 89 pins and scanner versions as
rc12. The previous doctor checked versions, but normal scans could run or
reuse an assessment under unapproved versions. A missing transitive package
and a changed scanner version each reproduced an incorrect PASS in inert
tests. The old preflight also accepted profiles missing the network or fork
restriction. Only synthetic controls used those deliberately weakened profiles.

T128–130 verify denial and recovery. The disposable CLI detected a changed
lock, refused doctor verification (40), skipped worker launch and reuse (30),
then recovered the previous decision after restoration. The first suite run
caught a QUICK policy-key mismatch (T89). Reading the same version metadata
for all modes corrected it without adding a scanner invocation to QUICK.
Final [130/130 shared tests](acceptance-rc13.txt), 9/9 reporting and binding
tests and independent sandbox controls passed. Outside the sandbox the
selected and sibling reads, write, loopback bind and fork succeeded. Inside
only the selected read succeeded. No outbound connection was attempted.

Both launchers agreed on doctor, help, findings and history from outside
the checkout. A pre/post deployment snapshot and SQLite integrity check
preserved all 41 runs, 1,543 assessments and 82 reports before rechecking.
Two targeted full rechecks compared six cryptographic fingerprints against
earlier records (398,778,145 bytes). All matched. The GGUF retained REVIEW
(10); the incomplete MLX package retained INCOMPLETE (30). Subsequent legacy
--new calls reused the GGUF metadata only (zero bytes hashed) and retried
the incomplete package (314,671,521 bytes hashed). Finding IDs, dispositions,
exit codes, SQLite, JSON and HTML agreed. No new broad model audit.

## MAVRIS 1.0.0-rc14 · 5fe2bdd

rc13 could miss a parent template if every shard was nested. It could also
miss an index with no weights, approve a package despite an excluded template
directory, or skip an extensionless artifact below a configured root. T131–134
reproduced those cases, including a false PASS on a trusted synthetic shard.
The correction retains index ownership and only collapses bare Safetensors
groups fully represented by one parent. It does not follow template directory
symlinks or fetch paths supplied by an index.

[134/134 shared cases](acceptance-rc14.txt), 9/9 reporting and binding tests,
sandbox controls, disposable rules and dependency gate tests passed. Doctor,
help, history and findings agreed through both installed commands. Same host
and dependencies as rc13. Repeated inventory took 195.37 seconds, exit 30.
All 148 group records including associations and metadata matched rc12,
as did all five access errors. All seven LM Studio entries were mapped.
There was no evidence of changed membership requiring a broad weight rescan.

## MAVRIS 1.0.0-rc15 · macOS candidate evidence · 15e8509

Scope: macOS 27.2.1 arm64, CPython 3.12.8, per-user source deployment.
The installed launcher, seven Python modules, bundled seed, YARA rules and
dependency lock matched the checkout byte for byte. Audit policy code digest
(SHA-256 of concatenated app/*.py in sorted path order):
`705dd50e75d67e933f967585d2b07c20dfc51afdf6a3c6fe62858f0d951bbad7`.
The [89 dependency pins](../requirements.lock) were unchanged. Doctor reported
GGUF Radar 0.2.0, Promptfoo ModelAudit 0.3.0, Safetensors 0.8.0, gguf 0.19.0,
NumPy 2.5.5, ONNX 1.23.2 and yara-python 4.5.4. No inference runtime required.

**Controls.** [136 shared cases](acceptance-rc15.txt) and all nine report
and installation-binding tests passed; zero failed or skipped. T135–136
reproduce and verify the missing finding comparison and remaining-work
display. Disposable rule activation, rejection, dependency lock drift and
recovery passed. With sandbox-exec the selected marker remained readable
and sibling read, write, loopback bind and fork were denied. All five
operations worked outside the sandbox. The synthetic environment marker
was not inherited. No outbound connection was attempted by the control.
This is not proof of total network, file or IPC containment.

**Installation.** From outside the checkout, both commands returned zero
and identical doctor, history, findings and help output. Before additional
checks, the legacy snapshot matched across deployment (46 runs, 1,695
assessments, 92 reports). SQLite integrity returned ok after rechecks.

**Revalidation scope.** Preserve rc7 as the broad scan. The latest discovery
code was exercised in the rc14 inventory above, unchanged in rc15. The
rc15 changes affect finding comparisons and progress, not the detectors.
Rechecked the same GGUF and MLX cases as rc13. Across two full assessments
all six fingerprints, issue IDs, dispositions and exit codes agreed. GGUF:
84,106,624 fingerprint bytes, REVIEW (10), then zero bytes with explicit
metadata reuse via the old launcher. MLX: 314,671,521 bytes, INCOMPLETE (30),
then a fresh incremental retry of the same extent. Reports labeled existing
observations repeated versus reused, with no new findings. SQLite, JSON
and HTML agreed on all four assessments. This does not reapprove other models.

Two subsequent QUICK runs over known stores each sampled 27,873,471 bytes
across 56 groups. Internal elapsed time was 6.32 s then 1.06 s. Both returned
30 with 11 NOW, 44 BEFORE_USE and one NO_NEW_SIGNAL, zero PASS. All seven
LM Studio inventory entries mapped in the first run. These figures are not
comparable to full inspection times or measures of end-to-end process I/O.
No model execution, new comprehensive scan or incident investigation.

A16 records this revision's evidence. Reopen for material changes to the
candidate. A18 remains a distinct requirement review, not a model approval
quota or authorization to release.

## Dev38 Mac candidate recheck

**22 December 2026 · [e5579ec](https://github.com/RobLe3/mavris/commit/e5579ec) ·
macOS 27.3 arm64 · CPython 3.12.16.** This record applies to the
[dev38 wheel](../docs/licensing.md#dev38-packaging) in a disposable
environment. The installed rc15 deployment has not changed. Its original
results remain historical, including the [false PASS](../docs/platform-support.md#dev38-metadata-inspection)
reproduced after qualification.

**Local scope.** The metadata check used the prior inventory as a selection
list, not proof of current identity. A restricted local probe called the
installed worker’s static metadata inspector on JSON, GGUF key/value data and
bounded Safetensors headers. It checked the current open file and pathname
against a fresh filesystem identity before and after each read. A changed
device number was not counted as evidence of unchanged bytes. Two inert
positive controls confirmed that the probe could see an instruction both
under a token field name and under an ordinary name.

| Selected inputs | Distinct reads | Shared associations | Missing locations |
|---|---:|---:|---:|
| Safetensors headers | 108 | 1 | 3 |
| GGUF metadata | 24 | 0 | 0 |
| JSON sidecars | 140 | 9 | 17 |
| Manifests | 5 | 0 | 0 |

Of the fields with token-related names, the worker recognized 55 token
tables and inspected 45 other values. No instruction marker was reported.
Eight custom-code references and one coverage gap remained visible in the
metadata results. The 20 missing locations remain unverified. These counts
are not a new inventory, file fingerprints, package decisions or an estimate
of detection accuracy. No model was loaded for inference.

**End-to-end check.** Two small packages from the previous Mac recheck
were inspected with the installed wheel and a temporary home. All six
fresh SHA-256 values matched the prior records. Both recommendations and
finding ID counts agreed with rc15. The GGUF case remained REVIEW (exit
10); the sharded-package case remained INCOMPLETE (exit 30). Together the
two full runs hashed 398,778,145 bytes, not total process I/O. Both full
reports passed [registry and HTML reconciliation](../tests/evidence_check.py).

The legacy command’s incremental run reused the GGUF assessment with zero
bytes hashed and the explicit metadata-only label. It retried the incomplete
package, hashing 314,671,521 bytes. Quick reported NO_NEW_SIGNAL for both
and returned 30, not approval. The full-only verifier rejects incremental
reports by design. Separate checks compared each of the six JSON results
with the stored model, run status, summary and escaped HTML model section.
The two commands agreed on help, doctor, history and findings when started
outside the checkout. The original configuration, SQLite file and 104
reports matched their pre-check fingerprints; SQLite integrity returned
`ok`. This does not qualify an in-place upgrade or establish that a previous
PASS on any other package was valid.

**Installed regression controls.** Run the shared suite from the checkout
with the Python interpreter in a disposable, hash-verified wheel environment:

    "$VENV/bin/python" -IB tests/test_audit.py --installed
    "$VENV/bin/python" -IB tests/controls.py --installed --loopback

Without `--installed`, the shared suite imports the checkout. Setting an
environment variable alone never established that the installed audit
implementation was under test. The explicit switch loads the package,
checks its location and file record and directs worker scratch space to
each test’s temporary state. Matching the local installation record
detects drift but does not authenticate a publisher.

The Mac wheel passed 176/176, including the original 30 cases and T175–176.
The installed isolation controls could read the selected marker. They
denied sibling reads, input modification, extra file writes, loopback bind
and fork, while the corresponding unrestricted operations succeeded.
Local TCP and UDP messages reached both IPv4 and IPv6 listeners before
and after restriction, not during it. These tests cover the scanner
worker, not all installer subprocesses. See the [build record](../docs/platform-support.md#dev38-metadata-inspection)
for additional package, reporting and upgrade tests.

A16 applies only to this tested candidate. A18 still requires a separate
decision on the Mac release. No installer qualification, model approval,
registry migration or update to an existing installation follows from
these checks.

## Dev39 Mac candidate recheck

**22 December 2026 · macOS 27.3 ARM64 · CPython 3.12.16.**
The [dev39 wheel](../docs/licensing.md#dev39-packaging) changes discovery
and the application version, not the inspection worker. The [matched
loader fixtures](../docs/platform-support.md#dev39-loader-discovery)
measure the new selection behavior directly. To check for unintended
membership changes, dev38 and dev39 each inventoried the same 38 explicit
local package directories selected from an earlier Quick run. Both
reported 38 groups and the same 212 package, path and format associations
with zero scope errors. This comparison cannot find locations missing
from both inventories. It did not repeat the workstation-wide audit.

The dev39 wheel repeated the two [Mac package checks](#dev38-mac-candidate-recheck).
All six full fingerprints and both decisions still agreed with the original
records. Full returned 10 for GGUF and 30 for the sharded package. Both
full reports reconciled. Incremental inspection reused the former with
zero bytes hashed and retried the latter. Both Quick results remained
INCOMPLETE, not approvals. The six runs agreed with their SQLite summaries
and model records and the escaped HTML model sections. Both commands
returned identical help, doctor, history and findings output from outside
the checkout. The pre-existing registry passed its integrity check and
its fingerprint, the configuration and 104 reports remained unchanged.
The inspection worker is byte-identical to dev38; the prior metadata-only
observations are historical and are not counted as new inspections.

The same 179 shared tests, including the original 30, passed without
skips against the Mac checkout, installed Mac wheel and installed Debian
13 ARM64 wheel (CPython 3.12.13). Both installed environments passed
33 signature tests and produced identical output on the 30 normalized
CLI comparisons (SHA-256 `b76cb6a54a8b2dca8792c0b0dfdffd7aa6be1df9e1a703a39b09e56aa90ddf10`).
An earlier Linux test invocation selected source imports without the
source tree and stopped before the signature tests. The final wheel run
used `MAVRIS_TEST_WHEEL=1` for the signature suite and `--installed`
for the shared suite. Neither checkout modules nor model data were
mounted into that container.

Mac release controls passed 49/49 and setup controls passed 34/34.
The additional argument-only consent regression passed separately.
Evidence tests passed 32/33 with the Linux resolver check skipped.
Both ARM64 wheels passed worker read, write, fork and loopback controls.
Disposable dev38 upgrades, repair, rollback controls and default
uninstall preserved test history. Mac source installation from cached
wheels took 25.34 seconds in one temporary home. Both commands produced
the same doctor output. This was not a first download or an upgrade
of the legacy deployment.

The Mac offline exercise passed before the strict provisioning test
became opt-in. The test deliberately provoked operating system crash
reports. The new parser rejected an omitted or abbreviated flag and
accepted the exact flag without launching any subprocess. The strict
test was not repeated. [Network observation limits](../docs/experimental-setup.md#mac-provisioning-descendants)
and [native advisory matches](../docs/licensing.md#openssl-advisory-comparison)
remain open. The bundle is unsigned and not cleared for distribution.

## Dev40 shard index recheck

**22 December 2026 · [build hashes](../docs/licensing.md#dev40-packaging).**
On Apple Silicon (CPython 3.12.16) and in a local Debian 13 ARM64
container (3.12.13), each installed wheel passed 182/182 audit tests
including the original 30 cases, 33/33 pack-related tests and the
offline pack CLI exercise. The 30 normalized CLI comparisons were
identical across hosts and unchanged from the previous Mac run.
SHA-256 of the 30 newline-terminated `equivalence` rows from
[wheel_cli.py](../tests/wheel_cli.py):
`b76cb6a54a8b2dca8792c0b0dfdffd7aa6be1df9e1a703a39b09e56aa90ddf10`.

The [five shard index cases](../docs/platform-support.md#dev40-shard-index-checks)
also agreed between the two installed dev40 wheels, including the
decision, exit status, finding codes and incomplete flag. They are
separate from the 30 rows. The [release review](COVERAGE.md#dev40-shard-index-correction)
remains open.

The Mac source suite also passed 182/182. A read-only recheck of the
two earlier local packages ran from the installed dev40 wheel with a
temporary registry. Full checked the index annotations. All six file
digests and both decisions agreed with previous records: REVIEW for
unverified GGUF provenance and INCOMPLETE for the sharded package.
Neither had a new instruction finding. Incremental mode reused the
former without hashing and retried the latter. Both Quick checks
returned 30. Neither package was approved.

All six JSON summaries and package records agreed with SQLite and the
HTML package sections. Both Full reports passed the consistency check.
The two CLI names returned identical help, doctor, history and findings
output outside the checkout. The original registry passed its integrity
check. Configuration, registry and prior report hashes stayed unchanged.
This was not another machine-wide audit or an upgrade of rc15.
