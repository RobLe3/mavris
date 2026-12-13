# Release evidence and remaining work

Use this alongside STATUS.md and the executable tests, not as an approval list.
The original requirements remain the acceptance criteria. Scope gaps below are
not waived merely because the implementation calls them incomplete.

| Requirement area | Evidence to date | Not established |
| --- | --- | --- |
| Local installation and invocation | Isolated Python, pinned wheels, launcher, doctor and arbitrary-directory invocation. | No independent software supply chain certification. |
| Discovery and grouping | Inventory, LM Studio aliases, HF snapshots, Ollama blob relations, explicit roots, bounded links, shard checks. | Not a machine-wide census; unrelated artifacts can appear. Runtime overrides, nested packages and custom locations need further reconciliation. |
| GGUF | Radar and ModelAudit, layout checks, ten quantized decoders, sampled and full numerical records. | Other quantization families, complete distribution baselines, hidden backdoors. |
| MLX / Safetensors | Official parser and independent spans, mixed-bit overrides, nested path validation, same-shard affine triplet sampling. | Architecture-specific consistency, unsupported packing, cross-shard factors, discrepancies between parsers. |
| Source and instructions | Static AST, imperative patterns, source and custom loading review, template digests, bounded YARA and full streaming binary signatures. | Complete runtime template selection and rarely activated, encoded or split instructions. |
| Other formats | Bounded NPY and streamed NPZ float checks, file-backed ONNX inspection, selected static serialization scanners. | No full compressed signature coverage, ONNX numerical analysis or whole-buffer ONNX detectors. Scanner failure remains visible. |
| Provenance | Offline reference comparison, manifest relationships, explicit immutable online lookup with mock controls, upstream text comparison. | No online claim for installed artifacts. File identity is not provenance of training or quantization. |
| Indicators | Pinned seed and Radar YARA data, local SHA-256-approved updates with rollback protection, scoped identity, digest and declared runtime matches. | The quality of future supplements and the completeness of runtime declarations are not established. |
| Incidents | Scoped native log leads and per-finding trace linkage with denial, session, source and ordering controls. | No historical investigation on this workstation. Some native stores need explicit exports. Authorization, causality and past permissions remain unresolved. |
| Security, resource limits and evidence | Lock, interrupted run reuse, sandbox controls, SQLite history, terminal/JSON/HTML reports, metadata-only reuse marked. | A child process is not a complete isolation boundary. Scanner read scope, memory enforcement, discovery cost and unusual metadata still need review. |
| Thorough versus quick | Separate modes, escalation, cache invalidation and blind-spot tests. | No rapid scan can establish full integrity. |
| Final acceptance | All original scenarios executed; rc7 full reassessment and evidence reconciliation completed. | Mandatory implementation gaps remain. Later source changes require separate verification. |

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
