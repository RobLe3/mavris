# MAVRIS architecture

**Verify before you infer.** A scanner can report no matches while a required shard is missing. MAVRIS must retain both observations and cannot approve that package.

Read the [domain model](domain-model.md), [ownership boundaries](bounded-contexts.md), [contracts](context-map.md), [invariants and tests](security-invariants.md) and [decisions](adr/README.md). The [Definition of Done](../qualification/definition-of-done.md) tracks acceptance; the [qualification sequence](../qualification-plan.md) governs execution.

IMPLEMENTED means present in source. VERIFIED means observed under named conditions. QUALIFIED requires the applicable milestone and target evidence. PLANNED has no operating claim. BLOCKED names a prerequisite. NOT_APPLICABLE needs a scope reason. See [measurements](../../results/STATUS.md) and [limitations](../../results/COVERAGE.md). Only the rc15 macOS arm64 baseline described in the A18 review is qualified.

## Decision policy

BC-05 owns policy. In rc9, artifact and package checks propose dispositions. audit.decide selects the first applicable row across **all** findings; it retains a separate incomplete flag even on BLOCK. Reporters consume that result.

| Order | Condition | Exit |
|---|---|---|
| BLOCK | Security-critical invalid structure, verified artifact mismatch or other policy-defined blocking evidence. Recommend against use; no enforcement or claim of intent. | 20 |
| INCOMPLETE | A mandatory check lacks usable evidence, including missing inputs, failed isolation, unsupported representation, timeout or mutation. | 30 |
| REVIEW | Unresolved suspicion, anomaly or unavailable independent trust reference without a higher disposition. | 10 |
| PASS | All applicable required checks and trust comparisons succeeded, no unresolved finding. Only valid within recorded scope. | 0 |

Initialization or infrastructure failure (40) takes precedence. Otherwise use the highest decision above across packages, not the largest integer. Successful administrative operations (0) do not approve models. Invalid argparse syntax (2) is not an assessment.

## Full inspection contract

Require stable file identity, complete SHA-256, streaming signature checks, bounded YARA prefix, applicable indicators, package completeness, provenance disposition and explicit coverage. Verify isolation before launching reviewed checks. Do not equate prefix scanning with whole-file YARA. Additional requirements depend on the artifact:

| Input | Required evidence and limits |
|---|---|
| GGUF weights | Directory, metadata, bounds, alignment, padding and regions; templates, Radar and reviewed ModelAudit result; supported numerical checks. Vocabulary-only directories do not establish weight coverage. |
| Safetensors including MLX | Official parser plus bounded region, shape, dtype and shard validation; ModelAudit; numerical coverage including supported affine descriptors. Unknown packing is not a float array. |
| NPY / NPZ | Bounded header, spans and applicable numerical and static checks for NPY. Stream NPZ members within limits; partial archive checks do not certify every tensor. |
| ONNX, pickle and PyTorch archives | Reviewed static checks only, archive constraints where applicable. Independent numerical coverage unavailable; retain gap even on a clean scanner result. |
| Configuration, indices, source and templates | Bound input, check references, code-loading indicators, instructions and applicable template hashes. No tensor tests on text. Unresolved effective selection is a gap; a sidecar alone cannot approve weights. |
| HF snapshots, Ollama manifests and adapters | Keep membership and revision context, reconcile declared shards or layer digests and apply underlying format requirements. Missing, unfinished or unknown inputs stay visible. |

FULL numerical coverage examines all applicable values; SAMPLED records bounded selection and extent, not full coverage. NOT_PERFORMED and UNSUPPORTED cannot satisfy applicable requirements. Non-applicable checks need a format reason. Failed checks are not negative evidence. Optional online comparison requires explicit opt-in and an approved independent reference; optional investigation requires authorized evidence. Neither substitutes for inspection.

Default and --full request fresh checks. --new may reuse matching metadata under compatible policy and unchanged package scope; label reuse, preserve gaps, retry transient failures and invalidate on material changes or pending probes. QUICK prioritizes urgent signals (NOW), outstanding verification (BEFORE_USE) or no new signal (NO_NEW_SIGNAL). Escalate urgent signals immediately and outstanding verification before use. No quick approval. TARGETED (1.1 development) separates current, stale and unverified properties. It checks sidecars, not weight content, and cannot grant approval.

## Reconciliation against rc9

- Documentation correction: rc15 engineering rechecks preceded the experimental 1.1 TARGETED command.
- Acceptable implementation difference: contexts share dictionaries and functions. Workers suggest dispositions; reports and SQLite receive the same assessment rather than requiring a database reread.
- Implementation defects corrected in rc10: blocking findings could mask missing checks, empty scanner results could appear successful, and review truncation lacked a gap. Confidence now follows evidence rather than disposition (A10–11, T120–123).
- Planned improvement: move remaining host assumptions behind small adapters and include verified platform capabilities in reuse decisions. No alternative host policy.
