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
| Other formats | Selected static scanner classes; no model import, inference or pickle deserialization as a validation strategy. | Incomplete structural or numerical checks can prevent PASS. Scanner failure remains visible. |
| Provenance | Offline reference comparison, manifest relationships, explicit immutable online lookup with mock controls, upstream text comparison. | No online claim for installed artifacts. File identity is not provenance of training or quantization. |
| Indicators | Published GGUF file hashes, pinned Radar YARA data and bundled rule activation. | Additional indicator types and verified incremental data updates. |
| Incidents | Bounded local runtime leads and configured trace correlation tests. | No historical investigation on this workstation. Native sources requiring exports, authorization and causality remain unresolved. |
| Security, resource limits and evidence | Lock, interrupted run reuse, sandbox controls, SQLite history, terminal/JSON/HTML reports, metadata-only reuse marked. | A child process is not a complete isolation boundary. Scanner read scope, memory enforcement, discovery cost and unusual metadata still need review. |
| Thorough versus quick | Separate modes, escalation, cache invalidation and blind-spot tests. | No rapid scan can establish full integrity. |
| Final acceptance | All original scenarios executed, targeted integration reruns recorded. | A current full inventory-wide reassessment and closure of remaining mandatory implementation gaps are outstanding. |

The initial full run used an earlier release. Read corrections and later targeted
rechecks in chronological order. A clean retest of one format cannot be applied
retroactively to the entire inventory.
