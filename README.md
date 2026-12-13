# model-audit · LMSCA 1.0.0-rc4

Static, sequential, local recommendations for macOS arm64. This is a release candidate,
not an authorization mechanism. It does not stop applications from loading models.
A trusted digest confirms byte identity with that release, not training safety or
equivalence between a quantization and its base model.

## Choose the inspection depth

Start with `model-audit --quick` for triage. It searches known application stores and configured roots, not all of home. For a single package use `model-audit --quick --model "/path/to/package"`. The fast path reads the first and last 64 KiB of a weight file; for text the prefix expands to 512 KiB. It checks simple file and executable signatures, selected instruction patterns, known full-file digests only when every byte fits, and compares metadata and window hashes when available. It cannot see interior changes outside those windows or replace structural analysis. Sampled fingerprints are not trusted reference hashes.

* **NOW**: prioritize full inspection of a changed window, suspicious pattern, source, unsafe format, inaccessible artifact, or previously blocked package. A lead is not a diagnosis.
* **BEFORE_USE**: new or changed package without a signature alert. Run a full audit before first use or reuse after changes.
* **NO_NEW_SIGNAL**: no new quick lead. Prior restrictions remain, including unresolved coverage. Never use this as permission to connect tools.

Use `model-audit --full --model "/path/to/package"` for escalation. Quick runs deliberately return 30 and remain separate from full audit history. They cannot populate a PASS or cause --new to skip a required full inspection.

## Run

    model-audit --doctor
    model-audit --inventory
    model-audit --model "/absolute/path/to/model"
    model-audit --new --online
    model-audit --full
    model-audit --root "/Volumes/LocalDisk/models"
    model-audit --all-local
    model-audit --investigate --model "/absolute/path/to/model"
    model-audit --findings
    model-audit --history
    model-audit --update-rules

No arguments means a fresh scan. Inventory does not grant approval. After interruption
use --new: matching metadata and policy can reuse committed results, including
unchanged format limitations (unsupported numerics, architecture or template selection).
Cached gaps retain their original status and exit code. This is **not** fresh
integrity verification. Read errors, scanner failures, timeouts, missing shards,
explicit investigations and configured online checks are retried. --full rehashes and reruns the checks. Exit 40 means
initialization or infrastructure failure, 20 block, 30 incomplete, 10 review, 0 pass
or a successful administrative operation. A block can also have incomplete coverage.
Check the gaps and source scope even when no suspicious records appear.

The launcher lives in ~/.local/bin. If needed, use the absolute path or add
`alias model-audit="$HOME/.local/bin/model-audit"` to your own zsh configuration.
Local state is in ~/.local/share/model-audit, including config.toml, registry.sqlite3,
reports/RUN.json and reports/RUN.html. Treat these as sensitive. Do not commit them.
SQLite stores one immutable model result per run with JSON check, evidence, reference
and incident records. Views: artifacts, findings. A started run without a finish
record is not a successful audit. Hash byte counts cover completed worker fingerprints,
not reads by separate parsers, discovery or the OS.

## Configuration and trust

Set roots to an array of absolute local paths. Home discovery is best effort;
see scope.excluded and scope.errors. Avoid network, cloud-synced and private roots.
--all-local adds /Users, /Applications, /opt and /usr/local, not the entire disk.
The scan does not infer a trusted upstream from model claims or blob filenames.
Offline verification requires independently checked references in the **installed**
config.toml. Example structure (replace placeholders):

    [references."/absolute/path/model.safetensors"]
    source = "independently verified release manifest"
    sha256 = "<64 lowercase hex characters>"
    repo = "public-publisher/public-model"
    revision = "<40 lowercase hex commit>"
    filename = "model.safetensors"

For online-only lookup omit sha256 and source. --online sends only explicitly
configured public repo and commit to huggingface.co via HTTPS, never local files,
names of local paths, tokens or logs. No redirects. Only matching LFS SHA-256
is accepted. Git IDs and Xet IDs are not byte hashes. A configured template_sha256
checks a trusted template fingerprint. No automatic upstream selection.
--update-rules installs the pinned local indicator snapshot, not an Internet feed.
See NOTICE.md for attribution and limits on applicability.

For --investigate set log_files to absolute paths of trusted local JSONL exports.
Each event must provide model_sha256, session, event and time. Use event load,
request, process_exec, file_write or connection. For request and execution supply
the same call_id and finding (e.g. LMSCA-TPL-001). Evidence is limited to the last
8 MiB per export. CONFIRMED refers to a matching recorded event, not compromise,
intent, authorization or proof that a model caused it. No matching evidence does
not exclude execution. Do not point the auditor at personal documents or secrets.

## Implementation and limits

GGUF Radar supplies the maintained parser, local scan and Jinja AST analysis.
ModelAudit is called through selected scanner classes, not the universal dispatcher.
Safetensors uses safe_open without loading tensors. ONNX uses the format library,
not an inference runtime. Static coverage of pickle, PyTorch ZIP, NumPy and ONNX
is partial. Unknown formats, unchecked numeric layouts and ambiguous template
precedence must not become PASS. YARA examines the bounded prefix; separate binary
header checks stream alongside SHA-256. A suspicious header or imperative is a
review lead, not proof of malware. Statistical samples cannot exclude backdoors.

Per artifact, the supervisor uses a timeout, a 1 GiB worker RSS watchdog (not a hard
cap), best-effort data limits, a 32 MiB result ceiling and a configurable header
budget. The parent holds discovery and report records in memory. sandbox-exec denies
network and writes for scanner children, but is not a VM or a read allowlist.
The LM Studio CLI inventory and supervisor are outside that child profile.
No assumption of safety against parser vulnerabilities or active local attackers.

## Reproduce

On macOS arm64 with Python 3.12 and sandbox-exec, from a trusted checkout:

    base="$HOME/.local/share/model-audit"
    python3 -m venv "$base/venv"
    "$base/venv/bin/python" -Im pip install --only-binary=:all: --require-hashes -r requirements.lock
    sh deploy.sh
    "$base/venv/bin/python" -IB tests/test_audit.py
    "$HOME/.local/bin/model-audit" --doctor

The deploy script installs this checkout's code and launcher; use only for a fresh
installation or intentional replacement. It preserves an existing config and registry.
The synthetic suite uses temporary directories and inert bytes, never downloaded models.

### Optional upstream template comparison

Within an artifact reference add the following inline table on one line:

    upstream = { repo="public-publisher/base", revision="<40 lowercase hex commit>", filename="tokenizer_config.json" }

With --online the auditor requests the named public config from the pinned
revision (also supports chat_template.jinja and chat_template.json), without
redirects, using a 2 MiB response limit. Radar extracts the templates. Compare
exact text digest sets, not just model names. Different text is a review item;
a matching set does not establish template selection or equivalence of weights.

With --investigate, recent top-level .log files in selected LM Studio, Ollama
and OpenCode log directories are checked for matching artifact paths or hashes
near load language. These references can be leads only. Structured execution
confirmation requires explicitly configured trusted exports. Native shell,
Git, endpoint security and unified logs need a relevant scoped export; the
auditor does not collect them wholesale.


## Numeric sampling

For GGUF the worker calls the pinned gguf.quants block decoder for Q4_0, Q4_1,
Q5_0, Q5_1, Q8_0 and Q2_K through Q6_K. It checks fp16 block scale and minimum
fields directly as well as reconstructed values. It never interprets packed
words as ordinary floats. For F16, BF16, F32 and F64 it checks the values directly.
Each artifact has a budget of 16,777,216 decoded values. Tensors receive a share
of the remaining budget in physical order, capped at 196,608 values per tensor,
rounded down to aligned blocks. Long tensors use first, middle and last windows.
See numeric.by_dtype for counts, numeric.supported_fraction for the fraction of
supported values checked, and skipped_tensors and unsupported_tensors for gaps.
For MLX, a declared affine U32 weight needs matching same-shard float scales
and biases. The sampler uses the [MLX affine packing convention](https://ml-explore.github.io/mlx/build/html/python/_autosummary/mlx.core.quantize.html)
(least significant bits first, groups of 32/64/128, widths 1/2/3/4/5/6/8).
It reconstructs only the selected groups. Missing factors, cross-shard triplets,
incompatible shapes, absent parameters, MXFP and other unrecognized packing
are not silently decoded as standard affine weights.
MLX affine shape checks use per-layer overrides. Unsupported references and
distribution comparisons are not evidence of ordinary or safe behavior.

For a single configuration, template or source file, pass its path to --model.
The worker checks the selected sidecar only. No weights are assessed, so this
cannot issue PASS. The separate sidecar_mib limit defaults to 32 MiB; the
16 MiB default header_mib still applies to Safetensors headers. Both settings
are bounded at 64 MiB. Scanner output includes failed check names, skip counts
and bounded outcome identifiers; an inconclusive external scan remains a gap.
