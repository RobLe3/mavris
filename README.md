# model-audit

Local Model Supply Chain Auditor · 1.0.0-rc9

Static, sequential, local recommendations for macOS arm64. This is a release candidate,
not an authorization mechanism. It does not stop applications from loading models.
A trusted digest confirms byte identity with that release, not training safety or
equivalence between a quantization and its base model.

See [qualification sequence](docs/qualification-plan.md) for the planned portable
release and setup gates. This checkout is still a macOS qualification candidate.

## Choose the inspection depth

Start with `model-audit --quick` for triage. It searches known application stores and configured roots, not all of home. For a single package use `model-audit --quick --model "/path/to/package"`. The fast path reads the first and last 64 KiB of a weight file; for text the prefix expands to 512 KiB. It checks simple file and executable signatures, selected instruction patterns, known full-file digests only when every byte fits, and compares metadata and window hashes when available. It cannot see interior changes outside those windows or replace structural analysis. Sampled fingerprints are not trusted reference hashes.

* **NOW**: prioritize full inspection of a changed window, suspicious pattern, source, unsafe format, inaccessible artifact, or previously blocked package. A lead is not a diagnosis.
* **BEFORE_USE**: new or changed package without a signature alert. Run a full audit before first use or reuse after changes.
* **NO_NEW_SIGNAL**: no new quick lead. Prior restrictions remain, including unresolved coverage. Never use this as permission to connect tools.

The HTML report puts NOW first and shows the reason next to each package. A changed window, a small-file digest mismatch or a failed read stays urgent across repeat screens and forces a fresh attempt with `--new`, even if the filesystem metadata still matches. Other leads, such as a source file, may recur after review. Read the previous full decision separately.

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

Read `primary_decisions` for mutually exclusive counts. `groups_with_gaps`
includes blocked candidates whose coverage is incomplete, as does the legacy
top-level `INCOMPLETE` count. `inventory_classes` separates partial downloads
from model candidates and unresolved entries. Do not equate any of these counts
with the number of runnable models. A separate partial download is still
inspected and can block the overall run.

Fresh comparisons report `changed_paths` only for differing valid hashes at
the same logical path. Added or removed paths, first available fingerprints,
lost fingerprints and paths still lacking a valid hash are separate fields.
Before rc8, changes in hash availability could also appear in `changed_paths`.
Neither a first local fingerprint nor repeated matching hashes prove authenticity.

A full GGUF inspection labels a tensor-free file with a nonempty string token
array as VOCABULARY_ONLY. Other tensor-free files are METADATA_ONLY. Neither
is a complete weight assessment. When several template sources have identical
SHA-256 digests, the package report records one distinct text, not a claim
about which file the runtime prefers. Divergent alternatives remain unresolved
unless the runtime choice is established. No template is rendered. Ollama
configuration, parameters, license and system text are not counted as templates.
Prompt and template layers get static instruction checks, not a Go AST verdict.
[Ollama 0.40.22](https://github.com/ollama/ollama/blob/v0.40.22/server/images.go#L793-L849)
can prefer embedded GGUF text depending on runtime settings and template
capabilities. Distinct alternatives therefore retain a coverage gap.

Coverage reasons are grouped by `coverage_class` in findings. Counts overlap:
a missing external reference and an unsupported layout can affect one package.
A ModelAudit parser disagreement is not a claim that a file is malicious.
Historical records retain their original version keys and finding identifiers.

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
--update-rules verifies the pinned snapshot and the latest approved supplement.
Use [the offline rule update guide](rules/README.md) to install a strictly validated
JSON supplement with an independently verified digest. No downloaded code or
Internet feed is used. Untrusted identity matches do not establish compromise.
See NOTICE.md for attribution and limits on applicability.

## Incident evidence

No retrospective search runs unless you request --investigate and the scan finds
a relevant issue. The default local runtime logs can yield leads, not proof.
For stronger evidence add absolute paths to trusted JSONL exports to log_files
at the top of the installed config. Never use untrusted model output as that export.
For optional additional leads use incident_sources. Example, with placeholders:

    log_files = ["/absolute/path/authorized-execution-trace.jsonl"]
    incident_sources = [
      {kind="endpoint",path="/absolute/path/authorized-endpoint-export.log"},
      {kind="shell",path="/absolute/path/scoped-history-excerpt"}
    ]

    [runtime_permissions]
    shell = false
    network = true

Runtime capabilities are optional owner declarations (shell, file_write, network,
tools, custom_code), never evidence of past grants. Allowed lead sources: shell,
git, unified, endpoint, agent, opencode, ollama and lmstudio. Select relevant
local log files, Git reflog/diff excerpts or approved text exports only. The tool
does not run Git hooks or collect system-wide history, conversation stores, or
unified logs wholesale. It looks for the exact artifact hash or path with relevant
activity. It stores source locations, recognized event types and selected timestamps,
not commands, log messages or raw session, call or event IDs. Use scoped sources:
a path match is weak evidence and absence cannot exclude activity.

A trusted JSONL record has model_sha256 (the exact inspected artifact digest),
session, event, and preferably an offset-aware ISO time and record_id. Event is load,
unload, request, denied, process_exec, file_write, connection or persistence_change.
Supply finding (e.g. LMSCA-TPL-001) and call_id on requests, denials and direct
events. Tool or model text that merely asks for execution is a request. Only use
process_exec for a directly recorded execution, not a plan or proposed command.
Each sidecar finding requires its own artifact binding: a weight digest alone
does not identify the sidecar used. Classification is per finding.

* UNKNOWN: no usable source, or relevant coverage is unavailable.
* NOT_OBSERVED: no match in the readable window. Not proof of absence.
* POSSIBLE: runtime lead or unlinked event.
* CORRELATED: load and request, or request and direct event, without a complete chain.
* CONFIRMED: a load, unique request and matching direct event, in that order, in
  the same export, session and loading epoch. A denial invalidates a pending call.
  Available timestamps must not contradict file order. Even this does not prove
  causality, intent or whether a specific action was authorized.

Windows are limited to the last 8 MiB per file, 64 KiB per record and 4,096
matching records. Offset references assume the source has not since rotated.
At most 100 records are included in each artifact report. Unreadable or changing
sources are recorded as gaps. Never supply password stores or secret files.

## Implementation and limits

GGUF Radar supplies the maintained parser, local scan and Jinja AST analysis.
When a parsed GGUF directory contains an unknown quantization type, model-audit
inspects available metadata and templates separately but does not guess tensor
sizes, infer trailing payload regions or claim a full scanner verdict.
ModelAudit is called through selected scanner classes, not the universal dispatcher.
Safetensors uses safe_open without loading tensors. ONNX uses the format library,
not an inference runtime. Static coverage of pickle, PyTorch ZIP, NumPy and ONNX
is partial. Unknown formats, unchecked numeric layouts and ambiguous template
precedence must not become PASS. YARA examines the bounded prefix; separate binary
header checks stream alongside SHA-256. A suspicious header or imperative is a
review lead, not proof of malware. Statistical samples cannot exclude backdoors.

For [NumPy array files](https://numpy.org/doc/stable/reference/generated/numpy.lib.format.html),
the worker accepts bounded literal shape, order and dtype fields, checks scalar
byte spans, and inspects little- and big-endian float16/32/64 values without
loading objects. Integer representations are not assumed to be floats. NPZ
streams stored and deflated arrays without extracting files. Limits include
10,000 header bytes, 256 members, 128 MiB per member, 512 MiB total expansion
and a 200:1 ratio. The selected ModelAudit 0.3.0 NumPy scanner expects NPY
magic. NPZ therefore stays INCOMPLETE even if numerical coverage is FULL.
ONNX uses ModelAudit's file-backed structural path. It omits raw tensor bodies;
whole-buffer detectors, full protobuf validation and independent ONNX numerical
checks are not credited. A structural parse alone cannot approve that model.

Per artifact, the supervisor uses a timeout, a 1 GiB worker RSS watchdog (not a hard
cap), best-effort data limits, a 32 MiB result ceiling and a configurable header
budget. The parent holds discovery and report records in memory. The macOS
[sandbox-exec utility is deprecated](https://keith.github.io/xcode-man-pages/sandbox-exec.1.html).
The scanner profile denies network, writes and forks. It restricts file data
reads to the selected artifact, worker, rules, interpreter, virtual environment,
Python library and specified runtime locations (including system libraries,
shared data and package-manager dylibs). It does not isolate all metadata,
IPC, inherited streams or runtime contents. It is not a VM.

Before launching scanners, a disposable marker check must read the selected
file and be denied both a sibling read and a write. Failure prevents scanner
launch and cache approval. Quick and inventory modes do not invoke scanners.
Reports record requested restrictions, actual controls, worker outcomes and
sampled RSS, not a claim that every restriction was tested on every artifact.
The loopback-bind and fork controls run separately in tests/controls.py.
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
