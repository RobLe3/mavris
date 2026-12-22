# MAVRIS

**Model Artifact Verification, Risk and Integrity Scanner** · *Verify before you infer.*

**MAVRIS is a local security scanner for AI models.** Before you load a
download into a chat app or give it access to a coding agent, check what
came with it. MAVRIS reads the files without running the model. It shows
you what looks suspicious, what changed and what it couldn't verify.

[Install](#install) · [Check a model](#check-one-model) · [Compare tools](#how-mavris-compares) · [Read a report](#read-the-result) · [Advanced use](#advanced-use)

> **Private preview · 1.1.0.dev18** — Apple Silicon first. Use a disposable
> account for preview builds. No public installer or package is available.
> Already using the qualified Mac baseline? Keep it and [start here](#check-one-model).

## What can I check?

| Your question | What MAVRIS shows you |
|---|---|
| What models are on this machine? | Local packages from tools such as LM Studio, Ollama and Hugging Face, including shared files and incomplete downloads. |
| Did the download arrive intact? | Missing pieces, invalid weight layouts and exact file comparisons when you supply a trusted reference. |
| Could the model ask my agent to do something unexpected? | Suspicious chat instructions, custom code references and signs of hidden executable content. |
| What changed since last time? | New or changed files, earlier findings and which checks need repeating. |
| Did a suspicious action actually happen? | With explicit investigation, relevant local records. An instruction alone is never evidence of execution. |

MAVRIS supports GGUF and Safetensors, including MLX packages. Checks vary
by format. [See the coverage table](#format-coverage) for other file types.

## Check one model

Run these commands in Terminal after installation. Replace the example
path with the model folder so the audit includes its settings and templates.

```sh
mavris --doctor
mavris --quick --model "/path/to/model"
mavris --full --model "/path/to/model"
```

**Doctor** checks your installation. **Quick** prioritizes what to inspect
and deliberately exits with code 30, even when it finds nothing new.
**Full** reads the complete files for hashing and reports the coverage of
each check. Run it before first use. Open the local HTML report at the
path printed in Terminal to see the evidence.

![Example full audit: MAVRIS groups local files, runs static checks and recommends BLOCK when the full SHA-256 differs from a trusted reference.](docs/assets/mavris-workflow.svg)

## Read the result

| Decision | What it means | What to do |
|---|---|---|
| **BLOCK** | Strong evidence of a serious problem, such as a verified digest mismatch. | Don't load the package. Check the source, revision and any coverage gaps. |
| **INCOMPLETE** | A required check couldn't finish. | Inspect the missing files, permissions or scanner failure and retry. |
| **REVIEW** | A finding or missing trust reference needs your judgment. | Read the flagged evidence before connecting tools. |
| **PASS** | Required checks passed within the reported scope. | Check the scope and reassess after changes. |

The example above shows **different bytes**, not proof of malware. Check
that the reference is for the same revision and quantization. MAVRIS never
blocks another app from loading a model. Even a matching digest cannot
rule out a trained backdoor or predict how a model will behave with tools.

**Using an “abliterated” or “obliterated” model?** The label alone doesn't
establish maliciousness. [Check the exact variant](#reading-the-evidence-for-a-modified-model)
and review its custom code separately.

## How MAVRIS compares

MAVRIS uses selected checks from both projects below. Choose based on
what you want to learn.

| Tool | When to use it |
|---|---|
| [GGUF Radar](https://github.com/Root0ne/gguf-radar) | You want to inspect a GGUF file for hidden content or a poisoned chat template. |
| [Promptfoo ModelAudit](https://www.promptfoo.dev/docs/model-audit/scanners/) | You need a format-specific scanner across a range of model files, including PyTorch, pickle and ONNX. |
| **MAVRIS** | You want to review the whole local package, compare it with a trusted source, and keep a record of what changed across downloads. |

For example, the weights might match yesterday's copy while the chat
template has changed. MAVRIS can check the changed text first, show which
earlier results are stale and tell you when the weights need a fresh check.

<details>
<summary><strong>What did the comparison actually show?</strong></summary>

On Apple Silicon, MAVRIS dev17 flagged all six planted signals and raised
no false alarms on six paired controls. The tested upstream checks together
flagged three signals. They missed one suspicious instruction. The other
two checks, a non-finite weight and a trusted digest mismatch, were outside
the interfaces we tested. We did not count those as missed detections.

The extra work took time: 9.24 seconds for MAVRIS versus 3.30 seconds for
the combined upstream checks on the first pass. The workloads were different.
These were tiny, familiar test files, not a representative sample of real
downloads. This is not a ranking of the complete products.

[See all cases, exact versions and repeat results](results/comparison-dev17.md)
· [Read the test method](tests/comparison/README.md)

</details>

## Install

There is no public package. Do not install an unverified namesake.
For the **Apple Silicon preview**, use a clean, non-administrator account
with CPython 3.12, `venv`, `ensurepip`, macOS 15 or later, `sandbox-exec`
and `/bin/ps`. Allow at least 700 MiB of free space plus room for upgrades.
These are prerequisites, not a claim that every macOS version was tested.

From a **reviewed private checkout**, run:

```sh
./install.sh --dry-run
./install.sh
export PATH="$HOME/.local/bin:$PATH"
mavris --doctor
```

Setup downloads hash-pinned dependencies and builds locally after you
confirm. It does not scan models. The PATH change lasts for this shell.
If doctor fails, [troubleshoot the installation](docs/experimental-setup.md#troubleshooting-and-recovery)
rather than disabling protections.

<details>
<summary><strong>Platform prerequisites, offline setup, upgrades and removal</strong></summary>

| Target | Prerequisites beyond CPython 3.12 with venv and ensurepip | Status |
|---|---|---|
| macOS ARM64 | macOS 15+, sandbox-exec and /bin/ps | Experimental; rc15 source alone qualified on 27.2.1 |
| Linux ARM64 | glibc 2.28+, procfs, Landlock ABI 3+, libseccomp.so.2 recognizing fchmodat2 | Experimental; Debian 13 container only |
| Intel Mac, Linux x86-64, native Windows | No qualified installer | Not tested; do not substitute another architecture or WSL |

Allow at least 700 MiB free in the installation and temporary locations,
plus space for retained environments. The installer does not install Python.
Use python.org on macOS or your distribution's CPython and venv packages
on Linux. No inference runtime is required.

**Offline archive.** Select the matching file below. Compare the output
with the independently obtained [private checksum record](docs/licensing.md#dev18-packaging)
**before** extracting into a new private directory. Stop on any mismatch.

    # macOS
    shasum -a 256 mavris-1.1.0.dev18-macos-arm64-experimental.tar.gz
    # Linux
    sha256sum mavris-1.1.0.dev18-linux-arm64-experimental.tar.gz

Open the extracted directory in Bash or Zsh. Keep its contents unchanged.
The archive supplies the application, scanner wheels, rules and defaults.
Use the following commands there. No model scan starts during setup.

    ./install.sh --dry-run
    ./install.sh --yes
    export PATH="$HOME/.local/bin:$PATH"
    mavris --doctor
    model-audit --history

Omit --yes to confirm interactively. On a fresh account, history should
be empty. If doctor fails, stop. Do not remove protections to get a pass.

**Private source checkout.** With authorized Git access, clone
`https://github.com/RobLe3/mavris.git` and check out the reviewed revision.
The same setup commands in the repository instead fetch pinned dependencies
from files.pythonhosted.org and build locally. For a prepared offline
checkout, replace the install line with the following command. The directory
must contain every approved runtime wheel for your platform.

    ./install.sh --yes --offline --wheelhouse /path/to/wheels \
        --wheel /path/to/mavris-1.1.0.dev18-py3-none-any.whl

**Maintenance.** From the verified archive use one operation at a time:
`./install.sh --upgrade`, `./install.sh --repair` or
`./install.sh --uninstall`. For checkout-based offline maintenance repeat
the wheel and wheelhouse arguments. Keep the same account and prefix.
Uninstallation keeps the registry, settings and reports by default.
Repair cannot restore a lost registry. Stop all audits before backup or
maintenance. Save a private copy of the complete state directory first.
Do not merge registries or copy a database while it is in use. See
[recovery, removal and troubleshooting](docs/experimental-setup.md).
The archive includes this guide; repository-relative links to supporting
documents require the matching private checkout.

</details>

## Everyday commands

| I want to… | Command |
|---|---|
| List local packages without assessing them | `mavris --inventory` |
| Triage known stores without reading every weight | `mavris --quick` |
| Check new or changed packages | `mavris --new` |
| Run a fresh audit across discovery roots | `mavris` |
| Review findings and prior runs | `mavris --findings` · `mavris --history` |

`--new` can reuse prior results based on metadata. It is not a fresh
integrity check. Use `--full` to rehash. Online provenance is opt-in and
requires a trusted upstream reference. No file is repaired or quarantined.

## Advanced use

Open the section that matches your question. The [short guide](docs/README.md)
walks through one package; the [architecture](docs/architecture/README.md)
explains how evidence becomes a decision.

<details>
<summary><strong>When should I escalate a quick check or inspect only sidecars?</strong></summary>

## Choose the inspection depth

Start with `mavris --quick` for triage. It searches known application stores and configured roots, not all of home. For a single package use `mavris --quick --model "/path/to/package"`. The fast path reads the first and last 64 KiB of a weight file; for text the prefix expands to 512 KiB. It checks simple file and executable signatures, selected instruction patterns, known full-file digests only when every byte fits, and compares metadata and window hashes when available. It cannot see interior changes outside those windows or replace structural analysis. Sampled fingerprints are not trusted reference hashes.

* **NOW**: prioritize full inspection of a changed window, suspicious pattern, source, unsafe format, inaccessible artifact, or previously blocked package. A lead is not a diagnosis.
* **BEFORE_USE**: new or changed package without a signature alert. Run a full audit before first use or reuse after changes.
* **NO_NEW_SIGNAL**: no new quick lead. Prior restrictions remain, including unresolved coverage. Never use this as permission to connect tools.

The HTML report puts NOW first and shows the reason next to each package. A changed window, a small-file digest mismatch or a failed read stays urgent across repeat screens and forces a fresh attempt with `--new`, even if the filesystem metadata still matches. Other leads, such as a source file, may recur after review. Read the previous full decision separately.

Use `mavris --full --model "/path/to/package"` for escalation. Quick runs deliberately return 30 and remain separate from full audit history. They cannot populate a PASS or cause --new to skip a required full inspection.

### Packages without weights (1.1 development only)

In a snapshot, an explicit model directory or a configured root, discovery
looks for literal custom loader keys in the first MiB of config.json and
tokenizer_config.json. Elsewhere it requires a neighboring modeling_,
configuration_ or tokenization_ Python module. Escaped keys, late keys and
other layouts can be missed. The worker checks the configuration and local
source as data. A loader reference without weights cannot earn PASS.

In recognized package directories, full inspection also fingerprints
adjacent common archives, generic .bin files and selected extensionless
executable candidates. A header marker selects a file, not a verdict.
Unknown formats stay incomplete; no archive contents are implied checked.

### Targeted sidecar inspection (1.1 development only)

    mavris --targeted --model "/path/to/package"

Use a directory after a template or configuration change. This offline mode
hashes and inspects recognized text, source, index and manifest files using
the same static workers. Discovery can read signatures and file metadata.
No weight is handed to a scanner for full hashing or numerical inspection.
Embedded GGUF templates, cross-file consistency and effective runtime selection
need full inspection. The installed rc15 command does not offer this mode.

CURRENT means evidence obtained for that property in this run, not a clean
verdict. STALE means changes undermine previous evidence. UNVERIFIED means
no current assurance. The report lists the prior assessment and restrictions,
escalation reasons, and the next step. A focused check cannot approve a package.
Expect 30 for partial coverage or 20 for new blocking evidence. An earlier
BLOCK still applies even when this narrower check returns 30. Targeted results
have their own history and cannot replace full assessments. A pending signal
prevents --new from silently reusing the old approval until a new assessment.
Use --full --model on the same directory to reassess the entire package.

</details>

<details>
<summary><strong>All CLI options, exit codes, reports and cache behavior</strong></summary>

## Run

    mavris --doctor
    mavris --inventory
    mavris --model "/absolute/path/to/model"
    mavris --new --online
    mavris --full
    mavris --root "/Volumes/LocalDisk/models"
    mavris --all-local
    mavris --investigate --model "/absolute/path/to/model"
    mavris --findings
    mavris --history
    mavris --update-rules

### CLI reference · development build

Choose at most one mode. Use complete option names. Invalid syntax exits 2
before discovery. An empty shell variable is not a valid model path.

| Mode | Effect |
|---|---|
| --help, -h | Print usage without opening state. |
| --doctor | Check the installation and controls; may initialize private state. |
| --history | List recorded runs. |
| --findings | Show outstanding assessment findings, including later targeted findings. |
| --inventory | Record discovery, not security approval. |
| --quick | Record offline triage; no investigation, online lookup or extended local sweep. |
| --targeted | With --model DIR, record offline sidecar checks only. |
| --new | Inspect changes; report eligible metadata reuse. |
| --full | Rehash and reassess even when cached evidence exists. |
| --update-rules | Verify local rules and initialize the bundled snapshot if absent; with both --rules-file FILE and --rules-sha256 HEX, install a separately approved complete replacement supplement. |

| Modifier | Scope |
|---|---|
| --model PATH | One file or package directory. Do not combine with extra roots. |
| --root DIR | Add a local directory; repeatable. This does **not** restrict discovery to that directory. |
| --all-local | Extend regular discovery to shared local locations. |
| --online | Allow configured public reference requests during fresh, full or incremental checks only. |
| --investigate | Correlate findings with authorized evidence during fresh, full or incremental checks. |

Administrative modes do not take scan modifiers. Inspection writes local
evidence, never repaired models. The rule update is local and never fetches a feed.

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

Full and incremental reports label each finding **new**, **repeated** or
**reused**. The comparison uses the preceding assessment of the same logical
package, not inventory or QUICK. It compares identifier, artifact, location,
explanation, disposition, severity, confidence and historical status. Duplicate
occurrences count separately. A finding not observed again is not necessarily
resolved: scope or coverage may have changed. Reuse never counts as a new
observation. Progress counts completed fingerprints or quick samples, not all
filesystem or scanner I/O.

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

Both commands live in `~/.local/bin`. If this directory is not on PATH, use
`"$HOME/.local/bin/mavris"`. No alias is required. Existing installations
keep state and their dependency environment at `~/.local/share/model-audit/`.
New macOS installations use `~/Library/Application Support/mavris/`.
Linux uses `$XDG_DATA_HOME/mavris/` or `~/.local/share/mavris/`.
Managed dev16 and later installations check the enrolled directory and database
file identity before opening audit history. If a command reports a binding
mismatch, check HOME and, on Linux, XDG_DATA_HOME against the installation
environment. Restore the original location and database file before retrying.
A copied database can have a different file identity even if its contents
match. Do not edit the binding markers or use repair to adopt another
registry. Automatic re-enrollment and migration are not supported.

All layouts contain config.toml, registry.sqlite3,
reports/RUN.json and reports/RUN.html. Treat these as sensitive. Do not commit them.
SQLite stores one immutable model result per run with JSON check, evidence, reference
and incident records. Views: artifacts, findings. A started run without a finish
record is not a successful audit. Hash byte counts cover completed worker fingerprints,
not reads by separate parsers, discovery or the OS.

</details>

<details>
<summary><strong>Modified models and custom Python code</strong></summary>

### Reading the evidence for a modified model

The assessment separates model files, executable sources, other
sidecars, vocabulary and unclassified files. A matching config does not
authenticate the weights. Check the numerical scope and compare each
shard to the exact distributed variant, not its parent model. Conflicting
configured and online digests do not count as verified. Resolve the
disagreement before use, even if the configured digest matches locally.

JSON records these counts in assessment.component_evidence. A historical
or mixed result is not fresh authentication. TARGETED lists earlier
finding IDs separately and leaves weights outside scope. A matching
digest does not establish how the model handles instructions or whether
it should have shell access. No inference is performed to test behavior.

### Understanding custom model code

In dev12 the terminal, JSON assessment and HTML report explain the existing
decision. They distinguish simple configuration references to sibling
Python files, one hop of relative import markers, and files with no observed
link. The last category can include independent utilities but is not proof
that a file is unreachable. These are lexical observations, not an import
graph or a record of what ran. Computed and nested references can be missed.
Only an independent matching reference supports byte identity. A model
name, including labels such as abliterated, is not a detection rule.

Use `mavris --targeted --model /absolute/path/to/package` to review
sidecars. Check the recorded source roles and unresolved references,
then compare the specific files to a reviewed immutable upstream revision.
Keep tool access disabled while the evidence is incomplete. A targeted
report does not verify weights, package completeness or behavior.

</details>

<details>
<summary><strong>Configuration, trusted hashes and online provenance</strong></summary>

## Configuration and trust

Windows discovery has a development-only path filter. It has not been
tested on native Windows. The application still refuses Windows audits
before opening the registry.

In dev13 discovery reads each supported settings file once (1 MiB maximum,
8 MiB for the LM Studio index). LM Studio matching uses that same snapshot.
OpenCode JSONC accepts line and block comments, but otherwise requires strict
JSON, without trailing commas. Missing optional settings are skipped. Duplicate
keys, malformed files and oversized snapshots leave discovery incomplete;
MAVRIS does not recover paths by searching the raw text.

Set roots to an array of absolute local paths. Home discovery is best effort;
see scope.excluded and scope.errors. Avoid network, cloud-synced and private roots.
The dev12 wheel includes an offline JSON pack verifier. Run
`python -IB -m mavris.verify --help` with the locked environment’s Python.
Verification does not import content, grant trust or change audit decisions.
In dev12, if a test registry already contains explicitly approved, active
packs, the auditor verifies them before use. QUICK checks signed whole-file
digests only when it reads the entire file. FULL and TARGETED check applicable
JSON indicators and restricted YARA rules on complete sidecars in scope.
No candidate pack or trust key is bundled. The experimental wheel provides
`mavris signatures --help` for offline administration on a fresh isolated
installation. Never use development packs with the rc15 registry.

After `mavris --doctor`, use `mavris signatures list` for active receipts
and gaps. `mavris signatures reassess` compares active rules with local
history, not current files. Only use independently authenticated public
keys. Never supply a private key. Pinning a scope with no active release
adds a coverage gap. No command fetches a key or activates a staged pack
automatically. Keep the reviewed directory and the independently approved
manifest digest separate. For synthetic test content only:

    mavris signatures pin PUBLISHER PACK PUBLIC_KEY_HEX
    mavris signatures stage PUBLISHER PACK /absolute/path/to/pack
    mavris signatures history PUBLISHER PACK VERSION

Stop and review content, scope, controls, rights and provenance. The
following commands record distinct owner decisions. They do not perform
the human review. Bind each to the exact manifest SHA-256:

    mavris signatures validate PUBLISHER PACK VERSION MANIFEST_SHA256
    mavris signatures approve PUBLISHER PACK VERSION MANIFEST_SHA256
    mavris signatures activate PUBLISHER PACK VERSION MANIFEST_SHA256

Use `revoke PUBLISHER PACK VERSION MANIFEST_SHA256` under the same prefix
to withdraw the release, or `withdraw` with the same arguments and an
additional indicator ID to veto one predicate. Neither restores a previous
version. Use `rotate PUBLISHER PACK NEW_PUBLIC_KEY_HEX OLD_KEY_SHA256` only
after independent key verification. Rotation revokes outstanding content.
For restricted YARA, `stage-yara PUBLISHER PACK DIRECTORY MANIFEST_SHA256
CONTROLS` requires separate attribution and inert controls. See the
[operator guide](signatures/README.md#offline-management) before use.
The command returns 0 for administrative success, not model approval;
invalid syntax returns 2, rejected operations 40. Recheck history after
an interruption before repeating a transition.

After an applicable signed JSON update, `--new` can compare new predicates
against existing evidence. A complete non-match can retain an earlier
decision without reading the weights. This is metadata-based reuse, not
fresh verification. A match or missing evidence triggers inspection of
the affected package. An isolated YARA update can recheck just the
applicable sidecars when no previous YARA hit needs review. Use
`--full` to rehash.
Keep development registries separate from installed state.

Development dev12 checks macOS ARM64 mount flags before accepting roots and
rejects indirect cache links. This snapshot cannot prevent a mount change
during discovery or guarantee that filesystem metadata never triggers I/O.
Missing or excluded explicit roots count as coverage errors even when another
package passes. Relative --root arguments are interpreted from the working
directory. Optional application defaults that do not exist remain notes.
--all-local adds /Users, /Applications, /opt and /usr/local on macOS;
on Linux it adds /home, /opt and /usr/local. Neither covers the entire disk.

In the installed config.toml edit the existing top-level keys, rather than
appending duplicate keys. Start with the following defaults. To add a
known store, replace the empty roots array with an array of absolute local
directory names. The timeout is per worker in seconds (1–86400). Run
`mavris --doctor` after editing. Keep the file private to the account.

    roots = []
    timeout = 3600
    header_mib = 16
    sidecar_mib = 32
    log_files = []

A temporary root or invalid path is not a substitute for an empty list.
Use `mavris --inventory --model "/path/to/package"` to check a single
directory before requesting security inspection.

Use the package directory for a sharded model. Discovery retains a standard
Safetensors or .bin weight index even when all weights are nested or missing.
An index can associate files already found under that root, not request reads
elsewhere. A bare nested Safetensors group covered in full by one parent is
reported with that parent. An excluded additional_chat_templates directory
prevents full approval. Pass the parent directory rather than an individual
nested shard to include its package configuration.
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
For exact runtime indicator comparisons, use an optional TOML table
`[runtime_versions]` with one quoted version per runtime key. Without
that declaration there is no runtime-version assessment. A match does
not prove loading, exploitation or malicious intent.

### Optional upstream template comparison

Within an artifact reference add the following inline table on one line:

    upstream = { repo="public-publisher/base", revision="<40 lowercase hex commit>", filename="tokenizer_config.json" }

With --online the auditor requests the named public config from the pinned
revision (also supports chat_template.jinja and chat_template.json), without
redirects, using a 2 MiB response limit. Radar extracts the templates. Compare
exact text digest sets, not just model names. Different text is a review item;
a matching set does not establish template selection or equivalence of weights.

</details>

<details>
<summary><strong>Was a suspicious instruction actually executed?</strong></summary>

## Incident evidence

With --investigate, recent top-level .log files in selected LM Studio, Ollama
and OpenCode log directories are checked for matching artifact paths or hashes
near load language. These references can be leads only. Structured execution
confirmation requires explicitly configured trusted exports. Native shell,
Git, endpoint security and unified logs need a relevant scoped export; the
auditor does not collect them wholesale.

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

</details>

<details>
<summary><strong>Supported formats, numerical checks and sampling limits</strong></summary>

## Format coverage

| Discovered input | Structure and static payload checks | Templates | Numerical checks |
|---|---|---|---|
| GGUF, including projections and split files | GGUF directory and regions, Radar, prefix YARA and streaming signatures | Embedded and adjacent | Supported tensor types only |
| Safetensors, including MLX and adapters | Official parser, byte ranges, index consistency, selected ModelAudit checks | Adjacent | Supported floats and recognized packing only |
| Hugging Face snapshots and Ollama packages | Validated cache links or manifest relationships; inner format determines coverage | Package text and recognized layers | Depends on inner weights |
| PyTorch and pickle candidates, including relevant .bin files | Partial static serialization and archive checks; never unpickle | Adjacent if associated | No general weight analysis |
| NumPy NPY and NPZ | Bounded headers and archive checks; NPZ coverage incomplete | Adjacent if associated | Supported arrays only |
| ONNX | Partial static structure; no inference | Adjacent if associated | Not independently verified |
| Recognized source, configuration and unknown binary sidecars | Text and code indicators where applicable; unknown formats remain incomplete | Recognized text only | Not weight validation |

Full worker fingerprints can be compared with independent SHA-256 references
for each included file. Manifest consistency alone is not publisher
authentication. Shard and adapter coverage depends on the package layout.
A model role such as embedding or reranking does not determine file format.
No universal loader, numeric decoder or arbitrary nested archive expansion
is implied.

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
Layer dictionaries must declare their own width and group size. Disabled layers,
malformed modes and foreign quantizers do not inherit affine defaults.
Unsupported references and
distribution comparisons are not evidence of ordinary or safe behavior.

For a single configuration, template or source file, pass its path to --model.
The worker checks the selected sidecar only. No weights are assessed, so this
cannot issue PASS. The separate sidecar_mib limit defaults to 32 MiB; the
16 MiB default header_mib still applies to Safetensors headers. Both settings
are bounded at 64 MiB. Scanner output includes failed check names, skip counts
and bounded outcome identifiers; an inconclusive external scan remains a gap.

</details>

<details>
<summary><strong>Threat model, isolation and detection limits</strong></summary>

## Threat model and decisions

Treat the weights, tokenizer, templates, configuration and source as
untrusted data. A local digest identifies bytes. An independent reference
can establish a match to a distribution. Neither establishes that the
model behaves safely. Trained backdoors, novel instructions, payloads
outside inspected regions and missing historical events can go undetected.

Severity describes potential impact. Confidence describes how strongly
the evidence supports the finding. For example, an inert template fixture
with a credential disclosure instruction in chat_template.jinja can produce
LMSCA-TPL-001. A tool-enabled runtime could expose data. Without execution
records, historical execution is unknown, even with high confidence that
the instruction exists. Compare the trusted template and investigate only
relevant authorized traces.

Discovery → package grouping → sequential isolated static checks and digest
comparison → MAVRIS policy → SQLite and escaped JSON/HTML reports.
Host adapters supply paths, file identity, worker controls and evidence
sources. Upstream scanners provide observations, not the package verdict.
See [security reporting](SECURITY.md) and [release notes](RELEASE_NOTES.md).

## Implementation and limits

GGUF Radar supplies the maintained parser, local scan and Jinja AST analysis.
When a parsed GGUF directory contains an unknown quantization type, MAVRIS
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

Before a full or incremental run launches workers, MAVRIS tests a disposable
marker outside and inside the profile. Both must read the selected marker.
Only the unrestricted control may read the sibling marker, write a marker,
bind an ephemeral loopback socket or fork. No outbound connection is made.
In dev6 the unrestricted control must also be able to open the existing
marker for update and change its mode. The restricted worker must fail
both operations. Linux requires libseccomp to recognize fchmodat2.
A loopback test does not verify every network operation. Reports distinguish
tested restrictions from broader profile requests and record worker outcomes
and sampled RSS.

In dev6 each full or targeted worker checks the open descriptor and pathname
against the dispatched device, inode, size and nanosecond modification and
change times before and after inspection. A mismatch invalidates the result.
These snapshots cannot exclude a transient replacement between checks,
especially in third-party readers that reopen a file by name.

The doctor and audit compare the release lock's SHA-256 with the pinned value
and check all locked package versions, including transitive dependencies.
This checks installed version metadata, not every installed file. A mismatch
or failed isolation control stops worker launch and reuse of prior approvals.
The doctor fails with 40; an affected assessment is INCOMPLETE (30).
For installed wheels, doctor also compares the MAVRIS package files
against SHA-256 entries in the installed RECORD, checks private state
permissions and runs SQLite quick_check. This detects drift, not tampering
with both files and metadata. It does not authenticate the interpreter,
bytecode, launchers or every dependency file. Source checkouts have no
wheel RECORD. Startup checks do not qualify every model format.
Rebuild the approved environment rather than editing the lock. Quick and
inventory read dependency metadata without launching scanner workers.
The loopback-bind and fork controls run separately in tests/controls.py.
The LM Studio CLI inventory and supervisor are outside that child profile.
No assumption of safety against parser vulnerabilities or active local attackers.

</details>

## Release status

| Target | Evidence |
|---|---|
| Apple Silicon | The rc15 source deployment was qualified on macOS 27.2.1 with CPython 3.12.8. The 1.1 installer remains experimental. |
| Linux ARM64 | Experimental. Local Debian container tests do not establish support across distributions. |
| Intel Mac, Linux x86-64, Windows | No qualified installer. Do not substitute wheels from another target. |

[Platform evidence](docs/platform-support.md) · [Release criteria](docs/qualification/definition-of-done.md) · [Report a security issue](SECURITY.md)

<details>
<summary><strong>Performance, tests and verification</strong></summary>

## Performance and testing

The historical Mac ARM64 rc1 sweep hashed 256,850,831,327 bytes in
4,662.43 seconds across 195 candidate groups. The rc2 known-store QUICK
sampled 27,873,471 bytes in 1.75 seconds across 56 groups. These workloads
differ in discovery, scanner coverage and version. They cannot establish
a speedup. Neither byte count measures total I/O. See [measurements](results/STATUS.md)
and [matched inert comparisons](results/comparison-dev1.md).
For private development see [build and test evidence](docs/platform-support.md),
[release verification](docs/licensing.md) and the [acceptance ledger](docs/qualification/definition-of-done.md).

</details>

<details>
<summary><strong>Existing installations and legacy macOS setup</strong></summary>

MAVRIS was previously developed under the names `model-audit` and LMSCA.
The old command `model-audit` invokes the same implementation. Historical
versions, finding IDs such as `LMSCA-TPL-001` and reports are not rewritten.
The experimental distribution and Python namespace are `mavris`. A private
wheel also supports `python -m mavris`. No package has been published; do not
install an unverified namesake. See [private build verification](docs/platform-support.md#private-development-build).

## macOS source setup

**Legacy procedure only: check out 5754e7d first. Never run deploy.sh from development HEAD.**

Use a trusted checkout of [RobLe3/mavris](https://github.com/RobLe3/mavris)
with private repository access. This interim source installer targets macOS
arm64 with Python 3.12 and sandbox-exec. It does not publish packages or
automatically start a model scan. A release installer and offline wheelhouse
are not yet qualified.

**Existing rc9–rc15 installation:** from the checkout, run `sh deploy.sh` using
the existing verified environment. Do not initialize a new environment.
The script checks the previous launcher, registry integrity, rules, dependency
lock and exclusive audit lock. It refuses to replace unrelated commands or
choose between two registries. It stages code outside the state directory and
runs the doctor before activation. Stop if it reports an error.

**Fresh installation only** (requires network access to obtain approved
wheels; run from the checkout in a subshell):

    (
      set -eu
      umask 077
      base="$HOME/Library/Application Support/mavris"
      test ! -e "$HOME/.local/share/model-audit"
      test ! -e "$base"
      python3.12 -m venv "$base/venv"
      "$base/venv/bin/python" -Im pip install --only-binary=:all: --require-hashes -r requirements.lock
      sh deploy.sh
      "$HOME/.local/bin/mavris" --doctor
    )

Code is staged in `~/.local/lib/mavris/`. The `current` link selects one
implementation for both commands. The installation binding controls which
state directory is used. Do not delete the original state or venv. If rolling
back the initial rename, stop all audits first. Verify the saved launcher
`~/.local/lib/mavris/legacy-launcher.rc9` against the pre-rename Git revision,
then restore that executable at `~/.local/bin/model-audit` **by replacing
the symlink itself**, never copying through it. Remove only the new
`~/.local/bin/mavris` link after verifying its target. The original code and
registry are still in place. Do not remove historical reports or model files.

To run the regression suite in the prepared environment, set `base` to the
applicable state directory above, then run:

    "$base/venv/bin/python" -IB tests/test_audit.py
    "$base/venv/bin/python" -IB tests/test_evidence.py
    "$base/venv/bin/python" -IB tests/controls.py
    "$base/venv/bin/python" -IB tests/rules_cli.py

</details>

## Credits and licensing

MAVRIS combines [Root0ne's GGUF Radar](https://github.com/Root0ne/gguf-radar)
with selected static scanners from [Promptfoo ModelAudit](https://github.com/promptfoo/modelaudit).
ModelAudit is a separate upstream project, not the MAVRIS application.
Other components include [Safetensors](https://github.com/safetensors/safetensors),
[GGML](https://github.com/ggml-org/ggml), [YARA](https://github.com/VirusTotal/yara),
[NumPy](https://numpy.org/) and [ONNX](https://onnx.ai/). See [NOTICE.md](NOTICE.md)
for rule attribution and the Malspark research source, and [sources.tsv](sources.tsv)
for dependency provenance. No affiliation or endorsement is implied.

Original MAVRIS code is licensed under [Apache-2.0](LICENSE). Third-party
components retain their own licenses, including CC BY 4.0 for the Radar
YARA rules. See [third-party notices](THIRD_PARTY_NOTICES.md). This does
not clear experimental bundles for redistribution.
