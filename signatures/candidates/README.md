# MAVRIS Intelligence · inactive review register

**2026-12-13 · PREPARED / PENDING_REVIEW. Do not install.** No approval,
trusted publisher signature or independent pack digest exists. These files
are outside app/, rules/ and the wheel and source allowlists. They must
stay out of releases. This inactive register records factual identifiers and
review notes, not upstream articles, vendor rule bodies or malware.

## Acquisition and deduplication

The baseline is six whole-GGUF hashes in rules/seed.json (Malspark),
four rules in rules/radar.yar and seven supplemental kinds in
[the legacy contract](../../rules/README.md). Neither bundled file changed.
The candidate JSON is a complete *draft* v1 replacement for an empty
supplement slot. Before any future approval, recheck the actual latest
supplement, merge all retained entries, check dispositions and choose the
next version. Never overwrite another publisher's work. The current CLI
does not enforce this register's review status.

| Primary source and date from page metadata | Scope | Result |
|---|---|---|
| [Rapid7](https://www.rapid7.com/blog/post/from-pth-to-p0wned-abuse-of-pickle-files-in-ai-model-supply-chains/) · 2025-07-01 | File IOC list | 4/4 SHA-256: three serialized files and one whole ELF, not a trailing region |
| [Pluto Security](https://pluto.security/blog/hugging-face-malware-campaign-load-mine/) · 2026-10-29 | IOC list | 15/15 SHA-256: preserve the two principal waves, related artifacts and probe separately |
| [Metano](https://metano.ai/resources/malicious-ai-models-malware) · 2026-11-30 | Table 2 | 2/2 SHA-256: model probes only, no infrastructure indicators |
| [ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face) · 2025-02-06 | nullifAI IOC table | 4/4 SHA-1, two contextual repository names |

Compared the supplied hexadecimal strings with the publishers' HTTPS
pages, including adjacent filename or repository and file class. This
verifies the transcription, not the underlying bytes or intent. No samples
were acquired. All 25 fingerprints matched. None duplicate another supplied
fingerprint or a bundled seed. Zero rejected. See review.json for expected
types, campaign context and the four **unsupported** SHA-1 values. Retain
these for REVIEW only, never authenticity. If adopted later, compute SHA-1
during the same full read only where necessary. Never infer it from SHA-256.

The pending supplement passes app/indicators.py validation. For the 21
whole-file entries, format any avoids relying on the claimed extension.
It does not expand discovery. A simulated exact match under today's policy
would block only the four Rapid7 entries; the other 17 and two repository
matches would prompt review. These are proposals, **zero approved BLOCK,
zero approved REVIEW and zero activated**. A repository does not establish
revision identity. Isolated matcher controls exercised all 23 cases with
synthetic records and one unrelated digest, not a production import.

In dev4, T144–146 retain a weightless custom-loader example, exclude
ordinary configuration and tokenizer-only controls, and fingerprint adjacent
source, generic binary, archive and ELF-marker fixtures. A separate synthetic
whole-file indicator produced BLOCK **with** incomplete format coverage.
The marker alone did not block. These tests cover scoped layouts, not
arbitrary disguised files, nested archives or every source-only repository.
See [discovery limits](../../README.md#packages-without-weights-11-preview).

The candidate test now checks the legacy import function in an in-memory
SQLite database only. Two identical test imports produced one row. A wrong
digest was rejected with the same prior data intact. The test-generated pin
checks plumbing, not authenticity. No production state is read or updated.

## External rule assessment

* [JFrog research](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/)
  (2026-11-24): the [publisher file](https://research.jfrog.com/hf-agent-self-exfil-hf_commit_exfil.yar)
  was retrieved as 1,698 inert bytes, SHA-256
  `5cf477bfe90a28ed9dd3f2d27086db7cb9b4b69bbca53b6c40f5b81841c77913`.
  HF_Model_Loot_Exfil_via_Commit_API targets sub-2 MiB source/serialization;
  HF_ChatTemplate_Jinja_SSTI targets sub-5 MiB templates. No module imports
  or includes found. Code examples and template tutorials can share markers.
  Evaluate complete small inputs only: a truncated buffer changes filesize.
  Overlap with source review and template scanning is plausible; incremental
  recall and runtime are unmeasured. No redistribution grant established.
  Neither compiled nor bundled.
* [AI DFIR Toolkit](https://github.com/depalmar/ai-dfir-toolkit/tree/c48e9aa0dc0eec9b9d7a89f5ab2ab833fff9cfbe),
  Raymond DePalma: checked the pinned tree, Git blob identities and SHA-256
  of both categories and LICENSE. See dfir-review.json. The repository
  [license](https://github.com/depalmar/ai-dfir-toolkit/blob/c48e9aa0dc0eec9b9d7a89f5ab2ab833fff9cfbe/LICENSE)
  is Apache-2.0. No specific exception was identified in selected files;
  reuse review remains pending. Model supply chain: eight detection files,
  **8 YARA + 9 Sigma + 8 Suricata**, not 25 YARA. Pickle rules overlap
  static opcode checks. Keras requires separate applicability and coverage.
  Repetitive prompt suffixes can be legitimate tokenizer data. Cache writer,
  token and hash events are leads for authorized traces only. No Suricata
  integration, downloaded rule activation or upstream setup execution.
* [GGUF Radar](https://github.com/Root0ne/gguf-radar/releases/tag/v0.2.0):
  at ef52e5ecb7084f8c9f7f2b9baeb826e7c2d2d597 the upstream supply-chain
  YARA file was byte-identical to the pinned copy. Preserve the original
  attribution in [NOTICE](../../NOTICE.md); do not add a duplicate.
* [ModelAudit](https://www.promptfoo.dev/docs/model-audit/scanners/):
  MAVRIS uses selected scanner APIs, not every documented feature.
  The source branch in app/worker.py flags source and dynamic process/code
  references, not this new conjunction. The approved integration has no
  standalone ModelAudit source condition for a matched comparison. A
  companion release is not a scanner upgrade. No new dispatcher enabled.

## Original experimental rule

This is a MAVRIS co-occurrence heuristic, not JFrog's rule. Restrict any
future use to complete model-associated source/configuration at most
8 MiB. It cannot prove data flow, execution or compromise. Maximum REVIEW.
The filesize predicate does not eliminate the cost of scanning large input;
reject ineligible regions before dispatch. No tensor scans.

Run `python3.12 -IB tests/signature_candidates.py` in the locked environment.
For both source controls add `--bert-source PATH` pointing to an inert
[Transformers BERT source file](https://github.com/huggingface/transformers/blob/v4.57.1/src/transformers/models/bert/modeling_bert.py)
at the exact SHA-256 pinned in the test. The other source is huggingface_hub
2.7.0 hf_api.py. Both were read as bytes only. The test compiles only the
pinned original rule under the existing restricted worker with includes
disabled, two seconds per match and 15 seconds for the child.

| One local pass, YARA 4.5.4 | Compile | 8 MiB positive | HF client (728,671 B) | BERT (78,330 B) | Peak worker KiB |
|---|---:|---:|---:|---:|---:|
| macOS ARM64 | 0.462 ms | 6.684 ms | 1.040 ms | 0.120 ms | 46,368 |
| Debian ARM64 container | 1.748 ms | 6.775 ms | 1.013 ms | 0.115 ms | 48,172 |

Results agreed on all 15 inputs. Both positive marker combinations and
the inclusive size boundary matched. Credential-only, destination-only,
partial destination, ordinary template, config, adapter, tokenizer, both
real source controls and the over-limit case did not. A documentation
example matched despite benign intent. A related alternate route missed.
These are one deliberate false-positive challenge and one broader-behavior
miss, not estimates of prevalence or proof of a functioning exfiltration
detector. No timeout occurred. Forced timeout, broader negative controls,
comparative testing, licenses and approval remain open. No active YARA or
composite definitions added.

## Discovery backlog (not fetched or approved by this register)

For subsequent explicit research, use the primary sources above and
[Malspark](https://malspark.com/blog/malicious-gguf-models-hugging-face/),
[Hugging Face](https://huggingface.co/docs/hub/security),
[llama.cpp advisories](https://github.com/ggml-org/llama.cpp/security/advisories),
[Transformers advisories](https://github.com/huggingface/transformers/security/advisories),
[GitHub advisories](https://github.com/advisories), [OSV](https://osv.dev/),
[NVD](https://nvd.nist.gov/), [MITRE ATLAS](https://atlas.mitre.org/) and
individually authorized MISP JSON and STIX 2.1 providers (none selected).
Track dates, versions, applicability, rights and overlap for each result.
Prioritize model repository and tokenizer abuse, GGUF template manipulation,
MLX and loader advisories, malicious serialization and model-specific code.
No private inputs are needed for feed discovery. No scheduled retrieval.

## Review a local threat feed

Have a file hash from a partner? First check what the partner actually
reported. A STIX file can describe a benign sample. Even a MISP attribute
marked for detection needs a separate review before it affects a scan.

Use a trusted checkout and an authorized local export. Supply a short
provider label and the expected lowercase SHA-256 of the **export**, not
the model. The label is yours; neither it nor a locally computed checksum
authenticates the provider.

    python3.12 -IB scripts/feed_candidates.py misp-event --provider partner --sha256 "$EXPECTED" < event.json
    python3.12 -IB scripts/feed_candidates.py stix-2.1 --provider partner --sha256 "$EXPECTED" < bundle.json

The [reader](../../scripts/feed_candidates.py) accepts two narrow profiles,
not arbitrary feeds or full schema validation:

* [MISP](https://www.misp-standard.org/rfc/misp-standard-core.html):
  one published Event with top-level Attribute records. Only standalone
  sha256 values with boolean to_ids set to true qualify. Deleted attributes
  are skipped. Nested objects and event-level proposals are unsupported.
* [STIX 2.1](https://github.com/oasis-open/cti-stix2-json-schemas/blob/master/schemas/observables/file.json):
  one bundle. Only file objects with a SHA-256 hash qualify. Revoked or
  defanged files are skipped. No pattern evaluation, relationship
  interpretation, or inference about malicious intent.

Both accept UTF-8 JSON up to 1 MiB, 1–2,048 records, lowercase UUIDs and
integer numbers only. Duplicate keys, repeated record IDs, bad selected
hashes and pin failures reject the entire input (exit 40). Exit 0 means the
reader produced a report, even if all records were skipped. Check the skip
counts. Identical hashes share one entry with every contributing record ID
and zero-based index. An empty result says nothing about model safety.

Keep the output **private** alongside the original export. The report
references the source by digest and container ID; it does not reproduce
sharing restrictions, licenses or analyst notes. Check those in the original
before reuse. Results stay DISCOVERED with unknown confidence. The reader
does not fetch data, change the registry or produce an installable supplement.

Run `python3.12 -IB tests/test_feed_candidates.py` for the six inert
controls. They passed on Apple Silicon (Python 3.12.8) and disconnected
Linux ARM64 (3.12.13), including rejection by the live supplement validator.
No provider or real export was approved.

## Read-only retrospective check

From a trusted checkout, use CPython 3.12:

    python3.12 -IB scripts/candidate_history.py /absolute/path/to/registry.sqlite3

This private review utility reads the pending register and a local SQLite
registry in read-only mode. It neither imports the pack nor opens model
files. It emits aggregate counts only. No raw workstation results belong
in Git. Keep output local.

Only finished full and incremental runs contribute. Count each candidate
once, even if a fingerprint occurs in multiple snapshots. Record counts
include repeats and cache reuse, not unique models. Compare actual file
SHA-256 only, never expected hashes. Repository strings are exact contextual
matches against recorded provenance or untrusted cache claims. Invalid
records and missing fields do not supply negative evidence. SHA-1 is
unsupported. NO_MATCH_IN_RECORDED_EVIDENCE covers only the usable rows
shown for that property. A match requires current verification; lack of a
match is neither an approval nor a statement about present files.

Three tests in tests/test_candidate_history.py cover repeated observations,
both repository fields, positive and unrelated digests, unknown SHA-1,
rejected duplicates, invalidated data, incomplete runs, QUICK and reference
digests. No change to production decisions, caches or rule versions.

## Expanded inert controls · dev6

The original 15-case observations above are historical. The revised test
adds six negative snippets: template, MLX config, custom architecture,
converter, benchmark and network client. It excludes the over-limit input
**before** YARA, counting it separately rather than as a true negative.
On each ARM64 environment the 20 eligible cases produced 3 true positives,
15 true negatives, the documentation false positive and the alternate-route
miss. Both pinned source controls were negative. The first test draft had
an invalid fixture literal; both workers failed and those runs supplied
no measurements. After correcting that fixture, YARA 4.5.4 measured:

| One pass | Compile ms | Summed match ms | Input bytes | Peak worker KiB |
|---|---:|---:|---:|---:|
| macOS | 0.934 | 8.195 | 9,196,438 | 46,432 |
| Debian container | 1.739 | 8.050 | 9,196,438 | 48,204 |

Times exclude setup and I/O. No timeout occurred. This characterizes a
candidate, not a production detector. The rule remains inactive.
