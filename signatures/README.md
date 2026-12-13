# MAVRIS · offline signature pack review

The offline verifier verifies **one signed JSON candidate** for review.
It never imports rules into SQLite, changes the installed scanner, retrieves
URLs or approves a publisher. The
[research register](candidates/README.md) is unsigned and remains inactive.

Use the reviewed CPython 3.12 environment from the private build on an
ARM64 test host. Obtain the expected publisher, pack name and raw Ed25519
public key (64 lowercase hex characters) independently of the candidate.
Do not pass private keys. Reject a key supplied solely by the pack.

    python3.12 -IB signatures/verify.py /absolute/path/to/pack \
        --publisher "$PUBLISHER" --pack "$PACK" --public-key "$TRUSTED_PUBLIC_KEY" \
        --first

In the dev8 wheel use the locked environment’s Python and replace
`signatures/verify.py` with `-m mavris.verify`. This is a separate review
command, not a way to load signed content into the auditor. A successful
return verifies the envelope against the caller's inputs, not the
publisher's detection claims or redistribution rights.

For a successor, replace --first with:

    --previous "$PRIOR_VERSION" "$PRIOR_MANIFEST_SHA256"

Use the last independently trusted checkpoint for this specific publisher
and pack, **not** the previous digest claimed by the candidate. Never retry
a rejected update as a first release. Successful verification prints a
bounded JSON summary with PENDING_REVIEW and returns 0. A rejected pack
returns 40; syntax errors return 2. A successful result binds the bytes read,
not future contents of that directory. It does not establish detection
quality, rights, currentness, a model verdict or permission to activate.

## Schema 1

Use an ordinary local directory. Only the following names are accepted.
No archives, links, additional files, downloads or executable plug-ins.

* manifest.json: 1–16,384 UTF-8 bytes. The publisher signs the exact file,
  including any whitespace. Never reserialize it before verification.
* manifest.sig: exactly 64 raw Ed25519 signature bytes over manifest.json.
* indicators.json: at most 1 MiB. A nonempty [legacy JSON supplement](../rules/README.md)
  with the same version as the envelope. Each indicator retains its source,
  date, confidence and applicability. No external YARA or advisory files yet.

All manifest fields are required. No extra fields or duplicate JSON keys.

| Field | Contract |
|---|---|
| schema | Integer 1 |
| publisher, pack | Each matches the explicit expected ID; 1–63 lowercase ASCII letters, digits, dot, underscore or hyphen, starting alphanumeric |
| key_sha256 | Lowercase SHA-256 of the independent 32-byte public key, not a way to acquire that key |
| version, previous | First: integer 1 and null. Otherwise previous version plus one (below 2^63) and lowercase SHA-256 of the previous manifest bytes |
| minimum_mavris | Numeric major.minor.patch, 1–6 digits each, compared using packaging.version; prereleases sort before finals |
| created, expires | UTC YYYY-MM-DDTHH:MM:SSZ; creation inclusive, expiry exclusive |
| license | Declared identifier up to 96 ASCII characters, starting alphanumeric; syntax check only, not rights verification |
| contents | Object with exactly one key, indicators.json, whose value has only size (exact integer byte count) and sha256 (lowercase hexadecimal file digest) |

The verifier uses [cryptography 51.0.1 Ed25519 verification](https://cryptography.io/en/51.0.1/hazmat/primitives/asymmetric/ed25519/)
and the existing MAVRIS indicator validator. The caller must provision
a valid dedicated public key and a reliable clock. This is not a trusted
key registry: changing the supplied key or checkpoint changes the trust
assumption. The tool does not store a high-water mark, implement key
rotation, discover revocations, ensure delivery of newer releases or
authorize a second publisher. Check each release independently.

For network updates, evaluate [python-tuf](https://github.com/theupdateframework/python-tuf)
against the [TUF threat model](https://theupdateframework.io/docs/security/).
A verified offline signature and a caller-supplied predecessor do not
provide repository freshness, delegated authority or recovery from a
compromised key. No TUF client or online feed is enabled here. Activation
and persistent trust remain separate [ADR-016](../docs/architecture/adr/ADR-016.md)
requirements.

## Verification evidence

Source 51143a8. Run `python3.12 -IB tests/test_signature_pack.py -v`
with the locked development dependencies. Six tests passed on macOS
27.2.1 ARM64 with CPython 3.12.8 under a deny-network profile and six
passed in the network-disabled Debian 13 ARM64 container with CPython
3.12.13. No native x86-64 or Windows run. The two environments used
inert data and ephemeral test keys only.

Controls included valid first and successor releases, separate publisher
keys, a foreign signature, attempted key substitution, an altered member,
unknown and duplicate fields, a version gap, incorrect predecessor, replay,
expired and future dates, an incompatible minimum, extra or missing files,
links, size limits and a Unicode path. Successful CLI verification left
the fixture unchanged and created no state in its disposable home.
No production signature, publisher approval or live registry was involved.

## Registry controls

At fbf48e9, **only the development library** in registry.py manages local
trust and activation. Neither verify.py nor the installed MAVRIS CLI uses
this store. Never point the test harness at production state. Run
`python3.12 -IB tests/test_pack_registry.py -v` with the same dependencies
as the verifier. The test creates temporary databases and keys.

1. Supply PackRegistry with an idle, private SQLite connection, the actual
   application version and trusted time. An authorized local caller pins
   an independently checked raw public key for each (publisher, pack).
   This caller is trusted: the library does not authenticate operators.
   The maximum is 32 scopes. Identical rule IDs in different scopes stay
   distinct in observations.
2. Stage the result of verify.read_pack. The registry checks the signature,
   content and next link against persisted history. Staging stops at
   PENDING_REVIEW. VALIDATED, APPROVED and ACTIVE are separate local
   attestations tied to the exact version and manifest digest. Record
   the reason for each; these calls do not perform license or quality review.
3. Activation retires the previous version and records changed rule IDs
   and affected types in the same transaction. On failure, take a fresh
   snapshot. Do not delete the database or reset the version counter.
   A rejected import leaves the prior valid release available. A staged
   but rejected-by-review version must be revoked, then superseded by a
   new signed successor, not replaced with different bytes at the same version.
4. To rotate a key, independently verify its replacement and supply the
   current key's SHA-256 as expected_old. Rotation withdraws live and
   pending releases but keeps the chain. Revocation and expiry never
   restore earlier releases. Use a fresh snapshot for each assessment;
   a scope without active content is a coverage gap. On verification,
   database or clock errors stop processing, not just matching.

In disconnected tests, macOS ARM64 and the Debian ARM64 container described
above each passed 8/8 registry tests and 6/6 verifier tests. Controls included
removing the source directory before approval, reopening SQLite, matching
an inert digest, rotating a key, rejecting a foreign signer, forced COMMIT
failure, expiry, corrupt stored data and overlapping rule IDs. No Windows
or x86-64 results. A snapshot is not a continuous revocation check. The
registry trusts its local storage and clock; it cannot detect restoration
of an entire older database. At fbf48e9 no production trust anchors, remote rule
revocation protocol, automatic cache invalidation, YARA import, report
integration or network freshness service was provided.

## Historical receipts and legacy compatibility

The registry stores the Ed25519 **public** key and application version
with the staging event. `history_report(publisher, pack, version)` returns
one JSON-ready record, not a current authorization. It checks the signature
at the original intake time, looks up the key pin then in force, verifies
the predecessor and checks the order of local review events. This permits
review after key rotation and expiry. It reports the declared license, not
redistribution permission. Keep notes free of secrets; treat report values
as data, never as markup. There is no network retrieval.

Current use additionally requires a valid current signature, key, time
and compatible application. Missing approval evidence stops use even if
the publisher signature verifies. Withdrawal remains possible. Development
registries predating receipts cannot reconstruct them from a current key;
do not infer earlier approvals or rewrite history. These controls assume
trusted local storage. Neither the review notes nor the database are signed
by the publisher. This report is separate from application audit reports.

Reproduce on a disposable checkout with locked dependencies:

    python3.12 -IB tests/test_signature_pack.py
    python3.12 -IB tests/test_pack_registry.py
    python3.12 -IB tests/test_audit.py -k test71 -k test72 -k test73 -k test74 -k test75
    python3.12 -IB tests/rules_cli.py --coexist

The last command inserts an inert signed release in the same disposable
database as an installed legacy supplement. Their rule IDs and digests
coincide but their confidence differs. It checks both histories across a
failed legacy update, the retained BLOCK, and all finding fields including
the expected change to `observation=reused`. The current CLI deliberately
only consumes the legacy supplement. Repeat this gate when integrating
signed content, checking that neither source overwrites the other.

At 5410f90 both ARM64 environments above passed 6 verifier, 11 registry and
5 legacy tests each, plus the CLI coexistence scenario. This does not
qualify a packaged signed-pack installer or the production audit path.

## Local indicator withdrawal

The checkout registry supports a narrower action than withdrawing an
entire release. An authorized local caller supplies
`revoke_indicator(publisher, pack, version, digest, rule_id, note)`.
Confirm the active manifest digest and the indicator's type and value
first. This action is **permanent in that publisher and pack scope**.
It suppresses every rule for that exact type and value, including any
format-specific aliases. It does not suppress another publisher's claim,
change the bundled seed or clear a previous security decision. The history
report preserves the original signed membership alongside the withdrawn
IDs, time and reason. SQLite commits the withdrawal and its impact together.

Discard earlier snapshots and request a new one. The registry returns
unaffected indicators and an explicit coverage gap. It returns no release
for an entirely withdrawn set. A later release containing the same predicate
can be staged for inspection but cannot advance, even after key rotation
or an ID or confidence change. A previously approved but not yet active
version is checked again. To correct a bad value, review a signed successor
with the corrected value and no withdrawn predicate. A routine retirement
by omission from a successor is not a permanent veto.

This is a local review control, not automatic revocation discovery. It
requires trusted SQLite storage. It does not change snapshots already in
memory, withdraw other indicator kinds that could describe the same
incident, or handle signed remote revocation lists.

At c5eb713 both disconnected ARM64 environments passed all 13 registry
tests and 6 verifier tests. The CLI coexistence scenario passed on both
hosts. The two added registry tests cover alias removal, unaffected matches,
correction, withdrawal rollback, restart, replay and publisher separation.
No actual publisher key or production database participated.

## Selective historical reassessment

In the checkout library, call `reassess(db, before, after, configs=())`
from signatures/reassess.py with a **read-only** audit connection and
two trusted snapshots from PackRegistry. Never accept a feed as a snapshot.
Use the effective set in force for the previous comparison as the baseline,
or empty releases and gaps for a first comparison. Pin the new snapshot
after review. Keep the streamed results local: model keys and template
locations may include private or untrusted strings.

The comparison uses publisher, pack and rule ID. A changed definition
withdraws the previous observation and evaluates its replacement. A
withdrawal calls for review of earlier findings, not an automatic downgrade.
Unchanged definitions generate no work. When only a template indicator
changes, this comparison does not request new numerical or structural
assurance. It reads stored audit rows, not paths in them. It does **not**
modify application caches, renew a verdict, schedule work or scan files.

Only finished full and incremental assessments are eligible. Metadata
reuse is skipped so a prior result isn't assigned a later timestamp. Each
record identifies the run, time, model, artifact index, affected property,
rule and signed release. Historical matches require current verification.
No match describes only the retained evidence. Missing usable evidence
calls for the indicated follow-up. Gaps in the pack snapshot remain visible.

* Use recorded SHA-256, not an expected digest. Compare the recorded byte
  count with file identity before using file, extracted template or tail
  digests. A tail must end at the recorded file size. This assumes the
  original worker's digest semantics; no inference about other regions.
* Keep repository and revision from the same observation. A cache claim
  remains untrusted. A different repository cannot fill a revision gap.
* Optional config bytes (up to 32 inputs of 1 MiB each) supply only the
  declared runtime versions for runs whose recorded config SHA-256 matches
  those exact bytes. This is neither runtime discovery nor evidence of use.
  Only exact version indicators are supported here, not advisory ranges.
* Recheck eligible sidecars with TARGETED. Embedded templates and payloads
  may require FULL on the affected artifact. Identity and runtime gaps call
  for provenance review and runtime confirmation respectively.

The output is a change list, not a coverage summary. An empty stream is
not an approval. If SQLite or parsing fails, discard the partial comparison.
At 529dc07 the installed application did not consume these packs.
See [dev9 assessment controls](#signed-assessment-controls) for the later integration.

At 529dc07 both ARM64 test environments passed 5/5 tests in
`tests/test_reassess.py`, 6 verifier and 13 registry tests. The
`tests/rules_cli.py --coexist` scenario reproduced the two original hash
matches in the first four synthetic runs while both model paths were
unavailable. It excluded both cached repeats. The unit tests also denied
Python file opens during comparisons. No production pack was activated.

## Restricted YARA review

The standalone schema 2 verifier is **review only**. For the later
[development registry path](#persistent-restricted-yara-controls), use
the dedicated YARA adapter, not the JSON importer or the installed CLI.
This is not a general YARA loader. No third-party rules or keys ship with
this experiment. Use the existing locked reviewer environment and run:

    python3.12 -IB tests/test_yara_review.py -v

`yara_review.review_directory` requires a local directory with exactly
manifest.json, manifest.sig and rule.yar. Use the schema 1 signature,
identity, dates and predecessor rules with schema set to 2. The only
contents entry is rule.yar (size and SHA-256). Additional required fields:

* region: source or configuration, matching the caller's classification.
* author: printable ASCII attribution. modified: boolean.
* source: HTTPS citation only. revision: lowercase 40- or 64-digit hex ID.

Supply the publisher key, expected scope, clock, history checkpoint and
reviewed manifest SHA-256 independently. A signed citation or declared
license does not prove authorship, rights or detection quality. The caller
must verify the original asset, source revision, modifications, notices and
rights out of band. The receipt always remains PENDING_REVIEW.
The lower-level `review` function exercises inert development fixtures;
its digest check is not publisher verification.

Only one ASCII rule up to 8 KiB in the exact layout in the test is
accepted. Use 2–16 distinct 8–128 character literal strings, sequential
$s1 through $sN, ASCII only and the fixed condition "all of them".
No imports, includes, comments, regexes, external variables or other rules.
This excludes the more complex Radar and experimental credential rules;
neither was converted or approved.

The caller supplies independent positive and negative controls and a
complete UTF-8 member with its independently established byte size.
No paths from the candidate are opened. The supervisor passes these bytes
through a bounded temporary input in a private directory. The worker must
pass the existing isolation controls before compilation. It compiles
with includes disabled and warnings treated as errors, then checks both
controls before matching the member. A hit is REVIEW only. FULL_MEMBER
covers that input only, never the surrounding package or an entire model.
Partial, binary, empty or over-512-KiB input receives INCOMPLETE. The
worker uses a two-second match timeout and a supervised wall deadline
(default 10 seconds); no unrestricted retry. Reject invalid manifests
and unsupported profiles before launching a worker.

At a42553a the two ARM64 environments above each passed 5/5 YARA tests,
6/6 envelope tests, 13/13 registry tests and 5/5 reassessment tests, plus
the legacy coexistence exercise. An inert sleeping worker was terminated
at the one-second test deadline. This exercised external supervision, not
a pathological YARA expression. Invalid receipts, disallowed dependencies,
unavailable isolation, malformed worker output and failed negative controls
did not produce approval. One synthetic 524,288-byte positive per host,
YARA 4.5.4, excluding startup, transport and isolation probes:

| Host | Compile ms | Member match ms | Peak worker KiB |
|---|---:|---:|---:|
| macOS ARM64 | 0.808 | 0.397 | 26,208 |
| Debian ARM64 container | 1.445 | 0.433 | 27,132 |

These timings are not throughput estimates. The test did not establish
real-world accuracy, third-party redistribution rights, persistent YARA
trust, approval, activation or production coverage.

## Persistent restricted YARA controls

Source 1d52d51. This extends the preceding review experiment in the
development library only. Nothing here changes the installed command,
bundled Radar rules, candidates or production database.

1. Pin a dedicated publisher and pack as described under registry controls.
   A scope cannot switch between JSON and YARA. For a test use only a
   disposable database and synthetic, non-sensitive control bytes.
2. Call `PackRegistry.stage_yara(publisher, pack, path, reviewed_manifest=...,
   credit=..., positive=..., negative=...)`. The local credit dictionary
   must independently specify the expected author, source, revision,
   modified flag, license and region. A mismatch fails intake. This verifies
   agreement with a local review, not the truth of a publisher's claims.
   Do not derive the expected values from untrusted input. Never submit
   private samples as controls: SQLite retains both fixtures.
3. The sandbox compiles the signed rule and checks the controls before
   storage. The registry checks trust, time and continuity again inside the
   transaction. A successful stage records PENDING_REVIEW. Review logs,
   applicability, rights and fixture adequacy separately before using
   `transition` for VALIDATED, APPROVED and ACTIVE. Never automate these
   steps from successful compilation. Failed intake preserves prior state.
4. An active snapshot exposes schema 2 receipts under `yara`, not in the
   JSON matcher. Call `inspect_yara(publisher, pack, version, digest,
   region=..., data=..., size=...)` for the exact listed release. Use only
   independently classified complete text members. Both controls run
   again. Recheck of trust and state after the worker prevents using a
   result withdrawn during processing. A refusal or missing result must
   count as incomplete, never a negative detection.
5. For a withdrawal use REVOKED with the exact version and manifest hash.
   A new version needs fresh review. The optional local indicator veto for
   this profile identifies exact YARA source bytes, not semantic variants.
   History includes fixture digests, compiler metrics and source credit.
   Historical digest replay cannot establish a text-pattern match: new
   rules request TARGETED inspection, removed ones require reconciliation.

The lifecycle test uses ephemeral keys and a synthetic license identifier,
not a real publisher or a grant of rights. It checks refusal through the
wrong adapter, wrong license, failed controls, review states, a failed
replacement, restart without the source directory, positive restricted
use, wrong region, revocation during processing and altered stored controls.
No external rule, including the experimental credential heuristic, was
approved. This is not a production distribution or online update protocol.

Both ARM64 test environments passed 6 YARA, 6 envelope, 13 registry and
5 reassessment tests, plus the CLI coexistence exercise. Run the four
corresponding test modules and `tests/rules_cli.py --coexist` in the
reviewed isolated CPython environment. No Windows or x86-64 results.

## Installed review controls

At b6ba941, tests/package_contents.py checked exact source and wheel
allowlists and module bytes. The four packaged modules are verify,
registry, reassess and yara_review. Research candidates, test keys and
fixture rules are excluded. The library still requires an explicitly
supplied disposable database for development. It does not attach to
the installed auditor automatically.

On macOS ARM64 (CPython 3.12.8) and local Debian 13 ARM64 (CPython
3.12.13, network-disabled container), all 30 cases passed separately
from source and from the installed wheel on each host. These are
the same tests twice, not 60 distinct scenarios. Use the locked
test interpreter with these scripts, first normally and then with
MAVRIS_TEST_WHEEL=1 after installing the reviewed wheel:

| Test under tests/ | Cases | Scope |
|---|---:|---|
| test_signature_pack.py | 6 | Signed JSON, key mismatch, tampering and directory CLI |
| test_pack_registry.py | 13 | Transactional lifecycle and independent publisher controls |
| test_reassess.py | 5 | Historical evidence and missing fields |
| test_yara_review.py | 6 | Restricted profile, receipts, isolated matches and failure paths |

Both source CLI coexistence exercises passed. The macOS wheel also passed
the three-entry-point workflow and 19 evidence checks ran successfully
from source. The Linux wheel passed doctor. These runs used synthetic
data. They provide no additional real-world detection or approval evidence.
This dev8 test did not cover signed-pack effects on application decisions.

## Signed assessment controls

Experimental dev9 (f298f9c) consumes signed releases in a **disposable
audit registry**. It ships no approved publisher, pack or candidate. Do
not initialize pack tables in an older deployment: rc15 does not know
about these controls and cannot enforce them. Neither the review command
nor legacy --update-rules manages signed activation.

* Existing registries without pack tables retain the legacy path. When
  pack tables exist and the dependencies match, the auditor authenticates
  the active snapshot, checks local approval history and filters withdrawn
  predicates. Partial table sets, orphaned releases or corrupt signatures
  fail initialization. A pinned scope without a valid active release adds
  an explicit coverage gap. BLOCK still takes precedence.
* The run records receipts, not YARA source or private keys. Each package
  records the applicable subset. Signed JSON uses the same seven predicates
  as legacy imports. A signed finding includes the manifest digest, version,
  publisher and license. Matching identities and declared runtime versions
  remain leads, not blocking evidence. QUICK uses only complete file hashes
  for signed leads and never returns approval.
* Restricted YARA runs on the complete source or configuration member
  (text, index or manifest), not weight tensors. Before checking a sidecar,
  the auditor compares a bounded reread with the inspected SHA-256. A
  partial, oversized, binary, non-UTF-8 or failed check cannot count as a
  negative. Only a complete match produces REVIEW. Bytes read again here
  are not part of the fingerprint byte counter.
* A changed applicable pack invalidates the package cache. A configuration
  pack does not invalidate a weights-only GGUF package. A gap with unknown
  scope applies conservatively to all packages. --new can still rehash
  **all** weights in an affected package, including after a broadly scoped
  JSON update. Use the read-only historical comparison for triage and
  --targeted for sidecars. Neither renews full approval. Automatic
  property-level scheduling is not implemented.
* An external registry commit or an expired active snapshot detected at
  the per-package check aborts the run. Review the current trust state
  before retrying. Do not remove pack tables or lower isolation controls
  to avoid a gap. As before, trust depends on intact private SQLite state
  and a trustworthy clock, not on protection against a local administrator
  restoring or deleting the entire database.

In both local ARM64 test environments, tests/rules_cli.py --coexist
verified independent findings for a shared ID, preservation of legacy
history, scoped reuse, positive and negative YARA sidecars, a 524,289-byte
over-limit case, targeted bytes, QUICK escalation, withdrawal and a missing
key. The changed fourth run now performs a fresh check and therefore
contributes a third historical match in the synthetic replay. The prior
two-match record above describes the older implementation.

Run tests/wheel_cli.py DISPOSABLE_VENV --signed with the locked test
interpreter. The Mac and Debian wheel tests produced the same eight
normalized control results and then exercised PASS on a trusted inert
fixture, INCOMPLETE with a pinned but pending pack, BLOCK on activation,
reuse of that BLOCK, and INCOMPLETE after withdrawal. The original BLOCK
report remained unchanged. No production trust or model state was used.

At eaaabfb, tests/test_reassess.py added a current-decision control to
the five historical cases. All six passed in both source and installed
modes on both ARM64 environments. The test supplied synthetic observations
to the decision path, not files to parsers. All seven low-confidence
indicators remained REVIEW. At HIGH confidence only the three exact
digests blocked. Context alone stayed REVIEW, unrelated inputs gave no
findings and a GGUF-only payload predicate did not match a source member.
Together with the other three suites this is 31 distinct pack tests.
The restricted YARA cases include a missing suffix, a binary member,
invalid UTF-8, unavailable isolation, failed controls and a timed-out
worker. These are bounded contract tests, not detection-rate estimates.

## Selective refresh in dev10

Source 84e6bb5 supersedes dev9's package-wide fallback for two cases.
It changes --new, not --full. Activating a pack does not start an audit.
All results below used disposable registries. No key or rule was approved
for use on the workstation.

1. Check the existing cache conditions first. Require unchanged package
   metadata, a compatible stored policy, matching dependencies, ready
   isolation, no pending probe and a completed original assessment.
   Reconstruct the prior policy with its recorded pack receipts and
   today's base policy. A mismatch rules out selective refresh.
2. For a JSON change, compare effective predicates from changed releases
   against retained evidence. An earlier finding under a superseded
   manifest requires a fresh check. So do insufficient evidence, a match,
   a gap and an empty comparison. Only a complete non-match can reuse an
   earlier decision. This can retain a historical PASS, never create one.
   See changes.signed_reassessment for the evidence run, comparison counts
   by property and changed manifest digests, or the first escalation.
   Later metadata-only reuse does not count as another replay.
3. For an isolated restricted YARA change, require unchanged JSON
   receipts and no old signed YARA hit. Reread relevant sidecars only,
   compare their SHA-256 to the recorded values, and apply the active
   member rules. Carry over earlier findings as reused, mark new results
   separately and reconcile the joint decision. Incomplete checks stay
   visible even with an earlier BLOCK. A changed package, combined update,
   previously matched member or other disqualifier can require full
   inspection. A broad pack with missing evidence across many packages
   can still be expensive.
4. Check summary.signed_replays for successful historical comparisons
   and signed_member_bytes for bounded sidecar rereads on the selective
   path. hashed_bytes is the ordinary fingerprint counter, not total
   process I/O. Use --full for current byte verification.

### Controls and limits

Both local ARM64 hosts ran 32 distinct pack cases from source and again
from the wheel. tests/test_reassess.py denied Python file opens during
the seven-property non-match control. It also checked missing evidence,
a historical match, unavailable coverage and a changed YARA requirement.

In tests/wheel_cli.py --signed, the 68-byte GGUF control reported zero
fingerprint bytes after a broad non-matching SHA-256 update. Changing
the base configuration, introducing a match or replacing a matched rule
each caused a fresh 68-byte fingerprint read. The match blocked only
after current verification. Withdrawal left a gap, not approval.

In tests/rules_cli.py --coexist a new configuration rule found the
inert marker after 33 sidecar bytes and zero ordinary fingerprint bytes.
The pre-existing BLOCK was retained. These byte counters demonstrate
work avoided on these fixtures, not a measured workstation speedup.
At 608df5c, tests/evidence_check.py reconciled the two subsequent full
reports against SQLite and HTML on both hosts. tests/test_evidence.py
passed 22 checks including refusal of a hidden pack gap, absent member
receipt and wrong member extent. This checks internal consistency,
not publisher authenticity or the truth of an upstream claim.

## Offline management

Experimental, from a fresh dev11 or dev12 wheel only. Use a disposable
account. Do not copy or move legacy state to enable these commands.
Run `mavris --doctor` first. The command checks installation records,
dependencies, local state binding, the exclusive audit lock and SQLite
integrity. Protect the registry like a trust store: a local account with
write access is not an independent reviewer. No command fetches a key,
feed or model. Keep history and reassessment output private.

1. Inspect `mavris signatures list`. Verify the publisher and scope through
   an independent channel. Use `mavris signatures pin PUBLISHER PACK KEY`
   with **only** the 64 lowercase hex characters of the Ed25519 public key.
   Compare the returned fingerprint independently.
2. Use `mavris signatures stage PUBLISHER PACK DIRECTORY` for JSON.
   For restricted YARA use `mavris signatures stage-yara PUBLISHER PACK
   DIRECTORY DIGEST CONTROLS`. Supply the independently reviewed manifest
   SHA-256 and a separate local directory containing only `credit.json`
   (at most 4096 bytes), `positive.txt` and `negative.txt` (at most
   8192 bytes each). Use the attribution fields and inert control format in
   [the operator test](../tests/packs_cli.py). Never trust tests supplied
   by the pack itself. A valid signature does not establish detection quality.
3. Inspect `mavris signatures history PUBLISHER PACK VERSION`. Verify scope,
   rights, false positives and exact manifest digest before each transition.
   Run `mavris signatures ACTION PUBLISHER PACK VERSION DIGEST` separately
   with ACTION set to `validate`, then `approve`, then `activate`. These
   record operator decisions; they do not supply independent approval.
4. Check `list` again, then `mavris signatures reassess` for recorded
   evidence only. Reinspect affected artifacts when evidence is insufficient.
   Use `withdraw` with the same version and digest plus an indicator ID
   for a single veto, or `revoke` without that ID for the entire release.
   For key replacement use `mavris signatures rotate PUBLISHER PACK
   NEW_PUBLIC_KEY OLD_KEY_SHA256`. Rotation invalidates outstanding releases.

After an interruption or exit 40, inspect history and active receipts before
retrying. Correct rejected content upstream and review a higher version;
do not delete receipts, lower the version or bypass expiry. Check isolation
if YARA controls fail. Exit 2 indicates syntax errors; 0 confirms an
administrative operation, never model safety. The installed offline CLI
tests passed on macOS and local Debian ARM64 with synthetic keys and
disposable registries. No production trust was granted.
