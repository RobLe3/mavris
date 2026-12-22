# MAVRIS · Definition of Done

This is the single acceptance ledger. The [qualification plan](../qualification-plan.md)
sets the order, targets, 25 portability cases and 20 setup cases. Those cases and
the v1 inspection, operating, security and resource requirements remain mandatory.
Do not start a parallel checklist. Removing or relaxing a requirement needs a
written justification and explicit owner approval.

Every row below is **mandatory** for the milestone in its ID. A milestone closes
only when all applicable rows are SATISFIED. Count SATISFIED / applicable rows,
round to the nearest whole percent and give no credit for partial work.
NOT_APPLICABLE needs a recorded reason and applies only where genuinely outside
the target (e.g. NTFS junction controls on macOS). Optional native formats are
not gates for the Python distribution. BLOCKED names a dependency, not a reason
to halt unrelated work. These are counts of criteria, not elapsed effort,
likelihood of success, scanner recall, model approvals or permission to publish.

From the repository root, run `python3 scripts/dashboard.py --watch` to see
these counts now and every ten minutes. Ctrl-C stops the display. Without
`--watch` it prints once. It reads this ledger and the version in pyproject.toml.
The overall count sums A–E; S is reported separately. This foreground
display starts no scans and does not send chat notifications.

**Revision key.** RC15 = [5754e7d](https://github.com/RobLe3/mavris/commit/5754e7d) ([test record](../../results/acceptance-rc15.txt));
RC14 = [bfc3f43](https://github.com/RobLe3/mavris/commit/bfc3f43) ([test record](../../results/acceptance-rc14.txt));
RC13 = [e8eb3ab](https://github.com/RobLe3/mavris/commit/e8eb3ab) ([test record](../../results/acceptance-rc13.txt)); Z = [45e189d](https://github.com/RobLe3/mavris/commit/45e189d) (rc12, [test record](../../results/acceptance-rc12.txt)); Y = [16f92f4](https://github.com/RobLe3/mavris/commit/16f92f4) (rc11, [test record](../../results/acceptance-rc11.txt)); X = [17bf58a](https://github.com/RobLe3/mavris/commit/17bf58a) (rc10, [test record](../../results/acceptance-rc10.txt)); M = [b4f541e](https://github.com/RobLe3/mavris/commit/b4f541e)
(MAVRIS rc9); S = [87b9454](https://github.com/RobLe3/mavris/commit/87b9454)
(scanner corrections); F = [ac0bb2d](https://github.com/RobLe3/mavris/commit/ac0bb2d)
(rc7 broad run); P = [qualification plan](../qualification-plan.md) as of M.
T numbers refer to [shared tests](../../tests/test_audit.py), R to
[report controls](../../tests/test_evidence.py). [Results](../../results/STATUS.md)
and [coverage](../../results/COVERAGE.md) define measured scope and limitations.
A reference in an open row identifies the baseline, not a passed future test.
For each release record source commit, version, OS/CPU/Python, dependencies,
policy and isolation, executed/pass/fail/skip counts and reasons, artifact IDs,
limits and sanitized evidence. Keep private operational evidence local.

| ID | Acceptance condition and verification method | Revision / evidence | Status | Missing evidence or blocker |
|---|---|---|---|---|
| A01 | Execute all 30 original scenarios successfully | RC15 and dev39 T01–30 | SATISFIED | — |
| A02 | Run applicable shared regression suite without failures | RC15 136/136, dev39 installed 179/179, rule CLI | SATISFIED | — |
| A03 | Detect report inconsistencies; reconcile actual completed runs | RC15 R 9/9; F, S, Y, Z, RC13–15 and dev39 reports | SATISFIED | — |
| A04 | Verify installed commands from unrelated cwd and doctor | M migration; RC15 and dev39 installed CLI comparisons | SATISFIED | — |
| A05 | Reconcile discovery, deduplication, shards and inventory limits | F, Z and RC14 inventory; RC15 T12–19,31–32,108–119,126–127,131–134, 7 LM entries | SATISFIED | — |
| A06 | Exercise approved static scanners with inert and local inputs | S T01–11,66,100–103,111–112, targeted checks | SATISFIED | — |
| A07 | Run positive/denial isolation controls and prove fail-closed behavior | RC15 and dev39 controls.py, T114–115,128–130 | SATISFIED | macOS profile only |
| A08 | Validate streaming digests, changes and invalidation on mutation | F independent hashes; M T14,20,104–105 | SATISFIED | — |
| A09 | Verify applicable structural, numerical and quantization checks | Y T03–07,33,41,50–54,61–66,92–100,124–125; 69 headers and one full package | SATISFIED | Unsupported packing and architecture assumptions remain explicit |
| A10 | Every failed or unsupported mandatory check stays visible | X T25–26,52,101,107,114,120–121 | SATISFIED | Tested rc10 contracts; new formats require fresh evidence |
| A11 | Reconcile findings, independent severity/confidence, gaps, priorities and exits | RC15 T30,53,76,106,117,120–123,135–136, R | SATISFIED | Confidence describes observations, not intent |
| A12 | Verify local trust comparison and constrained online contracts | M T14–15,34–38,56–57,69–76 | SATISFIED | Mock endpoints; no claim about installed publisher identity |
| A13 | Verify metadata reuse, invalidation, resume and non-approving triage | M T21–24,45–49,55–60,89–91 | SATISFIED | rc15 Quick misses some markers at window boundaries; [dev37 checks](../platform-support.md#dev37-quick-windows) do not change installed rc15 |
| A14 | Verify finding-specific correlation using inert authorized traces | M T28–29,77–88 | SATISFIED | Not host investigation |
| A15 | Preserve existing configuration, registry, findings and reports | M, X, RC13, RC15 snapshot comparisons, R | SATISFIED | — |
| A16 | Record final build-specific qualification and required targeted rechecks | F through RC15; ffef5f4 [dev40 Mac candidate](../../results/STATUS.md#dev40-shard-index-recheck) | SATISFIED | Dev40 wheel only. Reopen for material changes. No rc15 upgrade. |
| A17 | Classify remaining observed gaps, link defects to corrections and retests | S coverage, T117, T175–182 | SATISFIED | Reopen for newly unclassified gaps |
| A18 | Review all mandatory v1 requirements and close release-blocking defects | ffef5f4 [Mac review](../../results/COVERAGE.md#dev40-shard-index-correction) | IN_PROGRESS | Index metadata and entry ordering corrected in dev40. [Mac installer trial](../licensing.md#dev40-private-mac-installer) matched 30 cases and restored history. Native scanner advisory disposition remains open; rc15 unchanged. |
| B01 | Run one OS-neutral security core without host commands in policy | e2c7b57 [shared policy](../platform-support.md#development-evidence--e2c7b57) | SATISFIED | Native target qualification separate |
| B02 | Isolate locations, filesystem, evidence, resources and supervision behind adapters | 2b55a71 [mount policy](../platform-support.md#mount-policy-and-cache-links), T137, T149, 124026d [T152–154](../platform-support.md#discovery-snapshots), [timeout cleanup](../platform-support.md#timeout-cleanup-for-helpers-holding-a-pipe), d38e931 [Windows preflight](../platform-support.md#windows-discovery-preflight), 4378231 [adapter controls](../platform-support.md#dev33-adapter-verification) | SATISFIED | Adapter separation only; native Windows and additional targets gated separately |
| B03 | Build sdist and wheel, verify both console names and python -m mavris | a8505c1 package_contents.py and wheel_cli.py | SATISFIED | Private experimental macOS and Linux arm64 builds |
| B04 | Reproduce resolution with approved target and build locks | b30278f [native offline resolution](../platform-support.md#native-offline-dependency-resolution) | IN_PROGRESS | [Both ARM64 offline builds matched](../platform-support.md#discovery-and-setup--77f99f2); other targets pending |
| B05 | Verify hashes, sources, ABI and wheel availability per claimed target | c86296e [wheel checks](../platform-support.md#linux-worker-experiment--11-development), aca20dc [ELF requirements](../platform-support.md#linux-abi-requirements), [Linux versioned imports](../licensing.md#dev36-linux-versioned-imports), [loader differences](../licensing.md#dev36-linux-loader-observations), [ARM64 deployment targets](../platform-support.md#mac-deployment-requirements) and [Windows PE declarations](../platform-support.md#windows-candidate-dll-requirements) | IN_PROGRESS | Native ABI validation pending outside arm64; missing pins on Intel Mac and Windows ARM |
| B06 | Run natively on macOS | M installed checks | SATISFIED | arm64 only; not full platform qualification |
| B07 | Run native Linux suite on claimed targets | 4fa1a09 [ARM64 suite](../platform-support.md#dev35-native-scanner-checks), P platform states | IN_PROGRESS | Debian arm64 container and CLI tested, x86-64 untested |
| B08 | Run native Windows suite on claimed targets | P platform states | NOT_STARTED | No native Windows evidence |
| B09 | Compare normalized equivalent evidence on shared fixtures | e5579ec [dev38 matched cases](../platform-support.md#dev38-metadata-inspection) | IN_PROGRESS | 30 matches on arm64 Mac and Linux; Windows and x86-64 outstanding |
| B10 | Independently exercise every target's isolation properties | 02b1e21, 025eb74 [worker controls](../platform-support.md#worker-loopback-delivery-controls); P cases 13–17 | IN_PROGRESS | macOS and Linux arm64 controls only |
| B11 | Execute all 25 applicable portability cases per target | P portability matrix | IN_PROGRESS | Shared tests do not establish native equivalence |
| B12 | Publish tested, untested and unsupported target states | [Host status](../platform-support.md) | SATISFIED | Update with every claim |
| B13 | Verify TARGETED freshness and stale/unverified property labels | 7b72793 T138–142, rules_cli.py; ADR-006 | SATISFIED | Also exercised in both arm64 wheels at a8505c1; repeat on other targets |
| B14 | Preserve macOS installation compatibility | M migration, R, [dev36 state checks](../experimental-setup.md#dev36-mac-state-selection) | SATISFIED | Retest upon package changes |
| C01 | Validate prerequisites and diagnose failures without escalation | 7c33717 [prerequisite controls](../experimental-setup.md#prerequisite-verification--7c33717), [retained state](../experimental-setup.md#retained-state-preflight) | SATISFIED | Current ARM64 installer targets only; wider qualification under C11 |
| C02 | Install per-user from pinned artifacts automatically | 992449b [setup_cli.py](../experimental-setup.md#test-record--992449b) | SATISFIED | Offline private installs on both arm64 test targets; [live Mac source install](../experimental-setup.md#live-source-installation-on-apple-silicon) passed, Linux live path untested |
| C03 | Run mavris from arbitrary cwd | M migration | SATISFIED | — |
| C04 | Verify legacy command, same state and exits | M migration | SATISFIED | — |
| C05 | Install complete verified bundle without network attempts | 1389c06 [provisioning controls](../experimental-setup.md#mac-build-step-network-restriction) | IN_PROGRESS | No covered attempts in the [dev40 Linux rehearsal](../experimental-setup.md#linux-offline-observer-controls); [Python setup guard](../experimental-setup.md#offline-python-guard), [Mac parent traces](../experimental-setup.md#mac-offline-process-observation) [bootstrap and import replays](../experimental-setup.md#mac-bootstrap-and-import-checks) and [inherited denial](../experimental-setup.md#mac-provisioning-descendants) do not cover one complete installation tree; additional targets untested |
| C06 | Upgrade preserving state and refusing active audits | 6b78c14 [dev1 to dev2](../experimental-setup.md#dev2-upgrade), [dev31 evidence checks](../experimental-setup.md#dev31-evidence-preservation) | SATISFIED | Managed ARM64 wheels; no source deployment migration |
| C07 | Repair damaged components without changing evidence | 992449b setup_cli.py | SATISFIED | Deleted entry point and command restored on both arm64 test targets |
| C08 | Demonstrate rollback after failed upgrade | eb1c2fb [cancellation](../experimental-setup.md#setup-process-groups) | SATISFIED | Interrupted staging and injected failure retained prior commands on both ARM64 test targets; [dev39 Mac restoration after activation](../experimental-setup.md#restoring-the-original-scanner-after-activation) used the same schema, not database rollback |
| C09 | Verify uninstall retaining data and separate confirmed removal | 95bf0a1 [removal controls](../experimental-setup.md#removal-verification--95bf0a1) | SATISFIED | Managed ARM64 fixtures only; no atomic history rollback |
| C10 | Run doctor including permissions, integrity and advertised formats after setup | 6b78c14 [doctor controls](../experimental-setup.md#dev2-upgrade) | SATISFIED | RECORD checks detect drift, not independent authenticity |
| C11 | Execute all 20 applicable setup scenarios per target | 992449b [setup evidence](../experimental-setup.md), 7864f9d [state binding](../experimental-setup.md#dev16-rehearsal) | IN_PROGRESS | [Mac dev17 cases](../experimental-setup.md#dev17-rehearsal), [dev35 ARM64 recovery](../experimental-setup.md#dev35-installation-and-recovery); 19 and 20 open; other targets pending |
| C12 | Verify rights and secure authorization for original license | Owner confirmation 2026-12-21, [LICENSE](../../LICENSE) and NOTICE | SATISFIED | Original code only |
| C13 | Verify third-party obligations and include texts | ad0c481 [source notices](../../THIRD_PARTY_NOTICES.md), [SBOM mappings](../licensing.md#dev17-separate-source-notices), bb75462 [wheel notices](../licensing.md#notice-evidence-by-exact-wheel-member) | IN_PROGRESS | [Rust source notices](../licensing.md#picklescan-rust-source-notices); 65b7964 [native notices](../licensing.md#native-openssl-notice-bindings); [SciPy Mac reference and notice](../licensing.md#mac-scipy-library-comparison); [Mac companion bindings](../licensing.md#mac-companion-libraries); [Linux native notices](../licensing.md#linux-native-notice-coverage); [Sun notices](../licensing.md#sun-notices-in-the-mac-scipy-runtime); [YARA parser notice](../licensing.md#authenticode-parser-in-yara); [YARA engine and TLSH](../licensing.md#yara-engine-credits-and-tlsh); [installed supplemental texts](../experimental-setup.md#installed-native-notices); binary rights and runtime linkage still open |
| C14 | Audit all dependencies, native components and assets for licenses and vulnerabilities | f8da5b2 [target inventories and advisory comparison](../licensing.md#candidate-dependency-review--f8da5b2) | IN_PROGRESS | [Rust advisory check](../licensing.md#picklescan-rust-advisory-check); [Six-profile refresh](../licensing.md#dev17-advisory-comparison-against-release-inventories); [Four-target publication checks](../licensing.md#dev33-publication-checks-across-platforms); [Mac YARA library match](../licensing.md#mac-yara-library-comparison); [OpenSSL range matches](../licensing.md#openssl-advisory-comparison); [ARM64 runtime observations](../licensing.md#dev35-arm64-worker-images), [Mac companion symbols](../licensing.md#dev35-mac-companion-symbols), [Linux companion imports](../licensing.md#dev35-linux-companion-libraries); [Mac YARA scanner comparison](../licensing.md#mac-yara-scanner-comparison); native patch and license review still open |
| C15 | Generate and validate standard SBOM | c4942a2 release_evidence.py, test_release.py | SATISFIED | CycloneDX 1.6 XML validated for both arm64 wheel sets and build pins; repeat per release |
| C16 | Verify SHA-256 manifests, installer integrity and signing status | 95bf0a1 [offline installers](../licensing.md#managed-removal-refresh--95bf0a1) | SATISFIED | Unsigned private ARM64 candidates; not redistribution approval |
| C17 | Verify independent installation, CLI, configuration and operation from README | 39d614e [packaged instructions](../platform-support.md#scope-and-packaged-instructions) | SATISFIED | Both experimental ARM64 archives; repeat for new targets |
| C18 | Document security, limitations and supported platforms | 39d614e [packaged instructions](../platform-support.md#scope-and-packaged-instructions) | SATISFIED | No native Windows or x86-64 claims |
| C19 | Test troubleshooting and recovery instructions | 77f99f2 [recovery controls](../experimental-setup.md#recovery-controls) | SATISFIED | Mac and Debian container ARM64 setup only; repeat for each additional target |
| C20 | Verify qualified artifacts match one release and contain only approved files | 08fa403 package_contents.py, fbb1ff4 test_release.py, [dev31 rebuild](../licensing.md#dev31-rebuild-and-privacy-check) | IN_PROGRESS | Private candidate only |
| D01 | Freeze independently labeled inert cases and applicable capabilities | f5b5b76 [D01 evidence](../../results/comparison-dev1.md) | SATISFIED | — |
| D02 | Execute four matched conditions with versions and configurations | 27b0388 [D02 evidence](../../results/comparison-dev1.md) | SATISFIED | — |
| D03 | Calculate category-specific detection and coverage metrics | 27b0388 [D03 evidence](../../results/comparison-dev1.md) | SATISFIED | — |
| D04 | Compare workflow reliability and measured resource costs | 27b0388 [D04 evidence](../../results/comparison-dev1.md) | SATISFIED | — |
| D05 | Demonstrate incremental value and trade-offs with reproducible results | 27b0388 [D05 evidence](../../results/comparison-dev1.md) | SATISFIED | — |
| E01 | Close applicable A–D gates | P | IN_PROGRESS | Other gates open |
| E02 | Document security decisions, invariants, owners and conflicts | M code, 03bbe78; [ADR index](../architecture/adr/README.md) | SATISFIED | Architecture in this revision; controls remain separately gated |
| E03 | Verify all third-party attribution | M NOTICE | IN_PROGRESS | C13–14 |
| E04 | Resolve redistribution rights for each deliverable | P | BLOCKED | C13–14 |
| E05 | Verify final release artifacts | P | NOT_STARTED | C20 |
| E06 | Review repository and full history for sensitive content | 83e76af [reachable history review](#private-release-review) | SATISFIED | Repeat on exact publication revision and every new ref |
| E07 | Confirm no private data in release, history, logs or examples | 83e76af [identity review](#private-release-review), [dev33 artifact check](#dev33-source-preview-review) | IN_PROGRESS | Owner accepted retained historical GitHub contact metadata for source visibility only; final artifacts pending |
| E08 | Validate README, threat model and prominent unsupported scope | 39d614e [packaged instructions](../platform-support.md#scope-and-packaged-instructions) | SATISFIED | [Dev33 preview](#dev33-source-preview-review); repeat on final release |
| E09 | Verify SECURITY.md reporting process, release notes and consistent version identity | 83e76af [intake and version check](#private-release-review) | SATISFIED | [Dev33 preview](#dev33-source-preview-review); revalidate on release or visibility change |
| E10 | Obtain explicit owner authorization for public release | Owner directive, 2026-12-21; [scope](../qualification-plan.md) | SATISFIED | Public GitHub visibility and macOS release authorized; privacy, rights and build gates remain independent |

### Successor reporting acceptance

For the existing reporting and user guidance requirements, a package
assessment must explain what the loader configuration names, what static
links were found, what was not inspected, what has a trusted reference,
what is known about execution and what to do before granting tool access.
Do not infer compromise or trust from a variant label. An unlinked file is
not cleared by absence of a local import. The three renderings must use
the same evidence and decision. At eec2cd7 [tests 150–151](../../tests/test_audit.py)
cover mapping, one-hop imports, process markers and unresolved references.
This is bounded static evidence, not a complete runtime dependency graph.
Release verification must still check these explanations on each claimed
target. The earlier baseline is unchanged.

## Private release review

**22 December 2026 · Current scope.** The repository is public as a source
preview. The owner accepted the retained historical contact metadata for
that scope. This supersedes the earlier visibility hold, not the review
of final release contents. No installer or stable release is authorized
by that decision. E07 remains open for release artifacts. At 305a2c9 the
reachable history check covered 178 commits with zero non-noreply author
or committer addresses. It cannot certify deletion of unreachable objects.

**21 December 2026 · E07 still open.** All 145 rewritten commits retained
their file trees, messages and parent relationships. The sanitized clone
passed content checks on 720 unique blobs with zero non-noreply author
or committer addresses. Current documentation uses the remapped revisions.
Historical result files retain the original identifiers. Do not merge an
old clone back into this history. A direct, authenticated lookup still
returned old metadata after the rewrite. At that point publication was on hold
pending review of server retention and release contents.

**E06 · 83e76af, 13 December 2026.** The non-shallow checkout had one
branch, main, no tags and one corresponding advertised remote ref.
Git object integrity passed. Enumerated 76 reachable commits, 269 trees
and 414 unique blobs, including prior versions. Gitleaks 8.30.1 reported
no matches over all 76 commits. The separate object and index pass checked
paths, modes, UTF-8 content, the two reviewed config defaults, commit text
and local home-path markers. The only approved link is the compatibility
launcher. Both disposable controls passed, including detection of a
synthetic token staged but not in the working file and one removed in a
later commit. No working credentials were used as fixtures.

The additional path review found documentation examples, test locations,
shared storage defaults and an upstream rule literal, not a local model
inventory. The tracked config defaults have empty roots and log lists.
Never edit them with private settings. Keep personal configuration and
reports outside Git. No private model bytes, raw reports or registry files
were identified. This is a review result, not a guarantee of absence.

**E07 stays open.** One distinct author/committer address is not a GitHub
no-reply address. The owner must review publication of the name and contact
metadata. Do not copy it into evidence, rewrite history or change Git
identity automatically. No release authorization is implied. Unreachable
objects, untracked data, host-side logs, private release directories,
issues and external copies are not covered by the Git checks.

From a trusted checkout, stage only reviewed files. Check the index and
all local refs before pushing; confirm the latest remote ref set before
release. Never upload scan reports. The script does not read unstaged
file contents, install a hook, or authorize publication.

    git rev-parse --is-shallow-repository
    git fsck --full --no-reflogs --no-dangling
    git diff --cached --check
    python3.12 -IB tests/test_private_review.py
    python3.12 -IB scripts/private_review.py
    gitleaks git --log-opts='--all --full-history' --ignore-gitleaks-allow --redact=100 --no-banner --no-color .

**E09 · 83e76af.** Confirmed the repository was private, issues enabled
and owner matched [SECURITY.md](../../SECURITY.md). No issue was sent.
That route is for sanitized collaborator reports only, not a confidential
mailbox. Checked internal links and 1.1.0.dev5 in the application, setup,
project metadata, README, changelog, [release notes](../../RELEASE_NOTES.md),
wheel METADATA and source PKG-INFO. This verifies consistency, not a stable
release, response time or external reporting channel.

### Dev33 source preview review

22 December 2026 · 56de978 · E07–09. The [dev33 review directory](../licensing.md#dev33-packaging)
passed the manifest and privacy checks: 214 entries and 573 text records.
Third-party wheels were checked against locks, not inspected for private
content by that check. The package allowlists, code, rules and notice
bytes matched. E07 remains open for final artifacts.

The README identifies the source preview and native advisory hold before
installation, separates the Apple Silicon baseline from experimental
Debian ARM64 and untested platforms, and explains why a clean scan cannot
establish safety. Checked 1.1.0.dev33 in the CLI source, installer,
project metadata, README, change log, release notes, wheel METADATA and
source PKG-INFO. This is not a stable version claim.

GitHub reported a public repository with issues enabled and private
vulnerability reporting disabled. Follow [SECURITY.md](../../SECURITY.md):
use an established private channel or ask for one without posting any
details. No test issue was sent. No confidential delivery route or response
time was verified.

## Comparative protocol · D only

Before looking at outputs, freeze a fixture manifest with byte hashes, expected
observation, independently justified threat label, applicability, and intended
workflow outcome. Begin with the existing inert structural, template, payload,
integrity and negative controls. Include an authorized positive and benign
negative per measured property. Use reviewed public specimens only if inert;
no live malware. Record one unit per fixture × property × condition, plus a
separate package/run unit for workflow tests.

Run the same bytes and permitted scope through Radar alone, ModelAudit alone,
their union (retain disagreement and gaps), and MAVRIS. Pin releases, adapter
options, machine, policy, seed, order and cache state. Counterbalance order;
separate cold and warm runs. Compare FULL to equivalent static checks, never
QUICK to FULL. Report raw TP/FP/TN/FN by condition and category, unsupported,
inconclusive and failed counts separately, coverage denominators, unique valid
detections and misses. A skipped case cannot be a true negative. Separate
package grouping, provenance, escalation, decision repeatability and recovery
after an interrupted or failed check from detection quality. Measure wall time,
fingerprinted/sample bytes vs measured total I/O and peak resident memory,
labeling unavailable measurements. Publish the exact fixtures, expectations,
normalized results and reproduction commands after privacy review. Explain
where the combination adds evidence or loses coverage. Do not prescribe a
speed or detection threshold before establishing a baseline. D does not gate A.

## Successor S · Portable signature packs

[ADR-016](../architecture/adr/ADR-016.md) governs this separate successor
scope. S01–S14 are mandatory **for S only**. They neither reopen A nor
alter the A–E denominator, execution order or publication criteria.
References to ad0c481 identify existing code to preserve, not proof of
successor behavior. Use inert fixtures and disposable registries only.

| ID | Acceptance condition and verification method | Revision / evidence | Status | Missing evidence or blocker |
|---|---|---|---|---|
| S01 | Re-run legacy JSON import, CLI, retained update and report comparisons unchanged | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | T71–75, legacy import and coexistence verified; historical reports unchanged |
| S02 | Activate independent publishers with overlapping IDs and independent version sequences | 2fbd92a [registry tests](../../signatures/README.md#registry-controls) | SATISFIED | Two independent scopes with shared rule ID, JSON library only |
| S03 | Validate bounded signed manifests, schema, size and member digests; reject duplicates and ambiguous paths | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | JSON schema 1 and restricted text YARA schema 2; no archive import |
| S04 | Verify valid signatures with pinned publisher keys; deny foreign keys and unauthorized rotation | 2fbd92a [registry tests](../../signatures/README.md#registry-controls) | SATISFIED | Persistent pins and explicit rotation; caller controls local trust |
| S05 | Exercise malformed, unsupported and unapproved imports; verify no auto-activation through any configured adapter | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | Offline only; pending releases do not activate or permit PASS |
| S06 | Validate portable YARA provenance, positive and negative fixtures, isolation, timeout, scope and forbidden dependencies | 77b66fd [persistent controls](../../signatures/README.md#persistent-restricted-yara-controls), 848c608 isolation | SATISFIED | Restricted signed text profile in disposable registries only; no external rights or production approval |
| S07 | Round-trip provenance, license, confidence, scope, signer, review and activation history in SQLite and reports | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | Registry history plus installed JSON and HTML match receipts; synthetic keys only |
| S08 | Test correction, retirement, revocation, expiry, anti-rollback and inconsistent histories across restarts | af40ade [withdrawal controls](../../signatures/README.md#local-indicator-withdrawal) | SATISFIED | Offline JSON lifecycle, local withdrawals only |
| S09 | Inject validation and commit failures; retain the last valid set without reviving withdrawn content | 2fbd92a [registry tests](../../signatures/README.md#registry-controls) | SATISFIED | Malformed input and forced SQLite COMMIT failure; no fallback after withdrawal |
| S10 | Compare stored hashes, identities and versions; prove selective invalidation and no unconditional weight reads | 50b1268 [signed refresh](../../signatures/README.md#selective-refresh-in-dev10) | SATISFIED | Seven-property replay, scoped member reads and full escalation controls on ARM64; limited to supported predicates |
| S11 | Exercise all indicator kinds, scoped patterns, partial reads and unsupported cases; mandatory gaps prevent PASS | 3af7358 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | Seven JSON kinds, restricted YARA, failed controls, incomplete member and withdrawal; no advisory-range or SHA-1 claim |
| S12 | Verify disconnected local import, review, activation and use with no external requests | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | SATISFIED | Disposable offline library and installed audit path; not a production trust grant |
| S13 | Re-run applicable INV-001–020 checks including non-execution, local privacy and historical integrity | 15105d5 [receipt checks](../../signatures/README.md#controls-and-limits) | IN_PROGRESS | ARM64 regression and full-report checks; publication privacy review remains open |
| S14 | Document schema, key management, adapters, commands, failure recovery and results; reproduce on supported targets | b205db4 [signed controls](../../signatures/README.md#signed-assessment-controls) | IN_PROGRESS | [Offline management](../../signatures/README.md#offline-management) at 0b4a91c; [MISP and STIX offline review](../../signatures/candidates/README.md#review-a-local-threat-feed) tested on ARM64; broader target and source adapter evidence still open |
