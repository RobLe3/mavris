# MAVRIS qualification sequence

[Architecture](architecture/README.md) · [Definition of Done](qualification/definition-of-done.md)

This is a work plan, not a release or support claim. The original v1 requirements
and Goals A and B are cumulative. Separate source visibility from binary release approval; preserve one Python
implementation, static-only scanner allowlist and existing registry. Never put
real models, inventory, paths, history, credentials, reports, logs, environments,
wheelhouses or release binaries in Git or CI. Use only inert fixtures in CI.
Require secret checks and artifact content review before release.

## Release order — 21 December 2026

Ship macOS Apple Silicon first. The owner authorized a public GitHub repository
and macOS release. Before changing visibility, review contact metadata and
all reachable history, clear rights for tracked assets and check repository
surfaces for private data. The owner accepted the retained GitHub contact metadata for source visibility on 22 December. This does not authorize publishing to package indexes.

Qualify one exact macOS release candidate against the applicable A–E criteria.
The rc15 baseline is evidence for its own revision, not installer approval for
dev16. Verify both installation modes, isolation, state preservation, notices,
SBOM and hashes on the release build. Do not tag an experimental build as stable.
Resolve the final version against existing development versions before tagging.

Linux ARM64 and x86-64 follow, then native Windows, then expanded intelligence.
Keep their open criteria in the overall dashboard; do not count deferred tests
as passed or use them to block a macOS-only claim. The following engineering
steps apply per target, with shared tests and one codebase.

**Documentation after the current release checks.** Start the README
with a short Mac path from installation to the first result and next
action. Link to deeper examples for trust references, selective checks,
incident evidence and release verification. Keep limitations beside the
relevant instructions. Use the MAVRIS identity consistently. Prefer a
compact logo and an accessible workflow graphic with a static fallback;
keep commands, warnings and decisions readable without images or motion.
Refresh source and wheel pins after reviewing packaged README changes.

## Order and evidence

1. **Qualified: rc15 macOS arm64 baseline.** See the A18 review and classified gaps in [coverage](../results/COVERAGE.md),
   preserve the original 30 cases and extensions, check installation and sandbox
   positive and negative controls, reconcile full inventory and real read-only
   reassessment, and record the precise revision and limitations. No changes
   to deployed code during a run. Do not tag an unresolved candidate.
2. **Active: macOS release qualification first.** Inventory OS assumptions before
   adapting the smallest interfaces needed for paths, model locations, filesystem
   identity, process supervision, isolation, resource monitoring and local evidence.
   Keep the shared audit engine, SQLite history, reports and scanner APIs.
   Preserve existing macOS state in place; separate new install resources from
   user state. Include platform and isolation in cache policy. Add targeted
   sidecar checks with explicit current/stale/unverified evidence, never a fresh
   full verdict. Retain QUICK, FULL and INVESTIGATE.
3. Review rights, component and asset licenses, vulnerabilities and native
   dependencies. The owner confirmed rights and approved Apache-2.0 for
   original code only. Retain Radar CC-BY-4.0 attribution, revision, change status
   and separate research provenance. Block affected redistribution on unknown
   rights. Produce LICENSE, NOTICE.md, LICENSES/, THIRD_PARTY_NOTICES.md and
   docs/licensing.md. Do not publish to package indexes, reserve names or create signing identities.
4. Build one PEP 517 sdist and wheel with packaged rules and shared `mavris`,
   `model-audit` (compatibility) and `python -m mavris` entry points. Start
   with Python 3.12. Recheck `mavris` distribution and namespace availability
   before finalizing package metadata. Pin build tools separately. Lock approved
   binary wheels per target with exact versions, URLs, filenames and SHA-256;
   no fallback to source builds. Record libc requirements. Validate installation
   from source, built wheel and local hash-locked wheelhouse.
5. Use `mavris-VERSION-macos-arm64.tar.gz`, `mavris-VERSION-linux-x86_64.tar.gz`
   and `mavris-VERSION-windows-x86_64.zip` conventions for qualified targets.
   Preserve legacy state in place on upgrades. Produce per-user dependency-managed setup first, then self-contained offline
   setup from the same release. Both automate all scanner installation, verify
   prerequisites, space, release hashes and isolation, stage changes with rollback,
   respect active-run locks and existing commands, run doctor and offer only
   opt-in inventory/quick. Unix install.sh and native Windows setup.ps1 must
   support interactive, unattended, dry run, prefix, offline, upgrade, repair and
   uninstall with data retained by default. Separate config removal and explicit
   history deletion. No elevation, inference stacks, execution-policy weakening
   or unverified runtime downloads. Include approved runtime where required.
   Evaluate MSI/setup and macOS PKG feasibility; native formats are secondary.
6. Run both matrices below per target. Retain sanitized commit, version, OS,
   CPU, Python, dependencies, artifact IDs, isolation, test counts, failures,
   skips with reasons and limitations. Compare normalized findings without
   erasing security differences. Use eligible private CI budget only; pin actions
   by immutable revision and minimize permissions. No unapproved self-hosting.
7. Document verified commands, scanner coverage, safety and privacy limits,
   configuration, benchmark scopes, troubleshooting, migration, rollback,
   development and licensing in README and focused guides. Include CHANGELOG,
   release notes, SHA256SUMS, SBOM.cdx.json from maintained tooling, notices,
   signature status and actual reproducibility scope. Keep artifacts local,
   push source and sanitized results to private main. Check all original and
   A §22 / B §14 gates before final delivery.

## Platform states before portability work

macOS arm64 is QUALIFIED for the rc15 source deployment on macOS 27.2.1 with Python 3.12.8 only. New portable builds remain EXPERIMENTAL until requalified. macOS x86_64,
Linux x86_64 and aarch64, Windows x86_64 and conditional Windows arm64 are
NOT_TESTED. Do not infer native Windows from WSL, musl from glibc, or one
Linux distribution from another. Use UNSUPPORTED for unmet prerequisites and
QUALIFIED only with actual evidence. Evaluate sandbox-exec, Linux namespace
and resource controls, and Windows restricted tokens/AppContainer and Jobs.
Record provider, availability, applied vs verified restrictions, missing
capabilities, resource limits and termination separately. Never silently run
unrestricted scanners when mandatory isolation fails.

## Portability regression matrix (A §19.2, not yet qualified)

01 wheel install · 02 platform lock · 03 arbitrary cwd · 04 OS/CPU ·
05 per-user directories · 06 Unicode/spaces · 07 native discovery ·
08 custom roots · 09 soft/hard links · 10 junctions/reparse points ·
11 locked/inaccessible files · 12 interruption recovery · 13 child termination ·
14 memory/timeout · 15 denied network · 16 denied writes · 17 missing isolation ·
18 missing optional scanner · 19 normalized equivalence · 20 exit semantics ·
21 registry migration · 22 offline install · 23 packaged rules · 24 notices ·
25 CLI/documentation parity.

## Setup regression matrix (B §14, not yet qualified)

01 fresh · 02 missing prerequisites · 03 unprivileged · 04 dependency integrity ·
05 CLI from arbitrary cwd · 06 doctor · 07 inert quick scan · 08 upgrade ·
09 preserve history · 10 failed-upgrade rollback · 11 repair · 12 retain data
on uninstall · 13 explicit complete removal · 14 offline · 15 Unicode/spaces ·
16 unattended · 17 unsupported CPU · 18 model bytes unchanged · 19 offline
network denial and no attempts · 20 all notices included.

## Identity and continuity

The private repository was renamed in place to [RobLe3/mavris](https://github.com/RobLe3/mavris).
The original checkout directory remains named `model-audit`. Its existing
workspace-scoped memory stays attached to that root; MAVRIS maps to that same
project. Do not copy records to another namespace or query global memory.
Do not rename the checkout without separately arranging memory continuity.
Past release records and identifiers remain historical evidence. Existing
`LMSCA-*` definitions stay stable; reserve `MAVRIS-*` for new definitions.

## Successor enhancement · S

Portable signature packs follow the existing qualification work. They do
not preempt active portability or installer checks. See [ADR-016](architecture/adr/ADR-016.md)
for the trust model and the [S gates](qualification/definition-of-done.md#successor-s--portable-signature-packs)
for acceptance. No automatic feed collection, activation or model rescan
is authorized by recording this enhancement.
