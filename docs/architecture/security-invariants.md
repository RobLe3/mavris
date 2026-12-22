# Security invariants

These are obligations, not universal proofs. VERIFIED below means only the cited controls on the [ledger's M revision](../qualification/definition-of-done.md). X marks additional rc10 evidence. T refers to numbered shared cases, R to report tests. IMPLEMENTED denotes a control with remaining verification work. Keep open issues attached to existing gates.

| ID | Invariant | Evidence and limits |
|---|---|---|
| INV-001 | Never execute untrusted model artifacts, code, templates or pickle objects. | VERIFIED on inert paths T08–11,96,111 and controls.py; preserve reviewed allowlist. |
| INV-002 | Digest identifies the exact inspected bytes. | VERIFIED T14,20,104–105,147 and F comparison; no atomic snapshot claim. |
| INV-003 | Many-to-many package associations survive physical deduplication. | VERIFIED T16–17,65,118. |
| INV-004 | Missing or denied required files cannot establish completeness. | VERIFIED T12–13,19,40. |
| INV-005 | Scanner failure is not negative threat evidence. | VERIFIED T25–26,101 and X T120–121 including simultaneous BLOCK and zero checks. |
| INV-006 | Absence of detections is not proof of safety. | VERIFIED counterexample T47 and unverified origin T15. |
| INV-007 | QUICK cannot confer fresh full PASS. | VERIFIED T45–48,55. |
| INV-008 | TARGETED cannot renew stale or uninspected properties. | VERIFIED 7b72793 T138–142 and disposable CLI, development controls; see dev9 below. |
| INV-009 | Local hashes never replace independent references. | VERIFIED T14–15,34,56. |
| INV-010 | Severity and confidence are independent. | VERIFIED T76 and X T123: changing the disposition does not increase evidence confidence. |
| INV-011 | Instructions do not establish execution. | VERIFIED T28–29,78. |
| INV-012 | Execution alone does not establish intent, causality or compromise. | VERIFIED attribution limits T79–85,88; no intent inference. |
| INV-013 | Unsupported mandatory checks remain visible. | VERIFIED T52,59,107 and X T120–122 for tested contracts and truncation. |
| INV-014 | Preserve completed historical evidence. | VERIFIED M migration comparison, R and T21; future upgrades require recheck. |
| INV-015 | Material changes invalidate affected reuse. | VERIFIED T23–24,57–60,69,89,114,137 on ARM64 macOS and Linux. T137 simulates a host change. |
| INV-016 | Changes during inspection invalidate affected results. | VERIFIED T20,147 (dispatch and open-file checks; no continuous monitoring). |
| INV-017 | Mandatory isolation failure prevents unrestricted scanning. | VERIFIED controls.py and T114–115,130 on tested ARM64 hosts; [dev5](../platform-support.md#worker-identity-controls). |
| INV-018 | Reports cannot grant stronger assurance than recorded evidence. | VERIFIED R, T27,90,106 for tested paths. Reconcile each release. |
| INV-019 | Publication must not expose private workstation or incident data. | BLOCKED pending E07 and repeat E06 at publication; T77,87 are local controls only. |
| INV-020 | Software qualification is independent of model approval. | VERIFIED by comparing F assessments and M test results; A18 closed for rc15 macOS ARM64 only. |

Classify gaps using [coverage evidence](../../results/COVERAGE.md). An external trust dependency, upstream limitation, unsupported format, incomplete package, environmental restriction or intrinsic detection limit does not excuse a defect in how MAVRIS records or reports it.

### dev9 regression scope

At b205db4 both local ARM64 test environments passed T01–149,
19 evidence tests and the controls.py positive and denial checks.
This adds Linux container evidence for INV-008 and INV-015. The
[signed controls](../../signatures/README.md#signed-assessment-controls)
also exercise current dispositions, withdrawal, prior-report preservation,
worker failure and changed cache scope. This is not a publication review
or proof that a cross-host cache transfer is valid. INV-019 remains open.

### dev15 reference and scope controls

At d7b36d5, T155 separates unverified model files from matched configuration,
then checks historical reuse and a change to the effective reference policy
(INV-009, INV-015). T156 supplies a simulated LFS digest different from a
matching configured pin. The result requires review. Targeted provenance
remains unverified and the model file is out of scope. T141 checks that an
earlier integrity block appears as historical evidence, not as a new
targeted observation (INV-008, INV-018). Existing stored results are not
rewritten. The wheel CLI also tests a numerical anomaly despite a matching
digest. No live registry request was required.

Mac and local Debian ARM64: 156/156 shared tests passed on each. Host and
report controls: 25 passed plus one Linux-only skip on Mac, 26 passed on
Debian. Each passed 32 pack tests in source and installed forms. The 23
normalized wheel cases matched one another and dev14. These checks do
not establish model behavior or publication clearance.
