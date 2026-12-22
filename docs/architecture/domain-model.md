# What MAVRIS assesses

The core domain is evidence-based security assessment of locally stored AI model artifacts and their supply chain integrity. Orchestration, integrity and provenance checks, coverage reconciliation and risk assessment answer **what was inspected, what was established, what remains suspicious and what is unknown**. They cannot establish absolute safety.

Discovery, package identification, historical correlation, history and reporting support that decision. Filesystems, SQLite, supervision, platform detection, scanner adapters and installation are infrastructure.

## Shared vocabulary and current representations

| Concept | Meaning and rc9 representation |
|---|---|
| Model / ModelRevision | Logical identity versus a particular version. Discovery uses a logical path key; snapshot or trusted revision context may be available. Neither path nor display name proves publisher identity. |
| ModelPackage | Weights, shards, configuration, tokenizer, templates and auxiliary objects belonging together. Discovery groups and audit.package own membership and completeness. |
| Artifact / Artifact Location | One inspectable file or content object versus a place to find it. Artifact dictionaries retain paths and physical identity. Sharing a file does not merge packages. |
| Fingerprint / TrustedReference | Digest of observed bytes versus independently approved expected identity or digest. TrustReferenceSet is the conceptual owner of configured bindings consumed by audit.provenance. |
| AuditRun / Inspection | A versioned request and lifecycle in runs versus a scoped examination with results in audits and artifact records. The run owns scope, interruption state and committed outcomes. |
| Observation / Finding | A scanner or check result versus a security interpretation supported by evidence. InspectionResult groups checks, issues, findings and explicit gaps. audit.record assigns stable finding keys. |
| Coverage / Assurance | How much of an applicable check ran versus the specific property the evidence verifies. A complete local hash assures byte identity for that read, not independent origin. |
| SecurityPolicy / RuleSet | Disposition and reuse rules in audit and triage versus versioned indicators and pinned scanner rules. The policy key binds inputs; rule changes can invalidate assurance. |
| Security Decision | Policy-derived result for explicit scope. SecurityAssessment is the package result plus findings, gaps and decision from audit.decide, not a scanner return code. |
| Incident Evidence / IncidentAssessment | Authorized historical record versus an interpretation of linked records. incidents.correlate owns source boundaries, identity, order and confidence. |

Aggregate names describe ownership, not new classes or SQL tables. The same artifact can contribute to multiple assessments; reuse of physical work never transfers package trust.

## Value semantics

Treat values as immutable snapshots even where represented by dictionaries. Changed evidence produces a new assessment, not an edit to the earlier value.

- **ModelIdentity** compares logical scope, **RevisionIdentity** compares source plus immutable revision. Unknown revisions do not establish equality.
- **ArtifactIdentity** compares reliable host file identity and stability metadata for the inspection window. Ambiguity precludes deduplication by identity. **ArtifactLocation** preserves the logical path and validated storage boundary even for aliases. **ArtifactFormat** is a recognized representation or explicitly unknown, not an extension claim.
- **ArtifactDigest** compares algorithm and complete digest (64 hex digits for SHA-256). A sampled window is not a full fingerprint.
- **InspectionScope** binds package membership, requested depth and applicable checks. **EvidenceLocation** binds the artifact or record to a field, tensor, record ID or bounded offset and length where available.
- **Severity** measures potential impact, **Confidence** the support for the claim. Compare within each scale, not between them. **CoverageStatus** includes check, scope, completion and sampling limits. Missing status cannot imply success.
- **ScannerIdentity** includes component and version. **PolicyVersion** identifies effective rules and settings. **PlatformCapabilities** distinguishes available, applied and verified controls. Never infer equivalent coverage from a common OS name. A host change invalidates cached approval (T137).
- **SecurityDecision** is one of the four [policy values](README.md) for a particular scope and evidence set. Reuse retains its original age and limitations.

## Detection content · successor vocabulary

These are conceptual boundaries, not new runtime classes. See
[ADR-016](adr/ADR-016.md) and the [inactive register](../../signatures/candidates/README.md).

* **IntelligenceSource** identifies a publication, revision and collection
  date. **PublisherIdentity** binds a locally trusted authority to approved
  keys; a source URL is not that binding.
* A **ThreatIndicator** is a typed value with context and provenance.
  A **DetectionRule** describes the bounded evidence needed for a match.
  A **SignaturePack** versions both under a publisher and immutable manifest.
  A publisher signature authenticates content, not detection accuracy.
* **DetectionScope** identifies an artifact or package, format, region and
  completeness. **SignatureMatch** binds a rule version to observed evidence
  in that scope. **IndicatorConfidence** is independent of impact and action.
* **RuleValidationResult** records controls, failures, resource observations
  and coverage limitations. **RuleLifecycleState** records an explicit
  transition; a successful test cannot grant approval or activate content.
