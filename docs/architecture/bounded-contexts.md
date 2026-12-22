# Ownership boundaries

The CLI (audit.cli/run) validates requests and sequences one package at a time. These contexts describe responsibilities in the existing Python application, not deployment units.

| Context and source | Inputs → owned output | Boundary |
|---|---|---|
| BC-01 Inventory and Discovery · discovery.discover, resolve_lms | Authorized roots, runtime inventories and policy → logical packages, partials, shared artifacts and discovery gaps | Does not infer authenticity, execute model code or decide risk. |
| BC-02 Security Inspection · worker.run, scanners, audit.worker | Artifacts, rules, scope and isolation → structural, template, numerical, serialization and payload observations, failures and metrics | Reviewed adapters and parse_result normalize external data. Retain origin; CLEAN is not PASS. |
| BC-03 Integrity and Provenance · worker.fingerprint, audit.provenance, upstream_templates | Bytes, manifests, prior digests and independent references → exact comparisons, template differences and trust gaps | No trust from filenames; no claim about training. |
| BC-04 Incident Correlation · incidents.correlate | Explicit investigation, finding identity and approved local records → historical confidence, references, potential versus observed behavior and limits | No automatic host sweep or attribution by timestamp alone. |
| BC-05 Risk and Assurance · audit.record, package, decide, triage.screen | Policy and evidence from 01–04 → reconciled findings, severity, confidence, gaps, priorities, actions and one scoped decision where applicable | Sole package decision owner. Preserve overlapping concerns. |
| BC-06 Audit Registry and Reporting · audit.dbopen, can_reuse, reports | Versioned results → lifecycle records, reuse eligibility, historical views and escaped reports | Preserve history through migrations. Never upgrade decisions. Only sanitized summaries leave the workstation. |
| BC-07 Platform and Distribution · host.state_dir, isolation, scripts/setup.py | Host, filesystem and dependency capabilities → paths, restrictions, resource supervision and deployment status | No policy downgrade. Setup and removal have ARM64 test evidence; other targets remain unqualified. |

See the [context map](context-map.md) for exchanges and the [policy](README.md) for decisions.

## Signed detection content

[ADR-016](adr/ADR-016.md) extends four existing responsibilities. Offline controls are tested with disposable registries. No live feed or publisher trust is enabled by default:

* **BC-03** verifies publisher identity, keys, signed content and update history.
* **BC-02** accepts only the approved active snapshot and emits scoped rule
  observations and explicit coverage, including isolated YARA failures.
* **BC-05** reconciles matches and computes which assurance properties need
  rechecking. A publisher cannot dictate the package verdict.
* **BC-06** persists decisions, pack lifecycle events and historical matches
  separately from current verification, retaining previous evidence.
