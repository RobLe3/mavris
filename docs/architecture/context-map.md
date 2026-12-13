# In-process contracts

```mermaid
flowchart TD
    CLI[CLI and orchestrator] -->|request| I[01 Inventory]
    I -->|membership| S[02 Inspection]
    I -->|scope and gaps| A[05 Risk and Assurance]
    U[Reviewed upstream scanners] -->|untrusted results| ACL[02 Adapter and validation]
    ACL --> S
    S -->|observations and coverage| A
    S -->|fingerprints| P[03 Integrity and Provenance]
    T[Approved references] --> P
    P -->|comparisons| A
    S -->|finding keys if requested| H[04 Incident Correlation]
    H -->|historical evidence| A
    A -->|assessment| R[06 Registry and Reporting]
    R -->|prior evidence| CLI
    OS[07 Platform and Distribution] -->|paths| I
    OS -->|isolation and limits| S
    OS -->|state location| R
```

Arrows express evidence dependencies, not services or strict call order. Use the [shared vocabulary](domain-model.md). Existing Python functions exchange dictionaries; the isolated child uses bounded process I/O. No event bus.

| Contract | Producer obligations and consumer checks |
|---|---|
| Inspection request | CLI supplies scope, roots, mode, configuration and permissions. Reject conflicting modes. Do not derive authority from artifacts. |
| Observation | Adapter ties scanner/version and artifact to mechanism, location, bounded evidence and suggested disposition. Validate child exit and result shape; never interpret scanner text as commands. |
| Coverage | Record applicable checks, scope, bytes or samples, failures and limits. Missing required results must reach policy even alongside findings. |
| Trusted reference | Configuration binds source, exact revision where applicable, artifact and expected algorithm/digest. Compare like representations only; missing reference remains unverified. |
| Security assessment | Bind package, policy, evidence, coverage, action and decision. Incident evidence remains separately attributable. Triage provides priority instead of approval. |
| Persistence | Associate results with run, policy and package, retain previous rows and distinguish interrupted work from completion. Render the recorded decision consistently in terminal, JSON and HTML; reconcile using tests/evidence_check.py. |
