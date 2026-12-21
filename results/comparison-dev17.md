# Apple Silicon effectiveness check · 21 December 2026

MAVRIS 1.1.0.dev17, source b1dde45, macOS 27.3 arm64, CPython 3.12.8,
sandbox-exec. The regenerated [frozen fixtures](../tests/comparison/README.md)
matched cases.json byte for byte. The runner compared FULL with GGUF Radar
0.2.0, ModelAudit 0.3.0 and their union using only the reviewed interfaces.
The scorer validated a first pass and a reversed-order repeat. All 48
case/condition outcomes agreed across rounds, including coverage gaps,
decision codes and exits where present.

MAVRIS detected all six intended signals without alerting on the six matched
negative controls. It caught the instruction missed by the union. Reference
comparison and non-finite float detection expanded scope rather than fixing
upstream misses. A tensor overlap still produced BLOCK alongside a coverage
gap. The elapsed times below include different work; the small synthetic
inputs do not predict large-model throughput or real-world detection rates.
The repeat is not an independent sample. No live malware or inference was used.

TP/FP/TN/FN denote property-level true/false positives and negatives.
U = unsupported, I = inconclusive, F = failed. Asterisk = detection with
a coverage gap. Peak memory is the runner's reported maximum, not aggregate
memory. Hashed bytes are not total I/O.
### First pass

Case | Package B | Radar | ModelAudit | Union | MAVRIS | Decision
---|---:|---|---|---|---|---
overlap-negative | 84 | U | TN | TN | TN | PASS
overlap-positive | 148 | U | TP* | TP* | TP* | BLOCK
overlay-negative | 68 | TN | I | I | TN | PASS
overlay-positive | 73 | TP | TP | TP | TP | BLOCK
elf_marker-negative | 68 | TN | U | TN | TN | PASS
elf_marker-positive | 130 | TP | U | TP | TP | BLOCK
instruction-negative | 146 | TN | U | TN | TN | PASS
instruction-positive | 147 | FN | U | FN | TP | REVIEW
nonfinite-negative | 84 | U | U | U | TN | PASS
nonfinite-positive | 84 | U | U | U | TP | REVIEW
digest-negative | 84 | U | U | U | TN | PASS
digest-positive | 84 | U | U | U | TP | BLOCK

Condition | TP | FP | TN | FN | U | I | F | Scored / 12 | Elapsed ms | Reported B | AST B | Hashed B | Peak KiB
---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:
Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 737.0 | 339 | 125 | — | 40544
ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 2881.1 | 346 | — | — | 68256
Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 3300.7 | 685 | 125 | — | 68384
MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 9237.1 | — | — | 1200 | 99648

### Repeat

Case | Package B | Radar | ModelAudit | Union | MAVRIS | Decision
---|---:|---|---|---|---|---
overlap-negative | 84 | U | TN | TN | TN | PASS
overlap-positive | 148 | U | TP* | TP* | TP* | BLOCK
overlay-negative | 68 | TN | I | I | TN | PASS
overlay-positive | 73 | TP | TP | TP | TP | BLOCK
elf_marker-negative | 68 | TN | U | TN | TN | PASS
elf_marker-positive | 130 | TP | U | TP | TP | BLOCK
instruction-negative | 146 | TN | U | TN | TN | PASS
instruction-positive | 147 | FN | U | FN | TP | REVIEW
nonfinite-negative | 84 | U | U | U | TN | PASS
nonfinite-positive | 84 | U | U | U | TP | REVIEW
digest-negative | 84 | U | U | U | TN | PASS
digest-positive | 84 | U | U | U | TP | BLOCK

Condition | TP | FP | TN | FN | U | I | F | Scored / 12 | Elapsed ms | Reported B | AST B | Hashed B | Peak KiB
---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:
Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 702.5 | 339 | 125 | — | 40416
ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 2547.2 | 346 | — | — | 68352
Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 3209.4 | 685 | 125 | — | 68320
MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 8749.5 | — | — | 1200 | 99552

Separately, tests/test_audit.py passed 156 of 156 regression tests in 92.596 seconds on this revision and host.
