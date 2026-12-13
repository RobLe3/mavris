# What did MAVRIS add? · 13 December 2026

On this fixed panel, MAVRIS flagged one instruction the combined adapters
missed. It also checked two properties outside their reviewed interfaces:
a non-finite float and a mismatch against an independent synthetic digest.
Those two are **coverage differences**, not scanner misses. MAVRIS took
more time and memory. This comparison says nothing about the frequency of
such cases in downloaded models, or the safety of any installed model.

## D01–03 · Matched observations

[Labels, bytes and scoring protocol](../tests/comparison/README.md)
frozen at 711115f, runner and scorer 0247726, MAVRIS 1.1.0.dev1.
Twelve familiar case/property pairs, not twelve independent models.
No selection by outcome. One positive and one negative per property.
All 48 condition cells agreed across first and repeat rounds on both
hosts (192 cells including unsupported; not 192 independent samples).
The union's members reproduced the standalone states, reported byte
counts and gaps. MAVRIS reproduced the same codes, decisions and exits.

TP/FP/TN/FN denote a correct/incorrect positive or correct/incorrect
negative for the named property. U = unsupported by this adapter;
I = inconclusive; F = failed. An asterisk retains a coverage gap
alongside a specific detection. Scored includes such detections.
Each entry below counts once per round and host.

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

* Both paths detected appended bytes. On the clean GGUF control,
  Radar identified the boundary. ModelAudit reported 57 of 68 bytes
  with no explicit trailing-content result. Our conservative scoring
  withheld negative credit for it and the union, not a false alarm.
* Only Radar supplied the specific ELF marker among the upstream paths.
  The prefix cannot run. Only ModelAudit supplied the overlap check;
  its failed offset check was usable even with incomplete inspection.
  MAVRIS retained the gap alongside BLOCK.
* The tool-conditional disclosure request triggered LMSCA-TPL-001;
  Radar AST did not raise an alert at the frozen threshold. No template
  was rendered. Neither the marker nor the instruction proves execution.
* All six benign controls received scoped approval with synthetic
  references. Four positives were blocked and two sent to review.
  A nonzero exit alone earned no detection credit.

## D04–05 · Cost and operational scope

Elapsed milliseconds sum applicable calls, including process startup and
for MAVRIS the full package workflow, registry and report handling.
Peak KiB is the largest reported individual process high-water mark
(getrusage, including child peaks where available), not simultaneous
tree RSS. Reported B sums upstream counters, AST B counts sidecar input,
Hashed B counts actual MAVRIS fingerprint bytes. Union can count bytes
twice. Dashes mean unavailable or outside that measurement. No measured
total device I/O or separate sample-read counters. The package panel
totals 1,200 bytes. Neither throughput on real weights nor a speed ratio
between unequal workloads can be inferred.

Host / round | Condition | TP | FP | TN | FN | U | I | F | Scored / 12 | Elapsed ms | Reported B | AST B | Hashed B | Peak KiB
---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:
Mac First | Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 711.3 | 339 | 125 | — | 41088
Mac First | ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 2636.0 | 346 | — | — | 68864
Mac First | Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 3232.7 | 685 | 125 | — | 68912
Mac First | MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 8770.2 | — | — | 1200 | 99104
Mac Repeat | Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 708.9 | 339 | 125 | — | 41072
Mac Repeat | ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 2487.5 | 346 | — | — | 68896
Mac Repeat | Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 3187.9 | 685 | 125 | — | 68992
Mac Repeat | MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 8725.8 | — | — | 1200 | 99824
Linux First | Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 1500.8 | 339 | 125 | — | 42892
Linux First | ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 3338.4 | 346 | — | — | 68308
Linux First | Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 4817.1 | 685 | 125 | — | 68284
Linux First | MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 13455.4 | — | — | 1200 | 97156
Linux Repeat | Radar | 2 | 0 | 3 | 1 | 6 | 0 | 0 | 6 | 1487.1 | 339 | 125 | — | 44860
Linux Repeat | ModelAudit | 2 | 0 | 1 | 0 | 8 | 1 | 0 | 3 | 3315.0 | 346 | — | — | 68308
Linux Repeat | Union | 3 | 0 | 3 | 1 | 4 | 1 | 0 | 7 | 4861.4 | 685 | 125 | — | 68332
Linux Repeat | MAVRIS | 6 | 0 | 6 | 0 | 0 | 0 | 0 | 12 | 13490.0 | — | — | 1200 | 95348

First = empty application registry at panel start. Repeat reverses
condition order with existing history but every FULL inspection was fresh.
The fixtures were just written and hash-checked. Neither round represents
cold storage. No seed or randomized order. No failed calls in these panels.

Separate macOS workflow checks: **10/10 passed in 9.850 s**. A missing
shard prevented approval. Two cache revisions shared one physical artifact.
Interruption during the second model left one reusable and one requiring
inspection. A timeout returned INCOMPLETE. A changed template triggered
targeted hashing of that sidecar alone, with numerical assurance marked
stale. An unavailable isolation provider prevented reuse of earlier approval.
The reviewed standalone paths and their union return observations, not
package grouping, reference management, recovery or a persistent decision.
These functions were not scored as upstream failures.

## Reproduce locally

Use the verified Python environment matching requirements.lock on macOS
or requirements/cp312-linux-arm64.lock on Linux. No online checks.
GGUF Radar 0.2.0, ModelAudit 0.3.0, Safetensors 0.8.0, yara-python 4.5.4,
NumPy 2.5.5 and gguf 0.19.0. Default adapter settings, bundled seed and
YARA, config.example.toml plus frozen fixture references only.

* macOS 27.2.1 arm64, CPython 3.12.8, sandbox-exec.
* Local Debian 13 arm64 container, LinuxKit 7.0.14, glibc 2.41, CPython
  3.12.13, Landlock + seccomp, network disabled, two CPUs, 2200 MiB
  memory limit, tmpfs. This is not qualification of native Linux or Windows.

From the project root, using the matching interpreter:

```sh
umask 077
python3.12 -IB tests/comparison/fixtures.py | cmp - tests/comparison/cases.json
python3.12 -IB tests/comparison/run.py | python3.12 -IB tests/comparison/score.py
python3.12 -IB tests/test_audit.py TestAudit.test12_missing_shard \
  TestAudit.test16_cache_symlinks TestAudit.test17_hardlinks TestAudit.test21_resume \
  TestAudit.test22_new TestAudit.test23_template_change TestAudit.test115_supervision_timeout \
  TestAudit.test138_targeted_template_change TestAudit.test139_targeted_not_a_full_baseline \
  TestAudit.test140_targeted_failure_invalidates_prior_pass
```

The scorer rejected missing, extra and duplicate-substitution cells in
local checks. Recompare labels separately from timings on any new run.
