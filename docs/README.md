# MAVRIS · Start here

**Verify before you infer.** Check a downloaded model before giving it access
to a coding agent, shell or other tools. MAVRIS reads local files. It does
not run the model, change its weights or prevent another app from loading it.

[Installation and platform status](../README.md#install) · [Reading a result](#what-to-do-next) · [How the audit works](#inside-a-full-audit)

## Check one model

Already installed? Run these commands in Terminal. Replace the example
path with the folder containing the weights, tokenizer and settings.

```sh
mavris --doctor
mavris --quick --model "/path/to/model"
```

Doctor checks the installation. QUICK looks for early warning signs.
Neither approves a model. If QUICK says **NOW**, pause use and investigate.
**BEFORE_USE** means a full check is due. **NO_NEW_SIGNAL** means only
that the quick check found nothing new. Previous restrictions still apply.

For a new download, run the full check before use:

```sh
mavris --full --model "/path/to/model"
```

## What to do next

| Result | Next step |
|---|---|
| **BLOCK** | Do not use the package. Check the finding and verify the source and revision. |
| **INCOMPLETE** | Find the missing file, unavailable scanner or other coverage gap. Resolve it and rerun. |
| **REVIEW** | Read the flagged instruction, code reference or trust gap before connecting tools. |
| **PASS** | Check what the report covered. A pass cannot rule out a trained backdoor. |

A model described as *abliterated* or *obliterated* is not automatically
malicious. Compare it with the exact published variant, not the original
model's weights. Even a match cannot tell you whether it will follow
unsafe requests. [Read the evidence for a modified model](../README.md#reading-the-evidence-for-a-modified-model).

## Inside a full audit

![Example: MAVRIS groups local files, runs static checks and compares a full digest. A mismatch with a trusted reference leads to a BLOCK recommendation.](assets/mavris-workflow.svg)

In this example, the file differs from an independently trusted reference.
That tells you the bytes differ, not who changed them or why. First check
that the reference is for the same file, revision and quantization. The
report does not prove that a command ran.

## Go deeper

- [Daily commands and advanced options](../README.md#cli-reference--11-preview) — check new packages, inspect a change or review historical evidence.
- [How MAVRIS weighs evidence](architecture/README.md#decision-policy) — why a block and a coverage gap can coexist.
- [Matched scanner comparison](../results/comparison-dev17.md) — what the synthetic tests found and what they cannot prove.
- [Setup and recovery](experimental-setup.md) · [Platform evidence](platform-support.md) · [How to contribute](../README.md#how-to-help)

## Try the desktop concept

[Open the interactive preview](preview/README.md) to explore the scan
controls and sample reports. The preview uses simulated data only.
Use the command line for a real audit.
