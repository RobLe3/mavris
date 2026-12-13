# Reporting a MAVRIS security problem

MAVRIS is private. For a **sanitized report** from a collaborator, first
confirm that [RobLe3/mavris](https://github.com/RobLe3/mavris) still
shows **Private**. Open an issue there and mention @RobLe3. Everyone
with access to the repository may see the issue, including attachments.
Use an existing private channel with the owner instead if the description
itself is sensitive, access is unavailable or visibility changes. No
public reporting address, encrypted intake or response deadline is promised.

Include only the MAVRIS version and commit, operating system and CPU family,
inspection mode, affected check or finding ID, expected and observed behavior,
and steps using **inert synthetic data**. Say whether a relevant scanner
was unavailable or an isolation check failed. A screenshot or a full doctor
transcript is not required.

**Do not attach** real model files, private digests, local paths, audit
reports, registries, configuration, logs, command histories, incident
records, credentials, or a functioning malicious sample. Do not reproduce
a finding by loading a suspect model. If a secret may have escaped, use
the issuer's private revocation process and notify the owner without
pasting the secret. Removing a line from the latest commit is insufficient.

## Triage

1. Distinguish an auditor defect from a model finding. An unsupported
   check correctly reported as incomplete is not a scanner bypass.
   An unjustified PASS, unexpected network access, execution, write to
   the model or disclosure of evidence merits immediate attention.
2. Keep the affected artifact out of tool-enabled use. Preserve existing
   records locally. A suspicious instruction is not proof of execution.
3. Reproduce in a disposable environment. Document versions, the violated
   [invariant](docs/architecture/security-invariants.md), a positive control
   and an appropriate negative control. Do not relax mandatory isolation.
4. Recheck affected properties, invalidate stale assurance and retain
   older evidence unchanged. Review fixes and disclosures privately before
   any publication. No public release is authorized by this policy.

The [platform record](docs/platform-support.md) identifies the scoped
macOS engineering baseline and experimental builds. There is no generally
supported public release. See [release notes](RELEASE_NOTES.md) for the
current private build, open dependencies and test limitations.
