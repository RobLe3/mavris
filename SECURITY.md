# Reporting a MAVRIS security problem

**Never disclose a vulnerability in a public issue, pull request or comment.**
Use **Security → Report a vulnerability** on [GitHub](https://github.com/RobLe3/mavris/security)
if offered. Otherwise use an established private channel with the maintainer.
If neither is available, ask for a private contact in an issue without
describing the problem. Wait for a private channel before sharing details.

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
current source preview, open dependencies and test limitations.
