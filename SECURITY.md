# Security policy

## Report

- Private only: Security tab -> Report a vulnerability. No public issue.
- Include: file / section, release or commit, steps to reproduce, impact.

## Response

- Answer: within 14 days.
- Fix: next point release, or a reason why not.
- Disclosure: after the fix, or 90 days.
- Credit in the release notes, if wanted.

## Supported

- Latest release and `main`. No backports.

## Scope

- In: this repository's scripts and what they install; a setting weaker than the docs
  say; a way around a protection in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md); root
  trusting a file a normal user can change.
- Out: upstream software (report upstream); documented deviations and limits; attacks
  that need root first.

## Verify

- Release tags are signed from v0.2.1 on: README, Verify a release.
