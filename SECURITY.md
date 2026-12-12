# Security Policy

## Important: hardcheck audits, it does not remediate

`hardcheck` is a **read-only auditing tool**. It never changes your system
configuration, firewall rules, sysctl settings, services, packages, users, or
SSH configuration, and it never executes remediation commands. Remediation text
in reports is advisory only — always review and apply it yourself.

Only scan networks you own or are explicitly authorized to audit. The tool asks
for confirmation before probing any host other than `localhost`.

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 1.x     | :white_check_mark: |

Security fixes are applied to the latest release. Please upgrade to the latest
release before reporting an issue.

## Reporting a vulnerability

Do **not** open a public issue for security vulnerabilities.

Report vulnerabilities privately by emailing the maintainers (see the
repository's contact information), or use GitHub's **private security advisory**
feature if the repository has it enabled.

Please include:

- The affected version.
- A clear description of the issue and its impact.
- Steps to reproduce (using a test network/VM, never a production network).
- Any suggested mitigation.

## Disclosure expectations

- We will acknowledge your report within 7 days.
- We will confirm the issue and provide an expected fix timeline.
- We will credit you in the release notes unless you ask to remain anonymous.
- We ask that you not disclose the issue publicly until a fix is released.

## Scope

The threat model covers the tool's own correctness and safety: incorrect
severity/confidence classification, unsafe read-only guarantees, or information
leakage in generated reports. It does not cover findings the tool reports about
your own systems.
