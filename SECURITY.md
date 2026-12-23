# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x   | :white_check_mark: |
| 0.1.x   | :x:                |

## Reporting a Vulnerability

We have enabled private reporting in GitHub, so please [follow these steps](https://github.com/hughsie/libjcat/security) to report vulnerabilities.

Security bugs found or assisted by AI tools must also include two additional things:

* A reproducer that clearly shows the vulnerability.

* A pull requests that fixes the security vulnerability and adds unit tests; the logic being that
  if you're using an autonomous system to find a theoretical issue you should also have the common
  courtesy to submit a PR that fixes the vulnerability.

Additionally, we will not issue CVEs or GHSA IDs for AI-discovered security issues lower than
moderate -- doing so offers nothing to the open source community (as anyone can use similar tools
to find the same issue) and adds a huge burden on the existing maintenance team.

The CVSS scoring of reported bugs is often wildly inflated by AI tools (for various reasons), and
the actual CVSS scoring may be modified at the project maintainers discretion.

So-called "low severity" security bugs or "hardening enhancements" will be treated as normal issues
and will be fixed as part of the next tarball release with no coordinated disclosure process.

Furthermore, DoS "denial of service" crashes will not be considered as security bugs unless code
execution or trust bypass can also be demonstrated.
