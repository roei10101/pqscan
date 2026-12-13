# Security policy

## Supported versions

pqscan is pre-1.0. Security fixes go into the latest release only.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them
privately through GitHub:
[Report a vulnerability](https://github.com/roei10101/pqscan/security/advisories/new).

Include the pqscan version (`pqscan -version`), the command you ran and, if
you can, a minimal file that reproduces the problem. You can expect an
acknowledgement within a few days and a fix or a plan within two weeks for
confirmed issues.

## Scope

pqscan reads untrusted files, so these count as vulnerabilities:

- A crafted file that crashes pqscan, hangs it or exhausts its memory.
- A crafted file that injects terminal control sequences into text output,
  or breaks the structure of JSON or SARIF output.
- pqscan reading files outside the paths it was given, for example by
  following symbolic links.

A missed detection (false negative) is a bug, not a vulnerability. Please
report it as a regular issue.
