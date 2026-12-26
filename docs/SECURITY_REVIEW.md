# v1.0.0 security review

Scope: local single-operator defensive lab application. This is a code-level review and regression exercise, not an independent penetration test or certification.

| Area | Review and controls |
|---|---|
| Network scope | Explicit named private IPv4 targets, authorization on each run, fixed profiles and bounded ports. Imported observations cannot authorize targets. |
| Process execution | Fixed argv, no shell, output/time limits, temporary home and cleanup. Native parsers are still trusted dependencies. |
| Web | Loopback binding, TrustedHost, same-origin POST checks, custom request header, cross-site API rejection, CSP, no-store and no-referrer. |
| Evidence | Bounded uploads, defused XML, escaped rendering; historical observations are not confirmed vulnerabilities. |
| File integrity | Dedicated folder, regular files, no symlink/hardlink traversal, bounded read. |
| AI | Private LM Studio endpoint or fixed OpenRouter, no redirects, no automatic execution, explicit cloud consent, minimized evidence, server env credentials. |
| Recovery | SQLite snapshot, same-schema restore, pre-restore copy, pending schedules cancelled and watches paused. |
| Performance | Lightweight status query; no result deserialization on SSE ticks. |

Residual risks: loopback is not an authentication boundary against other local users/processes. No multi-user auth or sandbox for native binaries. Dependencies need ongoing updates; no external CVE or dependency audit was performed. Backups are sensitive and not encrypted or signed. Restore only trusted backups. CI configuration is unverified on hosted runners. Language coverage is limited to major interface labels. ClamAV requires executable and definitions; no real ClamAV scan was performed.

## Release hardening (v1.0.2)
Native tool execution uses Bubblewrap with read-only system mounts and resource limits.
Offline tools have no host network access; active network tools retain the existing
authorization checks. The ClamAV adapter requires local main/daily signatures and
reports matches for review, not proof of maliciousness or of clean files.
Encrypted SQLite export uses AES-256-GCM plus Scrypt; live database and pre-restore
safety copy remain plaintext. Preserve backup passphrases separately.
Local authorized-lab validation: 112 regression tests passed, including real
ClamAV clean/EICAR upload and automatic SOC notifications. The CI dependency
audit is deliberately strict and does not suppress open advisories. Hosted CI
results are reported separately. Not suitable for public-facing or multi-user
deployment; no claim of complete vulnerability elimination.

Hosted CI first run: dependency audit confirmed Pillow 13.0.0 CVE-2026-137940
with no listed fixed version. Pillow 12.3.0 was also affected and had additional
advisories; it is not an acceptable downgrade. Keep the strict audit enabled.
The initial regression collection accidentally included the optional load script;
pytest discovery is now restricted to tests/. Benchmark execution requires psutil.
