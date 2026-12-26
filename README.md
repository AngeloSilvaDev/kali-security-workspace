# Kali Security Workspace

Local-first defensive security tool workspace. Version 1.5.0.
The original 21 adapters include: Nmap, TShark, SHA-256, File, ExifTool, WhatWeb, SSLScan, Binwalk, Strings, Capinfos, Tcpdump, OpenSSL, Readelf, Objdump, NM, SHA-512, BLAKE2b Size, YARA and ClamAV. ClamAV requires its system executable and local signature definitions. Other discovered tools are catalog entries only.

## Start
```sh
cd ~/kali-security-workspace
python3 -m workspace
```
Open http://127.0.0.1:8765 in Kali. Install requirements into a virtual environment if necessary. Use only on systems you own or have permission to assess.

Default scope: 127.0.0.1 only. Add an explicitly authorized private IPv4 lab host from Lab assets → Save and select target. Registration persists in SQLite and updates all target selectors. KSW_LAB_TARGETS remains an optional startup allowlist. Configured targets cannot be disabled in the UI. No public IPs, hostnames, CIDR targets, arbitrary flags or shell commands are supported. The local single-operator interface is not designed for remote exposure. Do not reverse proxy it publicly.

Architecture: static browser UI → FastAPI → typed plugin → bounded worker pool → Nmap subprocess → structured XML parsing → SQLite history. The UI polls job status. Jobs have a 30-second subprocess timeout, a 256-port maximum, bounded history and two parallel workers. No sudo is used.

## Tests
```sh
python3 -m pytest -q
```
Tests use isolated temporary databases and local test services only. Next: multi-user authentication and additional adapters.


## Offline analysis
Choose File & PCAP analysis in the sidebar. Upload an authorized local file up to 8 MiB. TShark reads at most 2,000 packets and returns protocol and endpoint counts without payloads. Raw uploads are removed after processing; the selected result is retained in SQLite. ExifTool reads a limited metadata field list and does not extract GPS coordinates. This is not a malware sandbox; use trusted lab samples.

## Web and TLS review
WhatWeb makes a basic HTTP request with a limited plugin set and no redirects; SSLScan checks protocol versions, with Heartbleed checks and cipher enumeration disabled. Both use an explicitly allowed lab IPv4 address and a selected port. Binwalk uses signature scanning only (no extraction); Strings saves a limited printable-text preview that may contain sensitive data; Capinfos summarizes capture metadata.

## Job management and reports
Monitor the queue, cancel queued or running jobs, export JSON or CSV, and correlate completed observations by host and port. Results are historical; capture sightings are not proof of reachability. Beginner mode hides command previews; advanced mode reveals them. Tool adapters are registered in workspace/registry.py. No user-supplied shell commands or external plugins are loaded. Exports include sensitive stored findings; handle locally.

## AI analyst
The AI page offers contextual explanations, technical reports, and recommendations based on explicitly selected completed jobs. Local rule-based recommendations also work without a model. Responses can be downloaded as plain text, or explicitly saved to local history; they are not automatically stored or executed.

LM Studio: start its OpenAI-compatible server, set its private address if it runs on another lab machine, then start the workspace.

```sh
export KSW_LMSTUDIO_URL=http://127.0.0.1:1234/v1
python3 -m workspace
```

OpenRouter: set the API key in the shell without echoing it, then launch.

```sh
read -rs KSW_OPENROUTER_API_KEY
export KSW_OPENROUTER_API_KEY
python3 -m workspace
```

Use the model discovery button and select a model. Cloud requests require explicit consent. The question itself is sent as entered; do not enter secrets. Selected observations are minimized, host addresses are aliased, and raw file contents, command lines, hashes, titles and Strings previews are excluded. Data minimization is not a guarantee of complete anonymization. No live provider is required for the automated tests; the local API fixture and mocked cloud transport validate the integration protocol.

Tcpdump reads up to 100 packet headers from uploaded captures. OpenSSL reads validity dates and a SHA-256 fingerprint from a local PEM certificate; it does not connect to a remote service.

## Investigations and discoveries
Create a named case, attach completed evidence snapshots, or select one of three built-in workflows (service inventory, HTTP review, TLS review). The target must be explicitly allowlisted, and all steps require authorization. Workflows execute sequentially on the same selected host, stop on a failed step, and can be cancelled. The discoveries page maps historical host-to-service observations, not physical network topology. Job state updates use server-sent events with a polling fallback. Readelf inspects ELF headers only; uploaded binaries are never executed.

Case evidence and optional AI history are stored in the local SQLite file. Cases retain snapshots independently of the 200-job recent history. Limits: 100 cases, 100 evidence snapshots per case, 50 workflows per case, and 100 saved AI analyses. This release provides saved question/answer history, not automatic multi-turn conversation memory.

## Version 0.7.0
- Lab assets: create/update records and enable/disable registered targets. Target authorization is required again on every run. Disabling a target prevents new requests and subsequent workflow steps; it does not cancel an already running job.
- Workflow builder: save up to four ordered approved steps, with up/down controls. Custom and service identification steps use the selected service port.
- AI conversation continuation: choose Continue on a saved analysis, or clear context. Up to four saved exchanges are sent as context; cloud consent is required again. Saved questions and answers may contain sensitive information.
- Findings and priorities: historical service observations and legacy TLS review priorities, filterable by address, source and priority. Not a CVE scanner.
- Objdump and NM: offline ELF header and defined dynamic symbol metadata, no execution.

## Version 0.8.0
- Dashboard: retained job activity, service observations, review priorities, scope, and pending assessments.
- Comparison: select equivalent completed network scans in chronological order. Differences are observations, not proof of closure or remediation.
- Asset events: records registration, updates, enabling and disabling from this version onward.
- Guided configuration: local English/Portuguese/Spanish keyword-based profile suggestions; review and explicitly authorize before running. No LLM call.
- PDF reports: local summary of retained evidence, first 100 priority records and 50 recent jobs; no raw uploads, commands or AI conversations. WeasyPrint is required.
- One-time scheduling: local browser date/time is converted to UTC, maximum 10 pending assessments within the next 30 days. The workspace must be running; overdue assessments expire after five minutes, and interrupted dispatches are not replayed. Targets are revalidated at dispatch. Cancel pending assessments in Schedules; submitted jobs in Job history.
- New offline adapters: SHA-512, BLAKE2b, and ELF section sizes.

## Version 0.9.0 — Security operations
- SOC cases: open/in progress/resolved/closed, operator-defined priority, manual notes, evidence and workflow history.
- Imports: authorized Nmap XML and SSH/sudo authentication logs up to 1 MiB; SHA-256 deduplication, structured summaries only. External results never alter authorization scope. Log matching is heuristic and not proof of compromise; old syslog timestamps with no year or timezone are preserved as reported, using import time for chronology.
- File integrity: place approved regular files in the dedicated data/watch folder (the actual path appears on the page), then enroll by basename. SHA-256 baseline retained, up to 30 files of 8 MiB, checks approximately every ten seconds while running. Symlinks, hardlinks and traversal rejected. Pause/resume retains the original baseline.
- Notifications: local unread/read state for file changes, repeated SSH failures, failed jobs, legacy TLS and ClamAV signature reports.
- Investigation AI: select a case to send at most eight minimized job snapshots and ten external summary counts. Raw logs, names and user notes are excluded; cloud consent still required.
- YARA: actual yara-python engine with small bundled benign test and file-format indicators, not a full signature database. ClamAV: adapter requires clamscan and installed definitions. On Kali, install via `sudo apt install clamav clamav-freshclam`; definitions must be present before scanning. ClamAV 1.4.7 and local definitions have now been installed by the operator and validated through the sandboxed upload API and SOC. Archives are not unpacked; no-match results do not establish file safety.

## Version 1.0.0 — portfolio release candidate
- Select English, Portuguese or Spanish for primary navigation and common form labels. Detailed output and some operational text remain English.
- Settings & backup: configure local LM Studio URL and default model IDs. Secrets remain in the server environment; no key is stored by this screen.
- Download SQLite backup from the settings page or run `python3 -m workspace --backup ~/workspace-backup.sqlite3`. Backups contain sensitive observations, notes and saved AI replies, and exclude raw/watch files.
- Restore only a trusted same-version backup after stopping Workspace: `python3 -m workspace --restore ~/workspace-backup.sqlite3 --confirm`. The previous database is retained as jobs.sqlite3.pre-restore; move the safety copy before another restore. Pending schedules are cancelled and monitored files paused, requiring explicit reauthorization.
- Incident PDF: case scope, metadata, evidence summaries, digests and timeline; select a case in Security operations.
- Trusted source-level adapter extension interface for digest tools; new SHA-384 adapter. Third-party runtime plugins and arbitrary commands are deliberately unsupported.
- Status polling queries only IDs and status counts, not stored job results. Added no-store/referrer headers and cross-site API request rejection.
- Installer: `./install.sh --check` validates local dependencies; `./install.sh` creates .venv and installs Python requirements. Start with `.venv/bin/python -m workspace`. Native tools are installed separately. Hosted CI runs native sandbox regression on Ubuntu and a strict dependency audit. The complete Kali regression is validated separately. See the Actions tab for current results.

## Version 1.0.1 — audit hardening
See docs/SECURITY_REVIEW.md for scope and residual risks. Target scope is rechecked at worker start and every 0.5 seconds during network jobs. Request bodies, concurrency, evidence storage and provider response duration are bounded. Job list and case summary endpoints omit full evidence when requested. The database is protected against duplicate workspace instances.

## Version 1.0.2 — isolation, encrypted backups and validation

Start with `.venv/bin/python -m workspace` after stopping any old instance.
Native execution requires Bubblewrap and prlimit; offline tools have a separate
network namespace, read-only system files and only the selected input. Active
network tools retain network access and existing target authorization checks.
There is no unsandboxed fallback on application tool submission.

Create an encrypted backup:
```sh
.venv/bin/python -m workspace --backup-encrypted ~/workspace-backup.ksw
```
Restore offline:
```sh
.venv/bin/python -m workspace --restore-encrypted ~/workspace-backup.ksw --confirm
```
Passphrases are prompted privately and not stored. Retain them securely; no
recovery mechanism exists. The database itself and pre-restore safety copy remain
plaintext; encrypted exports do not include raw/watch files. Temporary plaintext
snapshots are private and cleaned up but not guaranteed securely erased.

Run dependency audit with `./scripts/audit_dependencies.sh`. See
`docs/SECURITY_REVIEW.md` for findings and limitations.

## Version 1.1.0 - Malware Analysis Center

Analyze authorized files up to 8 MiB using static analysis in the offline Bubblewrap sandbox. Reports include SHA-256/384/512, entropy, string counts, defanged URL origins, IPv4 indicators, PE/ELF headers, ClamAV, YARA, metadata and applicable binary tools. JSON export and AI interpretation are available. No sample execution, archive extraction or real-time endpoint protection. A negative signature result is not proof of safety.

Optional VirusTotal reputation requires `KSW_VIRUSTOTAL_API_KEY` in the server environment and explicit consent. Only the SHA-256 is sent, never the file. Reputation is transient. YARA uses bundled test and format rules.


## Version 1.2.0 — Tool Manager and offline workflows

44 explicitly registered adapters (21 existing, 23 new); availability depends on installed native executables. The additional adapters are MD5, SHA-1, SHA-224, cksum, wc, xxd, hexdump, od, ZIPInfo, 7-Zip, tar, gzip, bzip2, xz, pdfinfo, pdffonts, pdfimages, PDFiD, rabin2, img_stat, captype, xmllint and hashdeep. Some are distinct utilities from the same upstream package, not 44 independent security products. Legacy digests are identifiers, not secure integrity guarantees.

Tool Manager inventories packages from locally available Kali tool metapackage dependencies, with installed status and versions; package entries are not executable integrations. Package inventory is cached until application restart. Resource status reports available RAM, disk, logical CPU count and load; refresh on demand. No automatic installation or privilege escalation is performed.

File & PCAP analysis supports selecting up to four compatible installed adapters for an authorized file. Each executes independently in the existing offline sandbox; each result is retained in job history. The browser can export a combined JSON report; workflow grouping is client-side, not a persistent orchestration record. No sample execution, archive extraction to disk, or arbitrary commands. Hex previews can contain sensitive bytes; export only authorized evidence. XML validation is syntax-only; PDF and archive observations are not malware verdicts. Local tool recommendations filter for installed integrations.

Optional native dependencies are not installed automatically. Tests skip unavailable binaries and exercise real installed adapters with synthetic files. The target of 100 validated integrations remains future work rather than counting catalog entries.

## Version 1.3.0 — Metasploitable lab and forensics expansion

The Lab assets page includes registration presets for Metasploitable 2 and 3. The VM must already be installed and running on a private isolated host-only/internal virtual network. Read its actual private IPv4 address from the guest console, register it with authorization, then choose the Metasploitable defensive lab inventory workflow under Investigations. It performs reachability and light TCP service identification, not exploitation. Results are preserved as case evidence. Existing assets are not changed automatically; no lab VM image is installed or bundled.

The 13 additional adapters are mmls, fsstat, fls, istat, Exiv2, pdfdetach, mutool, pdf-parser, pdftotext, ar, zstd, ssh-keygen (public keys only), and hashid (single digest format candidates only). These run offline with fixed arguments, enforce existing file limits, and omit sensitive content from their structured output. This brings the registry to 57 executable adapters, subject to installed binaries; not 57 independent software products. Tool counts exclude catalog-only entries and the composite malware workflow. The 100-adapter target remains open.


## Version 1.4.0 — local diagnostics and offline analysis
Adds 33 fixed local host diagnostics (package, kernel, socket, systemd, hardware and resource observations) and 10 offline adapters: dpkg-deb, rpm, cpio, arj, pdfsig, identify (PNG), sqlite3 (schema counts), gpg (packet counts), ndisasm (bounded instruction count), blkid (image metadata). Local host diagnostics intentionally run outside the file sandbox to observe the local machine, as the ordinary workspace user, with fixed read-only arguments, no shell, sudo, arbitrary arguments or remote targets. Their structured observations omit raw logs and account identities. Offline upload analysis remains sandboxed. The inventory distinguishes operational adapters from catalog entries; some adapters are system administration utilities, not separate security products. The Lab assets Metasploitable presets remain available; verify the VM IP in its console before registering the authorized isolated target.


## Version 1.5.0 — Metasploit Lab
Adds two explicitly limited adapters, not counted among the 100 full integrations. Native msfconsole version and msfvenom format-summary queries execute in the offline sandbox, with fixed arguments. The local package metadata provides module-category counts and exact CVE reference counts, not target-specific exploit recommendations. The lab page shows registered Metasploitable assets, retained network observations, guest route summary (not proof of isolation), and links to official documentation. Clean and EICAR test fixtures may be submitted to the existing malware analysis pipeline without executing code. No payload generation, interactive consoles, arbitrary commands or exploit execution are exposed.
