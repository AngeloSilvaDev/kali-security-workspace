# Architecture

UI (HTML/CSS/JavaScript, no external assets) → FastAPI API → validated Nmap adapter → two-worker queue → Nmap executable → defused XML parser → SQLite job history.

The tool catalog detects system binaries, obtains package metadata from dpkg-query, and exposes an integrated/detected/missing distinction. Version 0.6.0 supports thirteen integrations: Nmap, TShark, File, SHA-256, ExifTool, WhatWeb, SSLScan, Binwalk, Strings, Capinfos, Tcpdump, OpenSSL, Readelf. Future adapters should provide a typed request schema, explicit argument builder, structured parser, resource limits, and integration tests. Never accept arbitrary shell commands.

## Validation
- 60 automated tests, including real Nmap discovery and an isolated temporary HTTP server on 127.0.0.1.
- Live Uvicorn test verified the page, tool inventory, job dispatch, and discovery of the server TCP port.
- Catalog snapshot: 34 entries, 27 detected and 27 package versions. A broader curated package inventory is also included.

## Limitations
- Single local operator; no multi-user authentication or remote deployment.
- Server-sent job state events with polling fallback, queued and running cancellation; no continuous raw subprocess output.
- Read-only AI integration and cross-tool historical correlation are implemented.
- Package versions may differ from tool-reported versions; binary detection is based on controlled system PATH.
- Service names inferred from port numbers are explicitly distinguished from probed versions.

## Offline analysis pipeline
Binary request body (8 MiB cap) → temporary input → fixed offline adapter → same two-worker queue → bounded output parsing → SQLite → temporary directory cleanup. No upload filenames are stored; displayed commands replace temporary paths. PCAP analysis is limited to 2,000 frames.

## Web/TLS review
Typed tool, allowlisted IPv4 and single validated port → fixed command → bounded worker → structured result. WhatWeb follows no redirects and uses limited passive plugins; proxy environment variables are stripped. SSLScan checks protocol support without Heartbleed probes or cipher enumeration. Tests use temporary HTTP and TLS fixtures on localhost.

## v0.4.0 execution and reporting
The built-in typed registry is authoritative for supported integrations. Two workers supervise process groups with a deadline and output-size monitoring; cancellation terminates only the launched process group. Temporary uploads are cleaned before final status. Child processes receive a minimal environment and temporary HOME. Job summary, export and correlation are read-only API endpoints. CSV cells are escaped against formula-prefix interpretation. Historical observations preserve tool and job ID; do not treat them as a vulnerability score. AI integration should consume structured observations only, with explicit user intent and no implicit execution.

## v0.5.0 AI analyst
Explicit selected job IDs → structured evidence minimizer → OpenAI-compatible API client → text-only answer. LM Studio endpoints are private IPs or localhost; OpenRouter uses a fixed HTTPS endpoint and explicit consent. Provider credentials remain server-side. The AI has no execution tools. Model discovery and chat were verified against a real localhost HTTP fixture; cloud transport was tested with synthetic responses. Actual model generation requires the operator's configured provider.

## v0.6.0 investigation engine
Case tables and evidence snapshots share the local SQLite database. Predefined workflows compile validated adapters before submission and run sequentially through the existing job engine. Cancellation signals only the workflow's active job. Workflows interrupted by restart are marked interrupted. The discoveries view uses historical indexed observations and does not infer connections between hosts. The AI history is explicit opt-in and retains at most 100 question/answer pairs; no automatic conversation context is sent.

## v0.7.0
The assets table extends the startup target allowlist with explicitly registered private IPv4 targets. All scan/web/workflow endpoints consult that scope. Workflow templates are bounded ordered lists of typed profiles. AI history has a nullable parent_id for opt-in conversation continuation. Findings are derived from structured historical observations, not exploitability claims.

## v0.8.0
Dashboard and comparison derive from retained jobs. A persistent SQLite event log captures asset changes. Scheduler runs in the application lifespan and atomically claims due one-time assessments, checks scope, and submits bounded typed jobs; no recurrence or arbitrary commands. PDF export renders escaped, bounded historical summary using local WeasyPrint without external resources. The guide is rule-based and returns an unauthorized typed draft.

## v0.9.0
SOC metadata, external evidence summaries, timeline notes and notifications live in their own SQLite tables. Imports are bounded, typed and untrusted. Integrity checks use directory-relative no-follow file opens and retain baseline digests, not file contents. YARA runs in a bounded isolated subprocess, and ClamAV accepts exit code 1 as a signature result, not a failed scan. AI case context is minimized and opt-in.

## v1.0.0
Persistent non-secret model preferences are separate from credentials. SQLite online backup and offline schema-checked restore preserve a safety copy, cancel pending schedules and pause watches. Incident PDFs escape all evidence text. Lightweight SQL status snapshots avoid materializing result payloads per SSE tick. Trusted digest adapters use explicit declarations and fixed executable arguments.
