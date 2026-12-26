"""Local HTML-to-PDF summary; no external resources or raw uploads."""

from datetime import UTC, datetime
from html import escape

from weasyprint import HTML

from .reports import discoveries, findings


def export_pdf(jobs):
    d, f = discoveries(jobs), findings(jobs)

    def safe(value):
        return escape(str(value)[:500])

    def table(headers, rows):
        return (
            "<table><thead><tr>"
            + "".join("<th>" + safe(x) + "</th>" for x in headers)
            + "</tr></thead><tbody>"
            + "".join(
                "<tr>" + "".join("<td>" + safe(x) + "</td>" for x in row) + "</tr>"
                for row in rows
            )
            + "</tbody></table>"
        )

    summary = table(
        [
            "Retained jobs",
            "Observed hosts",
            "Observed services",
            "High-priority observations",
        ],
        [[len(jobs), d["host_count"], d["service_count"], f["counts"]["high"]]],
    )
    priority = table(
        [
            "Priority",
            "Address / port",
            "Observation and recommended review",
            "Evidence",
        ],
        [
            [
                x["priority"],
                f"{x['address']}:{x['port']}",
                f"{x['title']}: {x['detail']}. {x['next_step']}",
                x["source"] + " / " + x["job_id"][:8],
            ]
            for x in f["items"][:100]
        ],
    )
    history = table(
        ["Date (UTC)", "Target", "Profile", "Status"],
        [
            [j["created"][:19], j["target"], j["profile"], j["status"]]
            for j in jobs[:50]
        ],
    )
    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Kali Security Workspace - Historical assessment</title>
    <style>
    @page {{size:A4;margin:20mm 16mm;@bottom-left {{content:"KSW  |  Local assessment";font-size:9pt;color:#64748b;}} @bottom-right {{content:"Page " counter(page) " of " counter(pages);font-size:9pt;color:#64748b;}}}}
    body {{font-family:sans-serif;color:#152e43;font-size:10pt;line-height:1.45}}
    h1 {{font-size:24pt;margin:0;color:#133e59}} h2 {{font-size:14pt;color:#133e59;margin:22px 0 8px;break-after:avoid}}
    .subtitle {{font-size:13pt;color:#526a7c}} .meta {{color:#526a7c;font-size:9pt}}
    table {{border-collapse:collapse;width:100%;table-layout:fixed;font-size:9pt}}
    th,td {{padding:7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
    th {{background:#dae9f2;border-bottom:1px solid #9bb2c2}} tr:nth-child(even) {{background:#eff5f8}}
    tr {{break-inside:avoid}} thead {{display:table-header-group}} .notice {{background:#eef5f7;padding:10px;color:#3b5264}}
    </style></head><body>
    <h1>Kali Security Workspace</h1><div class="subtitle">Historical assessment report</div>
    <p class="meta">Generated (UTC): {safe(datetime.now(UTC).isoformat(timespec="seconds"))}</p>
    <h2>Executive summary</h2>{summary}<p class="notice">{safe(f["note"])}</p>
    <h2>Review priorities · first 100 records</h2>{priority}
    <h2>Recent job history · first 50 records</h2>{history}
    <p class="notice">Scope: retained historical results only. Raw uploads, command lines and AI conversations are not included. Review supporting evidence in the local workspace.</p>
    </body></html>"""

    def deny_fetch(url, *args, **kwargs):
        raise ValueError("External PDF resources are not permitted")

    return HTML(string=html, url_fetcher=deny_fetch).write_pdf()


def export_incident_pdf(case):
    def safe(x):
        return escape(str(x)[:1000])

    rows = []
    for e in case["timeline"][:150]:
        rows.append(
            "<tr><td>"
            + safe(e["created"])
            + "</td><td>"
            + safe(e["kind"])
            + "</td><td>"
            + safe(e["text"])
            + "</td></tr>"
        )
    imports = []
    for x in case["imports"]:
        s = x["summary"]
        detail = s.get(
            "counts",
            {"hosts": s.get("host_count", 0), "open_ports": s.get("open_count", 0)},
        )
        imports.append(
            "<li>"
            + safe(x["kind"])
            + " — "
            + safe(detail)
            + "<br>SHA-256: "
            + safe(x["digest"])
            + "</li>"
        )
    html = f"""<!doctype html><html><meta charset="utf-8"><style>
    @page{{size:A4;margin:20mm 16mm;@bottom-right{{content:"Page " counter(page);font-size:9pt}}}}
    body{{font:10pt sans-serif;color:#18364b;line-height:1.4}} h1{{color:#123f58;font-size:23pt}} h2{{font-size:14pt;break-after:avoid}}
    table{{border-collapse:collapse;width:100%;table-layout:fixed}} td,th{{padding:6px;text-align:left;overflow-wrap:anywhere;vertical-align:top}} th{{background:#dce9f0}} tr:nth-child(even){{background:#f0f5f7}} tr{{break-inside:avoid}} li{{overflow-wrap:anywhere;margin-bottom:8px}}
    </style><h1>Incident investigation report</h1><h2>{safe(case["name"])}</h2>
    <p>Generated UTC: {safe(datetime.now(UTC).isoformat())}</p><p>Status: {safe(case["status"])} · Review priority: {safe(case["priority"])}</p>
    <h2>Scope</h2><p>{safe(case["notes"])}</p><h2>Evidence summary</h2>
    <p>{len(case["evidence"])} attached jobs · {len(case["imports"])} imported files · {len(case["workflows"])} workflows</p>
    <ul>{"".join(imports)}</ul><h2>Incident timeline (up to 150 records)</h2>
    <table><thead><tr><th>Date (UTC)</th><th>Kind</th><th>Observation</th></tr></thead><tbody>{"".join(rows)}</tbody></table>
    <p>Historical and operator-reported evidence only. Imported observations are unverified and do not establish compromise. No raw uploaded files or AI conversations are included.</p></html>"""

    def deny_fetch(*args, **kwargs):
        raise ValueError("External PDF resources are not permitted")

    return HTML(string=html, url_fetcher=deny_fetch).write_pdf()
