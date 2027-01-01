"""Free quantum-readiness check: web front end.  Run: uvicorn app:app --reload"""
import html, re
from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pqccheck import assess, to_cbom

app = FastAPI(title="PQC TLS readiness check")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
COLORS = {"high": "#b42318", "medium": "#b54708", "low": "#475467", "ok": "#067647"}

PAGE = """<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Is your website quantum-safe?</title><style>
body{{font:16px/1.5 system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#101828}}
input{{font:inherit;padding:10px;width:65%}} button{{font:inherit;padding:10px 18px}}
.f{{border-left:4px solid;padding:6px 12px;margin:10px 0;background:#f9fafb}} small{{color:#475467}}
table{{border-collapse:collapse}} td{{padding:3px 12px 3px 0;vertical-align:top}}</style></head><body>
<h1>Is your website quantum-safe?</h1>
<p>Free check against CERT-In advisory CIAD-2026-0063 and RBI's Q-SAFE draft. We only look at your public TLS handshake.</p>
<form method=post action="/check"><input name=host placeholder="example.com" value="{host}" required>
<button>Check</button></form>{body}</body></html>"""


def _clean(host: str) -> str:
    h = host.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0]
    if not HOST_RE.match(h):
        raise HTTPException(400, "Enter a public domain name, like example.co.in")
    return h


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE.format(host="", body="")


@app.post("/check", response_class=HTMLResponse)
def check(host: str = Form(...)):
    h = _clean(host)
    try:
        r = assess(h)
    except Exception as e:  # noqa: BLE001
        return PAGE.format(host=html.escape(h), body=f"<p>Could not connect to {html.escape(h)}: {html.escape(str(e))}</p>")
    t = r.tls
    rows = "".join(
        f'<div class=f style="border-color:{COLORS[f.severity]}"><b>{f.area}: {html.escape(f.title)}</b><br>'
        f'{html.escape(f.detail)}{"<br><small>" + html.escape(f.reference) + "</small>" if f.reference else ""}</div>'
        for f in r.findings)
    pq = ", ".join(f"{k}: {'yes' if v else 'no' if v is False else 'unknown'}" for k, v in r.pq_groups.items())
    body = f"""<h2>{html.escape(h)}: {r.score}/100 (grade {r.grade})</h2>
<table><tr><td>Protocol</td><td>{t['tls_version']} / {t['cipher']}</td></tr>
<tr><td>Certificate</td><td>{t['key_type']} {t['curve'] or t['key_size']}, {t['sig_alg']}, expires in {t['days_left']} days</td></tr>
<tr><td>Issuer</td><td>{html.escape(t['issuer'])}</td></tr><tr><td>PQ key exchange</td><td>{pq}</td></tr></table>
{rows}<p><a href="/api/cbom/{h}">Download this endpoint's CBOM (CycloneDX 1.6)</a></p>
<p><small>This covers one public endpoint. Application code, internal services and keystores need their own crypto inventory.</small></p>"""
    return PAGE.format(host=html.escape(h), body=body)


@app.get("/api/check/{host}")
def api_check(host: str):
    return JSONResponse(assess(_clean(host)).to_dict())


@app.get("/api/cbom/{host}")
def api_cbom(host: str):
    h = _clean(host)
    return JSONResponse(to_cbom(assess(h)), headers={"Content-Disposition": f'attachment; filename="{h}.cbom.json"'})
