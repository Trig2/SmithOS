"""Read-only browser shell for the SmithOS enterprise identity operations console.

All data and mutations remain behind the existing session/RBAC APIs. This page
contains no tenant data and can safely be served as a static application shell.
"""
from __future__ import annotations

from http import HTTPStatus
import secrets


class SCIMOperationsConsole:
    PATH = "/admin/identity/operations"

    _HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>SmithOS · Identity Operations</title>
<style>
:root{font-family:Inter,ui-sans-serif,system-ui,sans-serif;color-scheme:dark;background:#0b1020;color:#e7edf8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 10% 0%,#172746 0,transparent 40%),#0b1020}
header{padding:26px max(24px,calc((100vw - 1200px)/2));border-bottom:1px solid #26334c;display:flex;justify-content:space-between;align-items:center}
.brand{font-weight:750;letter-spacing:.04em}.sub{color:#9eacc4;font-size:13px;margin-top:5px}
main{max-width:1200px;margin:30px auto;padding:0 24px}.row{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}
.card{background:#121b2e;border:1px solid #273650;border-radius:13px;padding:18px;min-width:0}
.label{font-size:12px;color:#9eacc4;text-transform:uppercase;letter-spacing:.08em}.value{font-size:28px;font-weight:700;margin-top:10px;overflow-wrap:anywhere}
h2{font-size:17px;margin:0 0 14px}.section{margin-top:22px}.muted{color:#9eacc4;font-size:13px}
.pill{display:inline-block;border-radius:99px;padding:5px 10px;font-size:12px;font-weight:700;background:#28354b}
.healthy{color:#7ee0ad;background:#123c30}.degraded{color:#ffb4a9;background:#4a2428}.unknown{color:#f6d58a;background:#493b1d}
button{border:1px solid #47628a;background:#1d3557;color:#f3f7ff;border-radius:8px;padding:8px 12px;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}.sign-in{color:#c5d5ee;margin-right:12px;font-size:13px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:11px 9px;border-bottom:1px solid #293750;vertical-align:top}th{color:#9eacc4;font-weight:600}
.table-wrap{overflow:auto}.status{font-family:ui-monospace,monospace}.notice{margin:14px 0;padding:12px 14px;border-radius:8px;background:#17263c;color:#c5d5ee}
@media(max-width:850px){.row{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:520px){.row{grid-template-columns:1fr}header{padding:20px 18px}main{padding:0 14px}}
</style>
</head>
<body>
<header><div><div class="brand">SMITHOS / ENTERPRISE</div><div class="sub">Identity & provisioning operations</div></div><div><a class="sign-in" href="/auth/login">Sign in</a><button id="refresh">Refresh</button></div></header>
<main>
<div id="notice" class="notice" role="status">Loading tenant operations…</div>
<section class="row" aria-label="Operational summary">
<div class="card"><div class="label">Worker health</div><div id="health" class="value"><span class="pill unknown">UNKNOWN</span></div></div>
<div class="card"><div class="label">Pending events</div><div id="pending" class="value">—</div></div>
<div class="card"><div class="label">Processing / stale</div><div id="processing" class="value">—</div></div>
<div class="card"><div class="label">Oldest pending</div><div id="age" class="value">—</div></div>
</section>
<section class="section card"><h2>Reconciliation queue</h2><div class="muted">Tenant-scoped outbox metadata. Action payloads and credentials are never displayed.</div><div class="table-wrap"><table><thead><tr><th>Event</th><th>Group reference</th><th>Status</th><th>Attempts</th><th>Created</th><th>Action</th></tr></thead><tbody id="queue"><tr><td colspan="6">Loading…</td></tr></tbody></table></div></section>
<section class="section card"><h2>Provisioning audit trail</h2><div class="muted">Recent SCIM lifecycle and administrative repair events.</div><div class="table-wrap"><table><thead><tr><th>Time</th><th>Operation</th><th>Resource</th><th>Outcome</th><th>HTTP</th><th>Correlation</th></tr></thead><tbody id="audit"><tr><td colspan="6">Loading…</td></tr></tbody></table></div></section>
</main>
<script nonce="__NONCE__">
"use strict";
const $=id=>document.getElementById(id);
const escDate=value=>value?new Date(value*1000).toLocaleString():"—";
const csrf=()=>{const m=document.cookie.match(/(?:^|; )__Host-smithos_csrf=([^;]+)/);return m?decodeURIComponent(m[1]):""};
function cell(row,value){const td=document.createElement("td");td.textContent=value??"—";row.appendChild(td);return td}
function rowMessage(target,message,span){const tr=document.createElement("tr"),td=document.createElement("td");td.colSpan=span;td.textContent=message;tr.appendChild(td);target.replaceChildren(tr)}
async function getJSON(path){const response=await fetch(path,{credentials:"same-origin",headers:{"Accept":"application/json"},cache:"no-store"});if(!response.ok)throw new Error(response.status===401?"Sign in to view operations.":response.status===403?"Your account lacks the required operations permission.":"An operations service is unavailable.");return response.json()}
async function requeue(eventId,button){button.disabled=true;try{const response=await fetch("/api/admin/scim/reconciliation",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","Accept":"application/json","X-CSRF-Token":csrf()},body:JSON.stringify({event_id:eventId})});if(!response.ok)throw new Error(response.status===409?"This event is no longer eligible for requeue.":"Requeue was rejected.");$("notice").textContent="Requeue accepted. The worker will retry according to its schedule.";await refresh()}catch(error){$("notice").textContent=error.message;button.disabled=false}}
async function refresh(){ $("notice").textContent="Refreshing operational data…";try{
 const [queue,metrics]=await Promise.all([getJSON("/api/admin/scim/reconciliation?count=50"),getJSON("/api/admin/scim/reconciliation/metrics")]);
 const m=metrics.metrics;$("health").replaceChildren();const pill=document.createElement("span");pill.className="pill "+metrics.health;pill.textContent=metrics.health.toUpperCase();$("health").appendChild(pill);
 $("pending").textContent=m.pending;$("processing").textContent=m.processing+" / "+m.stale_processing;$("age").textContent=m.oldest_pending_age_seconds+"s";
 const body=$("queue");body.replaceChildren();for(const item of queue.Resources){const tr=document.createElement("tr");cell(tr,item.event_id);cell(tr,item.group_id);cell(tr,item.status);cell(tr,item.attempts);cell(tr,escDate(item.created_at));const action=cell(tr,"");if(item.status==="pending"||item.status==="processing"){const button=document.createElement("button");button.textContent="Requeue";button.addEventListener("click",()=>requeue(item.event_id,button));action.appendChild(button)}else action.textContent="—";body.appendChild(tr)}if(!queue.Resources.length)rowMessage(body,"No reconciliation events.",6);
 try{const first=await getJSON("/api/admin/scim/audit?count=1");const audit=first.totalResults>1?await getJSON("/api/admin/scim/audit?start="+Math.max(1,first.totalResults-29)+"&count=30"):first;const target=$("audit");target.replaceChildren();for(const item of audit.Resources){const tr=document.createElement("tr");cell(tr,escDate(item.occurred_at));cell(tr,item.operation);cell(tr,item.resource_type+" / "+item.resource_id);cell(tr,item.outcome);cell(tr,item.http_status);cell(tr,item.correlation_id);target.appendChild(tr)}if(!audit.Resources.length)rowMessage(target,"No audit events available.",6)}catch(error){rowMessage($("audit"),error.message,6)}
 $("notice").textContent="Operational data refreshed. "+(metrics.health==="unknown"?"No worker run has been recorded yet.":""); 
 }catch(error){$("notice").textContent=error.message;rowMessage($("queue"),error.message,6);rowMessage($("audit"),"Audit data unavailable.",6)}}
$("refresh").addEventListener("click",refresh);refresh();setInterval(refresh,30000);
</script>
</body></html>"""

    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") != self.PATH:
            return self._respond(start_response, HTTPStatus.NOT_FOUND, b"not found")
        if environ.get("REQUEST_METHOD") != "GET":
            return self._respond(start_response, HTTPStatus.METHOD_NOT_ALLOWED, b"method not allowed")
        nonce = secrets.token_urlsafe(18)
        payload = self._HTML.replace("__NONCE__", nonce).encode("utf-8")
        start_response(
            "200 OK",
            [
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(payload))),
                ("Cache-Control", "no-store"),
                ("Pragma", "no-cache"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
            ],
        )
        return [payload]

    @staticmethod
    def _respond(start_response, status, body):
        start_response(
            f"{status.value} {status.phrase}",
            [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body))),
             ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")],
        )
        return [body]
