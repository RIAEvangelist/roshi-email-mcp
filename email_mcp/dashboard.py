"""Roshi's Email Studio — Multi-column local web dashboard & REST API (`https://roshi.mail.local/`).

Features:
  - Resizable & independently collapsible Left Mailboxes/Folders Rail and Right Inspector/Composer Rail
    (`localStorage` persisted, double-click to reset) + Theater Mode (`T`) + Immersive Fullscreen (`F`).
  - Zen Mokugyo & Mallet animated loader (`/assets/mokugyo.png` + `/assets/mokugyo-mallet.png`).
  - Local-Only default + opt-in Intranet (LAN) Bearer-auth & offline QR pairing via `lan_share.py`.
  - PWA manifest (`/manifest.webmanifest`), passthrough `/sw.js`, and canonical HTTPS origin-guarded
    Local Desktop App install modal.
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, PROVIDER_META, SERVICE_ID, SERVICE_NAME, SUPPORTED_PROVIDERS, __version__
from .config import get_default_config_dir
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .graph_api import MicrosoftGraphMailClient, store_microsoft_graph_credentials
from .hosting import (
    DEFAULT_PORT,
    authorize_request,
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
)
from .imap_smtp import ImapSmtpClient, store_imap_smtp_credentials
from .importers import import_email_archive
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .policy import PolicyLockedError, PolicyViolationError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .vault import EmailVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _render_dashboard_html() -> str:
    providers_json = json.dumps(PROVIDER_META)
    return f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#08101c" />
<link rel="manifest" href="/manifest.webmanifest" />
<link rel="icon" type="image/png" href="/assets/logo.png" />
<title>Roshi's Email Studio</title>
<style>
:root {{
  --bg: #08101c;
  --panel: #0e192c;
  --panel-2: #122138;
  --border: rgba(212, 168, 83, 0.25);
  --border-soft: rgba(148, 163, 184, 0.2);
  --gold: #d4a853;
  --gold-bright: #f5d27b;
  --cyan: #67d3ff;
  --green: #34d399;
  --rose: #fb7185;
  --text: #eef4fb;
  --muted: #b6c5d8;
  --left-w: 265px;
  --right-w: 360px;
}}
* {{ box-sizing: border-box; }}
html {{ color-scheme: dark; }}
html, body {{
  margin: 0; padding: 0; height: 100%; overflow: hidden;
  background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  font-size: 14px;
}}
.sr-only {{
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0;
}}
.skip-link {{
  position: absolute; inset-inline-start: 12px; top: -120px; z-index: 9999;
  padding: 9px 14px; border-radius: 9px; background: var(--gold-bright); color: #08101c;
  font-weight: 800; text-decoration: none; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.65);
}}
.skip-link:focus, .skip-link:focus-visible {{ top: 10px; }}
a {{ color: var(--cyan); text-decoration: none; }}
a:focus-visible, button:focus-visible, select:focus-visible, input:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {{
  outline: 3px solid var(--gold-bright); outline-offset: 2px;
}}
button, input, textarea, select {{
  font: inherit; color: var(--text); background: var(--panel-2);
  border: 1px solid var(--border-soft); border-radius: 8px;
}}
button {{
  cursor: pointer; padding: 6px 11px; min-height: 36px; transition: border-color .15s, background .15s, transform .08s;
}}
.lang-select {{
  width: auto; min-height: 36px; padding: 5px 8px; font-size: 12.5px;
}}
button:hover {{ border-color: var(--gold); background: #182b47; }}
button.primary {{
  background: linear-gradient(135deg, #c6953b, #e3bc6b); color: #08101c; font-weight: 600; border: none;
}}
button.primary:hover {{ filter: brightness(1.06); }}
button.cyan-btn {{
  background: rgba(56, 189, 248, 0.14); border-color: rgba(56, 189, 248, 0.45); color: #bae6fd;
}}
input, textarea, select {{ padding: 7px 10px; width: 100%; }}
textarea {{ resize: vertical; min-height: 82px; }}

.topbar {{
  min-height: 54px; display: flex; align-items: center; justify-content: space-between;
  padding: 6px 14px; gap: 10px; flex-wrap: wrap;
  background: linear-gradient(180deg, #0d182b, #091220);
  border-bottom: 1px solid var(--border);
}}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; letter-spacing: .2px; min-width: 0; }}
.brand h1 {{ margin: 0; font-size: 15px; line-height: 1.25; }}
.brand img {{ width: 32px; height: 32px; object-fit: contain; flex-shrink: 0; }}
.brand .sub {{ font-size: 11px; color: var(--muted); font-weight: 500; }}
.top-controls {{ display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }}
.pill {{
  display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
  border-radius: 999px; font-size: 11.5px; font-weight: 600;
  border: 1px solid var(--border-soft); background: rgba(18, 33, 56, 0.9);
}}
.pill.local {{ border-color: rgba(52, 211, 153, 0.45); color: #6ee7b7; }}
.pill.lan {{ border-color: rgba(56, 189, 248, 0.55); color: #7dd3fc; }}
.search-wrap {{ flex: 1 1 220px; max-width: 380px; min-width: 0; display: flex; gap: 6px; }}
.search-wrap input {{ height: 36px; min-width: 0; }}

.studio {{
  display: flex; height: calc(100vh - 54px); width: 100%; max-width: 100vw; overflow: hidden;
}}
body.theater .left-rail, body.theater .right-rail,
body.theater .splitter {{ display: none !important; }}
.left-rail {{
  width: var(--left-w); min-width: 190px; max-width: 420px;
  background: var(--panel); border-inline-end: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 10px;
}}
.left-rail.collapsed, .right-rail.collapsed {{ display: none !important; }}
.right-rail {{
  width: var(--right-w); min-width: 240px; max-width: 560px;
  background: var(--panel); border-inline-start: 1px solid var(--border-soft);
  display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 12px;
}}
.splitter {{
  width: 5px; cursor: col-resize; background: transparent; flex-shrink: 0;
  transition: background .15s;
}}
.splitter:hover, .splitter.active {{ background: rgba(212, 168, 83, 0.45); }}
.main-pane {{ flex: 1; min-width: 0; display: flex; flex-direction: column; overflow: hidden; }}
.main-pane:focus {{ outline: none; }}
.tabs {{
  display: flex; gap: 4px; padding: 8px 14px 0; border-bottom: 1px solid var(--border-soft);
  background: #0a1424; overflow-x: auto; flex-shrink: 0; max-width: 100%;
}}
.tab {{
  padding: 8px 13px; border-radius: 8px 8px 0 0; border: 1px solid transparent;
  border-bottom: none; background: transparent; color: var(--muted); font-weight: 600; white-space: nowrap;
}}
.tab.active {{ color: var(--gold-bright); background: var(--bg); border-color: var(--border); }}
.content {{ flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; min-width: 0; }}
.content:focus {{ outline: none; }}

.card {{ background: var(--panel); border: 1px solid var(--border-soft); border-radius: 12px; padding: 14px; }}
.card h3 {{ margin: 0 0 8px; font-size: 14px; color: var(--gold-bright); display: flex; align-items: center; justify-content: space-between; }}
.stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(125px, 1fr)); gap: 10px; }}
.stat {{ background: var(--panel-2); border: 1px solid var(--border-soft); border-radius: 10px; padding: 11px; }}
.stat .num {{ font-size: 22px; font-weight: 700; color: var(--cyan); }}
.stat .lbl {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}

.acct-btn {{
  display: flex; align-items: center; justify-content: space-between; width: 100%;
  padding: 8px 10px; border-radius: 9px; text-align: left; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 5px;
}}
.acct-btn.active {{ border-color: var(--gold); background: rgba(212, 168, 83, 0.12); }}
.item-row {{
  padding: 10px 12px; border-radius: 9px; background: var(--panel-2);
  border: 1px solid var(--border-soft); margin-bottom: 8px;
}}
.item-row:hover {{ border-color: rgba(56, 189, 248, 0.45); }}
.meta-line {{ font-size: 11.5px; color: var(--muted); display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 4px; }}
.badge {{
  padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: 600;
  background: rgba(56, 189, 248, 0.14); color: #7dd3fc;
}}
.badge.gold {{ background: rgba(212, 168, 83, 0.18); color: var(--gold-bright); }}
.badge.green {{ background: rgba(52, 211, 153, 0.16); color: #6ee7b7; }}

/* Zen Mokugyo Loader */
.mokugyo-overlay {{
  position: fixed; inset: 0; background: rgba(8, 16, 28, 0.72); backdrop-filter: blur(4px);
  display: none; align-items: center; justify-content: center; z-index: 9999;
}}
.mokugyo-overlay.show {{ display: flex; }}
.mokugyo-card {{
  background: var(--panel); border: 1px solid var(--gold); border-radius: 16px;
  padding: 22px 28px; text-align: center; box-shadow: 0 18px 48px rgba(0,0,0,.55);
}}
.mokugyo-stage {{ position: relative; width: 116px; height: 96px; margin: 0 auto 10px; }}
.mokugyo-body {{
  position: absolute; bottom: 4px; left: 16px; width: 82px; height: 64px; object-fit: contain;
  animation: mokPulse 1.05s ease-in-out infinite;
}}
.mokugyo-mallet {{
  position: absolute; top: 0; right: 2px; width: 68px; height: 52px; object-fit: contain;
  transform-origin: 85% 78%; animation: malletTap 1.05s ease-in-out infinite;
}}
.mokugyo-ripple {{
  position: absolute; top: 28px; left: 40px; width: 34px; height: 34px; border-radius: 50%;
  border: 2px solid var(--gold); opacity: 0; animation: rippleOut 1.05s ease-out infinite;
}}
@keyframes malletTap {{
  0%, 100% {{ transform: rotate(16deg); }}
  40% {{ transform: rotate(-18deg); }}
  52% {{ transform: rotate(10deg); }}
}}
@keyframes mokPulse {{
  0%, 38%, 100% {{ transform: scale(1); }}
  44% {{ transform: scale(1.04, 0.96); }}
}}
@keyframes rippleOut {{
  0%, 38% {{ transform: scale(0.5); opacity: 0; }}
  44% {{ transform: scale(0.8); opacity: 0.85; border-color: var(--gold); }}
  95% {{ transform: scale(2.1); opacity: 0; border-color: var(--cyan); }}
}}

.modal-bg {{
  position: fixed; inset: 0; background: rgba(4, 10, 20, 0.78);
  display: none; align-items: center; justify-content: center; z-index: 9000;
}}
.modal-bg.show {{ display: flex; }}
.modal {{ width: min(520px, 92vw); background: var(--panel); border: 1px solid var(--gold); border-radius: 14px; padding: 18px 20px; }}
.fullscreen-exit {{ display: none; position: fixed; top: 10px; right: 14px; z-index: 9500; }}
:fullscreen .fullscreen-exit {{ display: inline-flex; }}
.form-row {{ margin-bottom: 10px; }}
.form-row label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
.toast {{
  position: fixed; bottom: 16px; inset-inline-end: 16px; background: #10243d;
  border: 1px solid var(--gold); color: var(--text); padding: 10px 14px;
  border-radius: 10px; z-index: 9900; display: none; max-width: 420px;
}}
@media (max-width: 960px) {{
  html, body {{ height: auto; min-height: 100%; overflow-y: auto; overflow-x: hidden; }}
  .topbar {{ height: auto; padding: 10px 12px; }}
  .brand .sub {{ display: none; }}
  .search-wrap {{ flex: 1 1 100%; max-width: 100%; }}
  .studio {{ flex-direction: column; height: auto; overflow: visible; }}
  .left-rail, .right-rail {{
    width: 100%; max-width: 100%; min-width: 0; border: none;
    border-bottom: 1px solid var(--border-soft); overflow: visible;
  }}
  .splitter {{ display: none; }}
  .main-pane {{ overflow: visible; }}
  .content {{ overflow: visible; padding: 14px 12px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{
    animation-duration: 0.01ms !important; animation-iteration-count: 1 !important; transition-duration: 0.01ms !important;
  }}
}}
</style>
</head>
<body>
<a class="skip-link" href="#main-pane" id="skipToMain" data-i18n="skip_main">Skip to live Email workspace</a>
<div id="studioLiveStatus" class="sr-only" role="status" aria-live="polite"></div>
<button type="button" class="fullscreen-exit primary" onclick="toggleFullscreen()">Exit Fullscreen (Esc)</button>

<header class="topbar" role="banner">
  <div class="brand">
    <img src="/assets/logo.png" alt="Roshi Email" />
    <div>
      <h1 data-i18n="studio_title">Roshi's Email Studio</h1>
      <div class="sub" data-i18n="studio_sub">IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox Archive</div>
    </div>
  </div>
  <div class="search-wrap" role="search" aria-label="Vault FTS5 search">
    <label for="globalSearch" class="sr-only">Search email vault</label>
    <input id="globalSearch" placeholder="FTS5 search across mailboxes & archives..." onkeydown="if(event.key==='Enter') runSearch()" />
    <button type="button" class="cyan-btn" onclick="runSearch()">Search</button>
  </div>
  <div class="top-controls">
    <label for="studioLangSelect" class="sr-only">Language</label>
    <select id="studioLangSelect" class="lang-select" aria-label="Select studio language">
      <option value="en">English</option><option value="es">Español</option><option value="fr">Français</option><option value="de">Deutsch</option><option value="ja">日本語</option><option value="ko">한국어</option><option value="zh">中文</option><option value="ar">العربية</option><option value="pt">Português</option><option value="hi">हिन्दी</option>
    </select>
    <span id="hostingBadge" class="pill local">LOCAL ONLY</span>
    <button type="button" id="installAppBtn" class="cyan-btn" style="display:none" onclick="openInstallModal()">Install App</button>
    <button type="button" id="toggleLeftBtn" aria-expanded="true" aria-controls="leftRail" aria-label="Toggle left mailboxes panel" title="Toggle Left Rail" onclick="toggleRail('left')">◧</button>
    <button type="button" id="toggleRightBtn" aria-expanded="true" aria-controls="rightRail" aria-label="Toggle right composer panel" title="Toggle Right Inspector" onclick="toggleRail('right')">◨</button>
    <button type="button" id="toggleTheaterBtn" aria-pressed="false" title="Theater Mode (T)" onclick="toggleTheater()">Theater</button>
    <button type="button" id="toggleFullscreenBtn" aria-pressed="false" aria-label="Toggle Fullscreen (F)" title="Fullscreen (F)" onclick="toggleFullscreen()">⛶</button>
  </div>
</header>

<div class="studio">
  <aside id="leftRail" class="left-rail" aria-label="Mailboxes, folders and quick actions">
    <div style="font-size:11.5px;color:var(--muted);font-weight:700;text-transform:uppercase;letter-spacing:.6px">Mailboxes</div>
    <div id="accountRail"></div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--gold-bright);margin-bottom:6px">Folders</div>
      <div id="folderRail" style="font-size:12px;color:var(--muted)">All Folders</div>
    </div>
    <div class="card" style="padding:10px">
      <div style="font-size:12px;font-weight:700;color:var(--cyan);margin-bottom:6px">Quick Actions</div>
      <button type="button" class="primary" style="width:100%;margin-bottom:6px" onclick="syncActiveMailbox()">Sync Active Mailbox</button>
      <button type="button" style="width:100%" onclick="exportBundle()">Export SHA-256 Archive</button>
    </div>
  </aside>

  <div id="leftSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize left mailbox panel" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <main id="main-pane" class="main-pane" tabindex="-1">
    <nav class="tabs" id="studioTabList" role="tablist" aria-label="Email workspace sections">
      <button id="tab-btn-overview" type="button" role="tab" aria-selected="true" aria-controls="tabContent" tabindex="0" class="tab active" data-tab="overview" onclick="switchTab('overview')">Overview</button>
      <button id="tab-btn-inbox" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="inbox" onclick="switchTab('inbox')">Inbox &amp; Threads</button>
      <button id="tab-btn-folders" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="folders" onclick="switchTab('folders')">Folders</button>
      <button id="tab-btn-drafts" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="drafts" onclick="switchTab('drafts')">Drafts</button>
      <button id="tab-btn-connect" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="connect" onclick="switchTab('connect')">Connect &amp; Import</button>
      <button id="tab-btn-privacy" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="privacy" onclick="switchTab('privacy')">Watch &amp; Privacy</button>
      <button id="tab-btn-hosting" type="button" role="tab" aria-selected="false" aria-controls="tabContent" tabindex="-1" class="tab" data-tab="hosting" onclick="switchTab('hosting')">Hosting &amp; LAN QR</button>
    </nav>
    <section id="tabContent" class="content" role="tabpanel" aria-labelledby="tab-btn-overview" tabindex="0"></section>
  </main>

  <div id="rightSplitter" class="splitter" role="separator" aria-orientation="vertical" aria-label="Resize right inspector panel" tabindex="0" title="Drag to resize · Double-click to reset"></div>

  <aside id="rightRail" class="right-rail" aria-label="Dry-run email composer and diagnostics">
    <div class="card">
      <h3>Dry-Run Safe Composer</h3>
      <div class="form-row">
        <label for="compAccount">Sending Account ID</label>
        <input id="compAccount" placeholder="e.g. proton_bridge:me_at_pm.me" />
      </div>
      <div class="form-row">
        <label for="compTo">To (comma-separated)</label>
        <input id="compTo" placeholder="recipient@example.com" />
      </div>
      <div class="form-row">
        <label for="compSubject">Subject</label>
        <input id="compSubject" placeholder="Subject line..." />
      </div>
      <div class="form-row">
        <label for="compBody">Body</label>
        <textarea id="compBody" placeholder="Compose email draft..."></textarea>
      </div>
      <button type="button" class="primary" style="width:100%" onclick="stageDraftPreview()">Stage Dry-Run Draft</button>
      <div style="font-size:11px;color:var(--muted);margin-top:6px">
        All outbound sends &amp; mailbox state mutations default strictly to <strong>dry-run preview</strong>.
      </div>
    </div>

    <div class="card">
      <h3>Ecosystem Health</h3>
      <div id="ecoBox" style="font-size:12px;color:var(--muted);line-height:1.6">Checking Roshi ecosystem…</div>
    </div>

    <div class="card">
      <h3>Recent Audit Trail</h3>
      <div id="auditMini" style="font-size:11.5px;color:var(--muted)">No events yet.</div>
    </div>
  </aside>
</div>

<div id="mokugyoLoader" class="mokugyo-overlay" role="status" aria-live="polite" aria-busy="true">
  <div class="mokugyo-card">
    <div class="mokugyo-stage" aria-hidden="true">
      <div class="mokugyo-ripple"></div>
      <img class="mokugyo-body" src="/assets/mokugyo.png" alt="" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="" />
    </div>
    <div id="mokugyoText" style="color:var(--gold-bright);font-weight:600">Working…</div>
  </div>
</div>

<div id="installModal" class="modal-bg" role="dialog" aria-modal="true" aria-labelledby="installModalTitle">
  <div class="modal">
    <h3 id="installModalTitle" style="margin-top:0;color:var(--gold-bright)">Install Roshi's Email Studio as a Local Desktop App</h3>
    <p style="color:var(--muted);line-height:1.5">
      Run Roshi's Email Studio in its own dedicated chromeless window directly on <strong>https://{CANONICAL_HOSTNAME}/</strong>.
    </p>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">
      <button type="button" onclick="dismissInstallModal()">Not now</button>
      <button type="button" class="primary" onclick="triggerPwaInstall()">Install Local App</button>
    </div>
  </div>
</div>

<div id="toast" class="toast" role="status" aria-live="polite"></div>

<script>
const PROVIDERS = {providers_json};
let state = {{
  activeAccount: 'all',
  activeFolder: '',
  activeTab: 'overview',
  status: null,
  accounts: [],
  deferredInstallPrompt: null,
}};

function showLoader(msg) {{
  document.getElementById('mokugyoText').textContent = msg || 'Working…';
  document.getElementById('mokugyoLoader').classList.add('show');
}}
function hideLoader() {{ document.getElementById('mokugyoLoader').classList.remove('show'); }}
function toast(msg) {{
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._toastT);
  window._toastT = setTimeout(() => el.style.display = 'none', 3600);
}}
async function api(path, opts) {{
  const res = await fetch(path, Object.assign({{ headers: {{ 'Content-Type': 'application/json' }} }}, opts || {{}}));
  const data = await res.json().catch(() => ({{}}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}}
function esc(s) {{
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function initLayoutControls() {{
  const lw = localStorage.getItem('roshi_email_left_w');
  const rw = localStorage.getItem('roshi_email_right_w');
  if (lw) document.documentElement.style.setProperty('--left-w', lw + 'px');
  if (rw) document.documentElement.style.setProperty('--right-w', rw + 'px');
  if (localStorage.getItem('roshi_email_left_col') === '1') document.getElementById('leftRail').classList.add('collapsed');
  if (localStorage.getItem('roshi_email_right_col') === '1') document.getElementById('rightRail').classList.add('collapsed');

  function bindSplitter(id, side, defW) {{
    const sp = document.getElementById(id);
    sp.addEventListener('dblclick', () => {{
      document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', defW + 'px');
      localStorage.setItem('roshi_email_' + side + '_w', String(defW));
    }});
    sp.addEventListener('mousedown', (e) => {{
      e.preventDefault();
      sp.classList.add('active');
      const onMove = (ev) => {{
        const w = side === 'left' ? Math.max(190, Math.min(420, ev.clientX)) : Math.max(240, Math.min(560, window.innerWidth - ev.clientX));
        document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', w + 'px');
        localStorage.setItem('roshi_email_' + side + '_w', String(w));
      }};
      const onUp = () => {{
        sp.classList.remove('active');
        window.removeEventListener('mousemove', onMove);
        window.removeEventListener('mouseup', onUp);
      }};
      window.addEventListener('mousemove', onMove);
      window.addEventListener('mouseup', onUp);
    }});
  }}
  bindSplitter('leftSplitter', 'left', 265);
  bindSplitter('rightSplitter', 'right', 360);

  document.addEventListener('keydown', (e) => {{
    const tag = (e.target && e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable)) return;
    if (e.key === 't' || e.key === 'T') toggleTheater();
    if (e.key === 'f' || e.key === 'F') toggleFullscreen();
  }});
}}
function toggleRail(side) {{
  const el = document.getElementById(side === 'left' ? 'leftRail' : 'rightRail');
  el.classList.toggle('collapsed');
  const collapsed = el.classList.contains('collapsed');
  localStorage.setItem('roshi_email_' + side + '_col', collapsed ? '1' : '0');
  const btn = document.getElementById(side === 'left' ? 'toggleLeftBtn' : 'toggleRightBtn');
  if (btn) btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
}}
function toggleTheater() {{
  const on = document.body.classList.toggle('theater');
  const btn = document.getElementById('toggleTheaterBtn');
  if (btn) btn.setAttribute('aria-pressed', on ? 'true' : 'false');
}}
function toggleFullscreen() {{
  const btn = document.getElementById('toggleFullscreenBtn');
  if (!document.fullscreenElement) {{
    document.body.classList.add('theater');
    if (btn) btn.setAttribute('aria-pressed', 'true');
    document.documentElement.requestFullscreen().catch(() => {{}});
  }} else {{
    document.exitFullscreen().catch(() => {{}});
  }}
}}
document.addEventListener('fullscreenchange', () => {{
  const active = !!document.fullscreenElement;
  if (!active) document.body.classList.remove('theater');
  const btn = document.getElementById('toggleFullscreenBtn');
  if (btn) btn.setAttribute('aria-pressed', active ? 'true' : 'false');
}});

function isCanonicalOrigin() {{
  return window.location.protocol === 'https:' && window.location.hostname.toLowerCase() === '{CANONICAL_HOSTNAME}';
}}
window.addEventListener('beforeinstallprompt', (e) => {{
  if (!isCanonicalOrigin()) return;
  e.preventDefault();
  state.deferredInstallPrompt = e;
  document.getElementById('installAppBtn').style.display = 'inline-flex';
}});
function openInstallModal() {{ if (isCanonicalOrigin()) document.getElementById('installModal').classList.add('show'); }}
async function dismissInstallModal() {{
  document.getElementById('installModal').classList.remove('show');
  await api('/api/v1/app/dismiss-install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
}}
document.addEventListener('keydown', (e) => {{
  if (e.key === 'Escape' && document.getElementById('installModal').classList.contains('show')) {{
    dismissInstallModal();
  }}
}});
async function triggerPwaInstall() {{
  if (state.deferredInstallPrompt) {{ state.deferredInstallPrompt.prompt(); await state.deferredInstallPrompt.userChoice; }}
  await api('/api/v1/app/install', {{ method: 'POST', body: '{{}}' }}).catch(() => {{}});
  document.getElementById('installModal').classList.remove('show');
  document.getElementById('installAppBtn').style.display = 'none';
  toast('Roshi Email Studio registered as local desktop app.');
}}

function selectAccount(aid) {{
  state.activeAccount = aid;
  state.activeFolder = '';
  if (aid !== 'all') document.getElementById('compAccount').value = aid;
  renderLeftRail();
  renderTab();
}}
function selectFolder(fn) {{
  state.activeFolder = fn;
  renderLeftRail();
  switchTab('inbox');
}}

function renderLeftRail() {{
  const accEl = document.getElementById('accountRail');
  let html = `<button class="acct-btn ${{state.activeAccount==='all'?'active':''}}" onclick="selectAccount('all')">
    <span>All Mailboxes</span><span class="badge gold">${{state.status?.vault?.counts?.messages||0}}</span>
  </button>`;
  for (const a of state.accounts) {{
    html += `<button class="acct-btn ${{state.activeAccount===a.account_id?'active':''}}" onclick="selectAccount('${{esc(a.account_id)}}')">
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${{esc(a.email_address || a.display_name || a.account_id)}}</span>
      <span class="badge">${{esc(a.provider)}}</span>
    </button>`;
  }}
  accEl.innerHTML = html;
}}

function switchTab(t) {{
  state.activeTab = t;
  const tabs = document.querySelectorAll('#studioTabList [role="tab"]');
  tabs.forEach(b => {{
    const active = b.dataset.tab === t;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
    b.setAttribute('tabindex', active ? '0' : '-1');
    if (active) {{
      const panel = document.getElementById('tabContent');
      if (panel && b.id) panel.setAttribute('aria-labelledby', b.id);
    }}
  }});
  renderTab();
}}
(function bindTablistKeyboard() {{
  const list = document.getElementById('studioTabList');
  if (!list) return;
  list.addEventListener('keydown', (ev) => {{
    const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    const isRtl = document.documentElement.dir === 'rtl';
    let next = -1;
    if (ev.key === 'ArrowRight') next = (idx + (isRtl ? tabs.length - 1 : 1)) % tabs.length;
    else if (ev.key === 'ArrowLeft') next = (idx + (isRtl ? 1 : tabs.length - 1)) % tabs.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = tabs.length - 1;
    if (next !== -1) {{
      ev.preventDefault();
      tabs[next].focus();
      switchTab(tabs[next].dataset.tab);
    }}
  }});
}})();

async function refreshStatus() {{
  state.status = await api('/api/v1/status');
  const h = state.status.hosting || {{}};
  const badge = document.getElementById('hostingBadge');
  badge.textContent = h.mode === 'intranet' ? 'INTRANET (LAN)' : 'LOCAL ONLY';
  badge.className = 'pill ' + (h.mode === 'intranet' ? 'lan' : 'local');

  const accs = await api('/api/v1/accounts');
  state.accounts = accs.accounts || [];
  renderLeftRail();

  const flds = await api('/api/v1/folders' + (state.activeAccount !== 'all' ? '?account_id=' + encodeURIComponent(state.activeAccount) : ''));
  const fldList = flds.folders || [];
  document.getElementById('folderRail').innerHTML = fldList.length
    ? fldList.slice(0, 14).map(f => `<button class="acct-btn ${{state.activeFolder===f.full_path?'active':''}}" onclick="selectFolder('${{esc(f.full_path)}}')"><span>${{esc(f.name)}}</span><span class="badge">${{f.unread_count||0}}</span></button>`).join('')
    : 'No folders synced yet.';

  const eco = state.status.ecosystem || {{}};
  document.getElementById('ecoBox').innerHTML = `
    <div>Server Manager: <strong style="color:${{eco.server_manager_online?'var(--green)':'var(--muted)'}}">${{eco.server_manager_online?'Online':'Offline'}}</strong></div>
    <div>Model Manager: <strong>${{eco.model_manager_online?'Online':'Offline'}}</strong></div>
    <div>Agent Board: <strong>${{eco.agent_board_online?'Online':'Offline'}}</strong></div>
    <div>Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></div>
  `;

  const aud = await api('/api/v1/audit?limit=6');
  document.getElementById('auditMini').innerHTML = (aud.entries || []).length
    ? aud.entries.map(e => `<div style="margin-bottom:6px;border-bottom:1px solid var(--border-soft);padding-bottom:4px">
        <span class="badge ${{e.dry_run?'gold':'green'}}">${{e.dry_run?'DRY-RUN':esc(e.status)}}</span>
        <span>${{esc(e.action)}}</span><br/><span>${{esc(e.summary)}}</span>
      </div>`).join('')
    : 'No audit entries yet.';

  if (isCanonicalOrigin() && state.status.app_install && !state.status.app_install.installed) {{
    document.getElementById('installAppBtn').style.display = 'inline-flex';
  }}
}}

async function renderTab() {{
  const box = document.getElementById('tabContent');
  const qParams = [];
  if (state.activeAccount !== 'all') qParams.push('account_id=' + encodeURIComponent(state.activeAccount));
  if (state.activeFolder) qParams.push('folder=' + encodeURIComponent(state.activeFolder));
  const qs = qParams.length ? ('?' + qParams.join('&')) : '';

  if (state.activeTab === 'overview') {{
    const c = state.status?.vault?.counts || {{}};
    box.innerHTML = `
      <div class="card">
        <h3>Universal Non-Gmail Email Vault <span class="badge gold">v{__version__}</span></h3>
        <div class="stats-grid">
          <div class="stat"><div class="num">${{c.accounts||0}}</div><div class="lbl">Mailboxes</div></div>
          <div class="stat"><div class="num">${{c.folders||0}}</div><div class="lbl">Folders</div></div>
          <div class="stat"><div class="num">${{c.threads||0}}</div><div class="lbl">Threads</div></div>
          <div class="stat"><div class="num">${{c.messages||0}}</div><div class="lbl">Vaulted Emails</div></div>
          <div class="stat"><div class="num">${{c.attachments||0}}</div><div class="lbl">Attachments</div></div>
          <div class="stat"><div class="num">${{c.drafts||0}}</div><div class="lbl">Staged Drafts</div></div>
        </div>
      </div>
      <div class="card">
        <h3>Supported Protocols &amp; Local Archive Modes</h3>
        <p style="color:var(--muted);margin:0;line-height:1.6">
          <strong>IMAP / SMTP (SSL &amp; STARTTLS)</strong> · <strong>Proton Mail Bridge</strong> (localhost TLS) ·
          <strong>Microsoft 365 / Outlook Graph API</strong> · <strong>Offline .eml / .mbox / .zip / .pst-extracted Importer</strong>.
          Every password &amp; OAuth token is stored DPAPI/PBKDF2-encrypted outside source repos, and all outbound sends default strictly to dry-run preview.
        </p>
      </div>`;
  }} else if (state.activeTab === 'inbox') {{
    const data = await api('/api/v1/threads' + qs);
    const items = data.threads || [];
    box.innerHTML = `<div class="card"><h3>Inbox &amp; Threads ${{state.activeFolder ? '(' + esc(state.activeFolder) + ')' : ''}}</h3>
      ${{items.length ? items.map(t => `<div class="item-row" onclick="loadThread('${{esc(t.thread_id)}}')" style="cursor:pointer">
        <div class="meta-line"><span class="badge">${{esc((t.folders||[])[0] || 'INBOX')}}</span><span class="badge gold">${{t.message_count}} msgs</span><span>${{esc(t.last_message_at)}}</span></div>
        <div style="font-weight:600">${{esc(t.subject)}}</div>
        <div style="color:var(--muted);margin-top:3px">${{esc(t.last_snippet)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No vaulted email threads yet. Connect an IMAP/M365 account or import an .eml/.mbox archive.</p>'}}
      <div id="threadMessages"></div>
    </div>`;
  }} else if (state.activeTab === 'folders') {{
    const data = await api('/api/v1/folders' + (state.activeAccount !== 'all' ? '?account_id=' + encodeURIComponent(state.activeAccount) : ''));
    const flds = data.folders || [];
    box.innerHTML = `<div class="card"><h3>Synced Mailbox Folders</h3>
      ${{flds.length ? flds.map(f => `<div class="item-row"><strong>${{esc(f.full_path)}}</strong> · <span class="badge">${{esc(f.role)}}</span> · total: ${{f.total_count}} · unread: ${{f.unread_count}}</div>`).join('') : '<p style="color:var(--muted)">No folders synced yet.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'drafts') {{
    const data = await api('/api/v1/drafts');
    const items = data.drafts || [];
    box.innerHTML = `<div class="card"><h3>Staged Drafts</h3>
      ${{items.length ? items.map(d => `<div class="item-row">
        <div class="meta-line"><span class="badge gold">${{esc(d.status)}}</span><span>To: ${{esc((d.to||[]).join(', '))}}</span></div>
        <div><strong>${{esc(d.subject)}}</strong></div>
        <div style="white-space:pre-wrap;color:var(--muted)">${{esc(d.body_text)}}</div>
      </div>`).join('') : '<p style="color:var(--muted)">No drafts staged. Use the Dry-Run Safe Composer on the right rail.</p>'}}
    </div>`;
  }} else if (state.activeTab === 'connect') {{
    box.innerHTML = `
      <div class="card">
        <h3>1. Connect IMAP / SMTP or Proton Mail Bridge</h3>
        <div class="form-row"><label for="imapProv">Provider Preset</label>
          <select id="imapProv" onchange="applyPreset()">
            <option value="proton_bridge">Proton Mail Bridge (127.0.0.1:1143 / 1025)</option>
            <option value="outlook">Outlook / Office 365 IMAP</option>
            <option value="icloud">iCloud Mail (App Password)</option>
            <option value="fastmail">Fastmail</option>
            <option value="zoho">Zoho Mail</option>
            <option value="custom_imap">Custom Domain IMAP / SMTP</option>
          </select>
        </div>
        <div class="form-row"><label for="imapAcc">Account ID</label><input id="imapAcc" placeholder="e.g. proton_bridge:me" /></div>
        <div class="form-row"><label for="imapEmail">Email Address</label><input id="imapEmail" placeholder="you@example.com" /></div>
        <div class="form-row"><label for="imapPass">App / Bridge Password (DPAPI-Encrypted Locally)</label><input id="imapPass" type="password" placeholder="Bridge or app password" /></div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
          <div class="form-row"><label for="imapHost">IMAP Host</label><input id="imapHost" value="127.0.0.1" /></div>
          <div class="form-row"><label for="imapPort">IMAP Port</label><input id="imapPort" value="1143" /></div>
          <div class="form-row"><label for="smtpHost">SMTP Host</label><input id="smtpHost" value="127.0.0.1" /></div>
          <div class="form-row"><label for="smtpPort">SMTP Port</label><input id="smtpPort" value="1025" /></div>
        </div>
        <button type="button" class="primary" onclick="saveImapAccount()">Encrypt &amp; Save IMAP/SMTP Account</button>
      </div>
      <div class="card">
        <h3>2. Connect Microsoft 365 / Outlook Graph API</h3>
        <div class="form-row"><label for="msAcc">Account ID</label><input id="msAcc" placeholder="e.g. m365:work" /></div>
        <div class="form-row"><label for="msEmail">Email Address</label><input id="msEmail" placeholder="you@company.onmicrosoft.com" /></div>
        <div class="form-row"><label for="msToken">Microsoft Graph Access Token</label><input id="msToken" type="password" placeholder="Paste OAuth access token" /></div>
        <button type="button" class="primary" onclick="saveGraphAccount()">Encrypt &amp; Save Graph Account</button>
      </div>
      <div class="card">
        <h3>3. Offline Archive Importer (.eml / .mbox / .zip / .pst-extracted)</h3>
        <div class="form-row"><label for="impPath">Local File or Folder Path</label><input id="impPath" placeholder="e.g. ~/MailExports/archive.mbox or ~/pst_extracted" /></div>
        <button type="button" class="primary" onclick="runImport()">Import Into Local FTS5 Vault</button>
      </div>`;
  }} else if (state.activeTab === 'privacy') {{
    const pol = await api('/api/v1/policy');
    const wr = await api('/api/v1/watch-rules');
    box.innerHTML = `
      <div class="card">
        <h3>Privacy Policy &amp; Safety Guardrails <span class="badge ${{pol.locked?'gold':'green'}}">${{pol.locked?'CLI-LOCKED':'Editable'}}</span></h3>
        <div style="color:var(--muted);margin-bottom:8px">Read-Only Mode: <strong>${{pol.read_only_mode?'ENABLED':'OFF (Dry-Run Gated)'}}</strong> · Confirmation Required: <strong>${{pol.require_dry_run_confirmation?'YES':'NO'}}</strong></div>
        <button type="button" onclick="toggleReadOnly(${{!pol.read_only_mode}})">${{pol.read_only_mode?'Disable Read-Only Mode':'Enable Strict Read-Only Mode'}}</button>
      </div>
      <div class="card">
        <h3>Watch Rules</h3>
        <div style="display:flex;gap:6px;margin-bottom:10px;flex-wrap:wrap">
          <label for="wrName" class="sr-only">Rule name</label><input id="wrName" placeholder="Rule name" style="flex:1 1 140px" />
          <label for="wrKw" class="sr-only">Keyword to watch</label><input id="wrKw" placeholder="Keyword to watch" style="flex:1 1 140px" />
          <button type="button" class="primary" onclick="addWatchRule()">Add</button>
        </div>
        ${{(wr.rules||[]).map(r => `<div class="item-row"><strong>${{esc(r.name)}}</strong> · keyword: <code>${{esc(r.keyword)}}</code> · hits: ${{r.hits_count}}</div>`).join('') || '<p style="color:var(--muted)">No watch rules yet.</p>'}}
      </div>`;
  }} else if (state.activeTab === 'hosting') {{
    const h = state.status?.hosting || {{}};
    let shareHtml = '';
    if (h.mode === 'intranet') {{
      const sh = await api('/api/v1/hosting/share').catch(() => null);
      if (sh && sh.qr_svg) {{
        shareHtml = `<div style="margin-top:12px;display:flex;gap:16px;align-items:center;flex-wrap:wrap">
          <div style="background:#fff;padding:8px;border-radius:10px;width:170px">${{sh.qr_svg}}</div>
          <div style="font-size:12px;color:var(--muted)">Scan on phone/tablet on the same Wi-Fi.<br/>mDNS URL: <code>${{esc(sh.mdns_base_url || sh.share_url || '')}}</code></div>
        </div>`;
      }}
    }}
    box.innerHTML = `<div class="card">
      <h3>Local-Only &amp; Opt-In Intranet (LAN) Hosting</h3>
      <p style="color:var(--muted)">Current Mode: <strong>${{esc(h.mode)}}</strong> · Canonical URL: <a href="{CANONICAL_URL}/">{CANONICAL_URL}/</a></p>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="primary" onclick="toggleIntranet(${{h.mode!=='intranet'}})">${{h.mode==='intranet'?'Switch to Local-Only':'Enable Intranet (LAN) + QR'}}</button>
        <button onclick="rotateLanToken()">Rotate Bearer Token</button>
      </div>
      ${{shareHtml}}
    </div>`;
  }}
}}

function applyPreset() {{
  const p = PROVIDERS[document.getElementById('imapProv').value] || {{}};
  document.getElementById('imapHost').value = p.imap_host || '';
  document.getElementById('imapPort').value = p.imap_port || 993;
  document.getElementById('smtpHost').value = p.smtp_host || '';
  document.getElementById('smtpPort').value = p.smtp_port || 465;
}}
async function saveImapAccount() {{
  const provider = document.getElementById('imapProv').value;
  const email_address = document.getElementById('imapEmail').value.trim();
  const account_id = document.getElementById('imapAcc').value.trim() || (provider + ':' + (email_address || 'default'));
  const password = document.getElementById('imapPass').value;
  const imap_host = document.getElementById('imapHost').value.trim();
  const imap_port = Number(document.getElementById('imapPort').value || 993);
  const smtp_host = document.getElementById('smtpHost').value.trim();
  const smtp_port = Number(document.getElementById('smtpPort').value || 465);
  await api('/api/v1/accounts/imap', {{ method: 'POST', body: JSON.stringify({{ account_id, provider, email_address, password, imap_host, imap_port, smtp_host, smtp_port }}) }});
  document.getElementById('imapPass').value = '';
  toast('Encrypted IMAP/SMTP credentials saved.');
  await refreshStatus();
}}
async function saveGraphAccount() {{
  const email_address = document.getElementById('msEmail').value.trim();
  const account_id = document.getElementById('msAcc').value.trim() || ('microsoft_graph:' + (email_address || 'default'));
  const access_token = document.getElementById('msToken').value.trim();
  await api('/api/v1/accounts/graph', {{ method: 'POST', body: JSON.stringify({{ account_id, email_address, access_token }}) }});
  document.getElementById('msToken').value = '';
  toast('Encrypted Microsoft 365 Graph token saved.');
  await refreshStatus();
}}
async function syncActiveMailbox() {{
  if (state.activeAccount === 'all') return toast('Select a mailbox on the left rail first.');
  showLoader('Syncing mailbox…');
  try {{
    const r = await api('/api/v1/sync', {{ method: 'POST', body: JSON.stringify({{ account_id: state.activeAccount, folder: state.activeFolder || 'INBOX' }}) }});
    toast('Synced ' + (r.synced_messages || 0) + ' messages.');
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function loadThread(tid) {{
  const res = await api('/api/v1/thread-messages?thread_id=' + encodeURIComponent(tid));
  document.getElementById('threadMessages').innerHTML = '<h4 style="color:var(--gold-bright)">Messages</h4>' +
    (res.messages || []).map(m => `<div class="item-row">
      <div class="meta-line"><strong>${{esc(m.sender_name || m.sender_email)}}</strong><span>${{esc(m.received_at)}}</span><span>SHA-256: ${{esc((m.sha256||'').slice(0,12))}}</span></div>
      <div style="white-space:pre-wrap">${{esc(m.body_text)}}</div>
    </div>`).join('');
}}
async function runSearch() {{
  const q = document.getElementById('globalSearch').value.trim();
  if (!q) return;
  showLoader('Searching Email FTS5 vault…');
  try {{
    const data = await api('/api/v1/search?q=' + encodeURIComponent(q));
    document.getElementById('tabContent').innerHTML = `<div class="card"><h3>Search Results for "${{esc(q)}}" (${{(data.results||[]).length}})</h3>
      ${{(data.results||[]).map(r => `<div class="item-row"><div class="meta-line"><span class="badge">${{esc(r.folder)}}</span><span>${{esc(r.sender)}}</span><span>${{esc(r.timestamp)}}</span></div><div><strong>${{esc(r.subject)}}</strong></div><div>${{esc(r.snippet)}}</div></div>`).join('') || '<p style="color:var(--muted)">No matches found.</p>'}}
    </div>`;
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function stageDraftPreview() {{
  const account_id = document.getElementById('compAccount').value.trim();
  const to_raw = document.getElementById('compTo').value.trim();
  const subject = document.getElementById('compSubject').value.trim();
  const body_text = document.getElementById('compBody').value.trim();
  if (!to_raw || !body_text) return toast('Enter recipient and body first.');
  const to_addrs = to_raw.split(',').map(x => x.trim()).filter(Boolean);
  const r = await api('/api/v1/drafts', {{ method: 'POST', body: JSON.stringify({{ account_id, to_addrs, subject, body_text }}) }});
  toast('Staged dry-run draft ' + r.draft.draft_id);
  document.getElementById('compBody').value = '';
  await refreshStatus(); renderTab();
}}
async function runImport() {{
  const source_path = document.getElementById('impPath').value.trim();
  if (!source_path) return toast('Enter an .eml, .mbox, .zip, or extracted .pst folder path.');
  showLoader('Importing email archive into FTS5 vault…');
  try {{
    const r = await api('/api/v1/import', {{ method: 'POST', body: JSON.stringify({{ source_path }}) }});
    toast(r.status === 'imported' ? ('Imported ' + r.totals.messages_imported + ' messages!') : (r.message || r.status));
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function exportBundle() {{
  showLoader('Generating SHA-256 verified archive bundle…');
  try {{
    const r = await api('/api/v1/export', {{ method: 'POST', body: JSON.stringify({{ account_id: state.activeAccount==='all'?null:state.activeAccount }}) }});
    toast('Exported bundle (' + r.manifest_sha256.slice(0,12) + ')');
  }} catch (e) {{ toast(e.message); }} finally {{ hideLoader(); }}
}}
async function toggleReadOnly(val) {{
  try {{
    await api('/api/v1/policy', {{ method: 'POST', body: JSON.stringify({{ read_only_mode: val }}) }});
    toast('Policy updated.');
    await refreshStatus(); renderTab();
  }} catch (e) {{ toast(e.message); }}
}}
async function addWatchRule() {{
  const name = document.getElementById('wrName').value.trim();
  const keyword = document.getElementById('wrKw').value.trim();
  if (!name) return toast('Enter rule name.');
  await api('/api/v1/watch-rules', {{ method: 'POST', body: JSON.stringify({{ name, keyword }}) }});
  toast('Watch rule added.');
  renderTab();
}}
async function toggleIntranet(enable) {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: enable?'enable_intranet':'disable_intranet' }}) }});
  toast(enable ? 'Intranet (LAN) mode enabled.' : 'Switched back to Local-Only.');
  await refreshStatus(); renderTab();
}}
async function rotateLanToken() {{
  await api('/api/v1/hosting', {{ method: 'POST', body: JSON.stringify({{ action: 'rotate_token' }}) }});
  toast('Rotated Bearer token.');
  await refreshStatus(); renderTab();
}}

const STUDIO_LOCALES = ['en','es','fr','de','ja','ko','zh','ar','pt','hi'];
const STUDIO_I18N = {{
  en: {{ skip_main: 'Skip to live Email workspace', studio_title: "Roshi's Email Studio", studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox Archive' }},
  es: {{ skip_main: 'Saltar al espacio de trabajo de correo', studio_title: 'Estudio de Correo de Roshi', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · Archivo .eml/.mbox' }},
  fr: {{ skip_main: 'Aller à l’espace de travail messagerie', studio_title: 'Studio E-mail de Roshi', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · Archive .eml/.mbox' }},
  de: {{ skip_main: 'Zum E-Mail-Arbeitsbereich springen', studio_title: 'Roshis E-Mail-Studio', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox-Archiv' }},
  ja: {{ skip_main: 'メールワークスペースへ移動', studio_title: 'Roshi メールスタジオ', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox アーカイブ' }},
  ko: {{ skip_main: '이메일 작업 공간으로 건너뛰기', studio_title: 'Roshi 이메일 스튜디오', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox 아카이브' }},
  zh: {{ skip_main: '跳到邮件工作区', studio_title: 'Roshi 邮件工作室', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox 归档' }},
  ar: {{ skip_main: 'تخطي إلى مساحة عمل البريد', studio_title: 'استوديو البريد من Roshi', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · أرشيف .eml/.mbox' }},
  pt: {{ skip_main: 'Ir para o espaço de trabalho de e-mail', studio_title: 'Estúdio de E-mail da Roshi', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · Arquivo .eml/.mbox' }},
  hi: {{ skip_main: 'ईमेल कार्यक्षेत्र पर जाएं', studio_title: 'Roshi ईमेल स्टूडियो', studio_sub: 'IMAP/SMTP · Proton Bridge · Microsoft 365 Graph · .eml/.mbox संग्रह' }}
}};
function normStudioLoc(t) {{
  if (!t) return '';
  const raw = String(t).trim().replace(/_/g, '-');
  try {{
    if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {{
      const b = (new Intl.Locale(raw)).language.toLowerCase();
      if (STUDIO_LOCALES.includes(b)) return b;
    }}
  }} catch (_) {{}}
  const sub = raw.split('-')[0].toLowerCase();
  return STUDIO_LOCALES.includes(sub) ? sub : '';
}}
function initStudioLoc() {{
  try {{ const q = normStudioLoc(new URLSearchParams(window.location.search || '').get('lang')); if (q) return q; }} catch (_) {{}}
  try {{ const sv = normStudioLoc(localStorage.getItem('roshi_locale')); if (sv) return sv; }} catch (_) {{}}
  const arr = [...(Array.isArray(navigator.languages) ? navigator.languages : []), navigator.language].filter(Boolean);
  for (const tag of arr) {{ const hit = normStudioLoc(tag); if (hit) return hit; }}
  return 'en';
}}
function applyStudioLoc(code, announce) {{
  const l = normStudioLoc(code) || 'en';
  const d = STUDIO_I18N[l] || STUDIO_I18N.en;
  document.documentElement.lang = l;
  document.documentElement.dir = l === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach(el => {{
    const k = el.getAttribute('data-i18n');
    if (k && d[k]) el.textContent = d[k];
  }});
  const sel = document.getElementById('studioLangSelect');
  if (sel) sel.value = l;
  if (announce) {{
    const st = document.getElementById('studioLiveStatus');
    if (st) st.textContent = 'Language switched to ' + l;
  }}
}}
applyStudioLoc(initStudioLoc(), false);
const langSel = document.getElementById('studioLangSelect');
if (langSel) {{
  langSel.addEventListener('change', () => {{
    applyStudioLoc(langSel.value, true);
    try {{ localStorage.setItem('roshi_locale', langSel.value); }} catch (_) {{}}
  }});
}}

if ('serviceWorker' in navigator && isCanonicalOrigin()) {{
  navigator.serviceWorker.register('/sw.js').catch(() => {{}});
}}
initLayoutControls();
refreshStatus().then(renderTab);
</script>
</body>
</html>
"""


def create_dashboard_handler(
    *,
    vault: EmailVault,
    state_dir: Path | None = None,
    port: int = DEFAULT_PORT,
) -> type[BaseHTTPRequestHandler]:
    cfg_dir = state_dir or get_default_config_dir()
    imap_client = ImapSmtpClient(vault=vault, config_dir=cfg_dir)
    graph_client = MicrosoftGraphMailClient(vault=vault, config_dir=cfg_dir)

    class EmailDashboardHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _client_ip(self) -> str:
            return str((self.client_address or ("127.0.0.1", 0))[0])

        def _is_loopback(self) -> bool:
            return is_loopback_request(self._client_ip(), self.headers)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, data: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def _check_auth(self) -> bool:
            ok, reason = authorize_request(self._client_ip(), self.headers, cfg_dir)
            if not ok:
                self._send_json(403 if "local_only" in reason else 401, {"error": reason})
                return False
            return True

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/v1/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                    },
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(200, json.dumps(build_web_manifest()).encode("utf-8"), "application/manifest+json; charset=utf-8")
                return

            if path == "/sw.js":
                self._send_bytes(200, SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                name = Path(path[len("/assets/") :]).name
                fp = (ASSETS_DIR / name).resolve()
                if fp.is_file() and fp.parent == ASSETS_DIR.resolve():
                    ctype, _ = mimetypes.guess_type(str(fp))
                    self._send_bytes(200, fp.read_bytes(), ctype or "application/octet-stream")
                else:
                    self._send_json(404, {"error": "Asset not found"})
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(200, _render_dashboard_html().encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/v1/status":
                self._send_json(
                    200,
                    {
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "providers": list(SUPPORTED_PROVIDERS),
                        "vault": vault.get_stats(),
                        "hosting": get_hosting_status(cfg_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                        "app_install": get_app_install_status(cfg_dir),
                    },
                )
                return

            if path == "/api/v1/accounts":
                prov = (qs.get("provider") or [""])[0] or None
                self._send_json(200, {"accounts": vault.list_accounts(provider=prov)})
                return

            if path == "/api/v1/folders":
                aid = (qs.get("account_id") or [""])[0] or None
                self._send_json(200, {"folders": vault.list_folders(account_id=aid)})
                return

            if path == "/api/v1/threads":
                aid = (qs.get("account_id") or [""])[0] or None
                fld = (qs.get("folder") or [""])[0] or None
                self._send_json(200, {"threads": vault.list_threads(account_id=aid, folder=fld, limit=100)})
                return

            if path == "/api/v1/thread-messages":
                tid = (qs.get("thread_id") or [""])[0]
                if not tid:
                    self._send_json(400, {"error": "thread_id is required"})
                    return
                try:
                    self._send_json(200, {"messages": vault.get_thread_messages(tid, limit=200)})
                except PolicyViolationError as exc:
                    self._send_json(403, {"error": str(exc)})
                return

            if path == "/api/v1/attachments":
                mid = (qs.get("message_id") or [""])[0] or None
                self._send_json(200, {"attachments": vault.list_attachments(message_id=mid, limit=100)})
                return

            if path == "/api/v1/drafts":
                aid = (qs.get("account_id") or [""])[0] or None
                self._send_json(200, {"drafts": vault.list_drafts(account_id=aid, limit=100)})
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                aid = (qs.get("account_id") or [""])[0] or None
                self._send_json(200, {"query": q, "results": vault.search(q, account_id=aid, limit=50)})
                return

            if path == "/api/v1/policy":
                self._send_json(200, load_policy(cfg_dir).to_dict())
                return

            if path == "/api/v1/watch-rules":
                self._send_json(200, {"rules": vault.list_watch_rules()})
                return

            if path == "/api/v1/audit":
                lim = int((qs.get("limit") or ["50"])[0])
                self._send_json(200, {"entries": vault.list_audit_log(limit=lim)})
                return

            if path == "/api/v1/hosting":
                self._send_json(200, get_hosting_status(cfg_dir, port=port))
                return

            if path == "/api/v1/app/status":
                self._send_json(200, get_app_install_status(cfg_dir))
                return

            self._send_json(404, {"error": f"Unknown endpoint: {path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if not self._check_auth():
                return

            if not self._is_loopback():
                self._send_json(403, {"error": "Mutating actions are host-only and blocked from LAN clients."})
                return

            try:
                body = self._read_json()

                if path == "/api/v1/accounts/imap":
                    res = store_imap_smtp_credentials(
                        account_id=str(body.get("account_id") or ""),
                        provider=str(body.get("provider") or "imap_smtp"),
                        email_address=str(body.get("email_address") or ""),
                        password=str(body.get("password") or ""),
                        username=str(body.get("username") or ""),
                        imap_host=str(body.get("imap_host") or ""),
                        imap_port=int(body.get("imap_port") or 0),
                        imap_security=str(body.get("imap_security") or ""),
                        smtp_host=str(body.get("smtp_host") or ""),
                        smtp_port=int(body.get("smtp_port") or 0),
                        smtp_security=str(body.get("smtp_security") or ""),
                        display_name=str(body.get("display_name") or ""),
                        vault=vault,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/accounts/graph":
                    res = store_microsoft_graph_credentials(
                        account_id=str(body.get("account_id") or ""),
                        access_token=str(body.get("access_token") or ""),
                        email_address=str(body.get("email_address") or ""),
                        display_name=str(body.get("display_name") or ""),
                        refresh_token=str(body.get("refresh_token") or ""),
                        client_id=str(body.get("client_id") or ""),
                        tenant_id=str(body.get("tenant_id") or "common"),
                        vault=vault,
                        config_dir=cfg_dir,
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/sync":
                    aid = str(body.get("account_id") or "")
                    acct = vault.get_account(aid)
                    if not acct:
                        raise LookupError(f"Unknown account_id: {aid!r}")
                    folder = str(body.get("folder") or "INBOX")
                    limit = int(body.get("limit") or 30)
                    if acct["provider"] == "microsoft_graph":
                        res = graph_client.sync_messages(aid, folder=folder, limit=limit)
                    else:
                        res = imap_client.sync_folder(aid, folder=folder, limit=limit)
                    self._send_json(200, res)
                    return

                if path == "/api/v1/drafts":
                    draft = vault.save_draft(
                        account_id=str(body.get("account_id") or ""),
                        mode=str(body.get("mode") or "send"),
                        to_addrs=list(body.get("to_addrs") or []),
                        cc_addrs=list(body.get("cc_addrs") or []),
                        subject=str(body.get("subject") or ""),
                        body_text=str(body.get("body_text") or ""),
                        scheduled_for=str(body.get("scheduled_for") or ""),
                    )
                    self._send_json(200, {"status": "saved", "draft": draft})
                    return

                if path == "/api/v1/send":
                    aid = str(body.get("account_id") or "")
                    acct = vault.get_account(aid)
                    if not acct:
                        raise LookupError(f"Unknown account_id: {aid!r}")
                    kwargs = dict(
                        account_id=aid,
                        to_addrs=list(body.get("to_addrs") or []),
                        cc_addrs=list(body.get("cc_addrs") or []),
                        bcc_addrs=list(body.get("bcc_addrs") or []),
                        subject=str(body.get("subject") or ""),
                        body_text=str(body.get("body_text") or ""),
                        body_html=str(body.get("body_html") or ""),
                        attachment_paths=list(body.get("attachment_paths") or []),
                        dry_run=bool(body.get("dry_run", True)),
                        confirm=bool(body.get("confirm", False)),
                    )
                    res = (
                        graph_client.send_email(**kwargs)
                        if acct["provider"] == "microsoft_graph"
                        else imap_client.send_email(**kwargs)
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/import":
                    res = import_email_archive(
                        vault,
                        str(body.get("source_path") or ""),
                        account_id=str(body.get("account_id") or ""),
                        folder_name=str(body.get("folder_name") or ""),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/v1/export":
                    res = vault.export_archive_bundle(account_id=body.get("account_id"))
                    self._send_json(200, res)
                    return

                if path == "/api/v1/watch-rules":
                    rule = vault.add_watch_rule(
                        name=str(body.get("name") or "Watch Rule"),
                        account_id=str(body.get("account_id") or ""),
                        folder_filter=str(body.get("folder_filter") or ""),
                        sender_filter=str(body.get("sender_filter") or ""),
                        domain_filter=str(body.get("domain_filter") or ""),
                        keyword=str(body.get("keyword") or ""),
                        action=str(body.get("action") or "notify_agent_board"),
                    )
                    self._send_json(200, {"status": "created", "rule": rule})
                    return

                if path == "/api/v1/policy":
                    cur = load_policy(cfg_dir)
                    if "read_only_mode" in body:
                        cur.read_only_mode = bool(body["read_only_mode"])
                    if "require_dry_run_confirmation" in body:
                        cur.require_dry_run_confirmation = bool(body["require_dry_run_confirmation"])
                    if "allowed_providers" in body and isinstance(body["allowed_providers"], list):
                        cur.allowed_providers = [str(x) for x in body["allowed_providers"]]
                    saved = save_policy(cur, cfg_dir, from_cli=False)
                    self._send_json(200, saved.to_dict())
                    return

                if path == "/api/v1/hosting":
                    act = str(body.get("action") or "status").lower()
                    if act == "enable_intranet":
                        self._send_json(200, enable_intranet(cfg_dir, port=port))
                    elif act == "disable_intranet":
                        self._send_json(200, disable_intranet(cfg_dir, port=port))
                    elif act == "rotate_token":
                        self._send_json(200, rotate_token(cfg_dir, port=port))
                    else:
                        self._send_json(200, get_hosting_status(cfg_dir, port=port))
                    return

                if path == "/api/v1/app/install":
                    self._send_json(200, mark_app_install_state(installed=True, dismissed=False, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/dismiss-install":
                    self._send_json(200, mark_app_install_state(dismissed=True, state_dir=cfg_dir))
                    return

                if path == "/api/v1/app/open":
                    self._send_json(200, open_dashboard_window(port=port))
                    return

                self._send_json(404, {"error": f"Unknown endpoint: {path}"})
            except (PolicyLockedError, PolicyViolationError) as exc:
                self._send_json(403, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})

    def _get_lan_state(handler: Any) -> dict[str, Any]:
        hcfg = load_hosting_config(cfg_dir)
        actual_p = port
        try:
            actual_p = int(handler.server.server_address[1])
        except Exception:
            pass
        return {
            "intranet_enabled": hcfg.get("mode") == "intranet",
            "require_auth": bool(hcfg.get("require_auth", True)),
            "bearer_token": str(hcfg.get("bearer_token") or ""),
            "port": actual_p,
        }

    return wrap_handler_with_lan_share(
        EmailDashboardHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def serve_dashboard(
    *,
    port: int = DEFAULT_PORT,
    state_dir: Path | None = None,
    vault_path: Path | None = None,
    blocking: bool = True,
) -> tuple[Any, int]:
    cfg_dir = state_dir or get_default_config_dir()
    vault = EmailVault(db_path=vault_path, config_dir=cfg_dir)
    hcfg = load_hosting_config(cfg_dir)
    bind_host = "0.0.0.0" if hcfg.get("mode") == "intranet" else "127.0.0.1"
    handler_cls = create_dashboard_handler(vault=vault, state_dir=cfg_dir, port=port)
    httpd, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer, bind_host, int(port), handler_cls
    )
    if port != 0:
        register_with_server_manager(
            port=actual_port,
            expected_exposure="intranet" if hcfg.get("mode") == "intranet" else "local_only",
        )
    if blocking:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
    else:
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
    return httpd, actual_port
