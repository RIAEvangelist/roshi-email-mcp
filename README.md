<!-- mcp-name: io.github.RIAEvangelist/roshi-email-mcp -->

<p align="center">
  <a href="site/index.html">
    <img src="assets/roshi-email-mcp-header.png" alt="Roshi's Email MCP — Universal Non-Gmail IMAP/SMTP, Proton Bridge, Microsoft 365 Graph & Archive Vault" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's Email MCP</h1>

<p align="center">
  <strong>100% Local-First Universal Non-Gmail Email MCP — IMAP/SMTP, Proton Mail Bridge, Microsoft 365 Graph &amp; Offline .eml/.mbox Archive Vault</strong><br/>
  DPAPI-Encrypted Secrets · Folders, Threads &amp; Attachments · Watch Rules · SHA-256 SQLite FTS5 Vault · Dry-Run-Safe Studio
</p>

<p align="center">
  <a href="site/index.html"><strong>Docs Source</strong></a> ·
  <a href="site/providers.html">Providers &amp; Modes</a> ·
  <a href="site/tools.html">MCP Tools &amp; CLI</a> ·
  <a href="site/security.html">Privacy &amp; Safety</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> ·
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> ·
  <a href="https://github.com/RIAEvangelist/roshi-email-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20OpenClaw%20%7C%20VS%20Code-0e192c?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-34d399?style=flat-square" alt="Windows | macOS | Linux" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-email-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-email-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.RIAEvangelist/roshi-email-mcp">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-email-mcp">Glama Directory</a>
</p>

<p align="center">
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-email-mcp">
    <img width="380" height="200" src="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-email-mcp/badge" alt="Roshi's Email MCP on Glama" />
  </a>
</p>

> **100% Local-First Notice:** `roshi-email-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All encrypted IMAP/SMTP credentials, OAuth tokens, SQLite FTS5 vaults, extracted attachments, watch rules, and SHA-256 export bundles stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\email\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/email/` on macOS, `~/.local/share/TWiN/Roshi-MCP/email/` on Linux). Optional Intranet (LAN) Studio access is strictly opt-in with Bearer authentication and offline QR pairing.

---

## Universal Non-Gmail Mailbox Coverage

| Provider / Source | Live Sync & Folders | Outbound Send & Thread Replies | Offline Archive & Vault |
|---|---|---|---|
| **Proton Mail Bridge** | Localhost IMAP (`127.0.0.1:1143`) STARTTLS + self-signed cert support | Dry-run-gated local SMTP (`127.0.0.1:1025`) | SHA-256 FTS5 vault + attachments |
| **IMAP / SMTP (iCloud, Fastmail, Zoho, Custom)** | SSL (`993`) & STARTTLS (`143`), UID sync, non-destructive deletion tracking | Dry-run-gated SSL/STARTTLS SMTP + `In-Reply-To` / `References` | Full RFC 2822 headers + SHA-256 digests |
| **Microsoft 365 / Outlook Graph API** | `/me/mailFolders`, `/me/messages`, inline & file attachments | Dry-run-gated `/me/sendMail` & flag/move state | Thread & folder sync into local FTS5 |
| **Offline Archives (`.eml`, `.mbox`, `.zip`, `.pst`-extracted)** | Automatic folder tree inference & deduplication | — | Streaming `.mbox`, `.eml` & `readpst`/`pffexport` ingest |

---

## Key Capabilities

- **First-Class Multi-AI & Open-Source Support**: Built for **Hermes, OpenClaw, goose, Cline, Continue, Ollama/local agents, VS Code / GitHub Copilot, Antigravity, Claude Code, and Codex** via standard MCP (`stdio` + Streamable HTTP), standalone `roshi-email-cli`, and a local REST API (`https://roshi.mail.local/`).
- **DPAPI / Authenticated Encrypted Credential Vault**: App passwords, Bridge passwords, and Microsoft Graph tokens are encrypted at rest via Windows DPAPI (or `0600` PBKDF2-HMAC-SHA256 on macOS/Linux) and scrubbed from all logs and responses.
- **Smart App Control / Avast Safe Process Identity**: Runs strictly via authentic signed Python runtimes with zero runtime PE `.exe` patching.
- **Dry-Run-Gated Sends & CLI-Locked Privacy Policy**: Every outbound email, reply, flag update, or folder move defaults to `dry_run=True` preview and requires explicit `dry_run=False, confirm=True`. Lock ignore lists, redaction rules, or strict `read_only_mode` from the CLI (`roshi-email-cli policy lock`).
- **Roshi's Email Studio Dashboard (`https://roshi.mail.local/`)**: Resizable/collapsible side rails, Theater (`T`) and Fullscreen (`F`) modes, Zen Mokugyo loader, offline QR Intranet sharing, and native chromeless desktop app launch (`open_dashboard`).

---

## Quick Start

### 1. Install via `pip` or Zero-Touch `bootstrap_mcp.py`

```bash
git clone https://github.com/RIAEvangelist/roshi-email-mcp.git
cd roshi-email-mcp
pip install -e .
```

### 2. Connect to Any AI Host (Hermes, Antigravity, Claude Code, Codex, VS Code, OpenClaw)

```json
{
  "mcpServers": {
    "roshi-email-mcp": {
      "command": "python",
      "args": ["/path/to/roshi-email-mcp/bootstrap_mcp.py"]
    }
  }
}
```

### 3. Standalone CLI & Studio Dashboard

```bash
roshi-email-cli doctor
roshi-email-cli import ~/MailExports/archive.mbox
roshi-email-cli search "quarterly invoice"
roshi-email-cli hosting open-dashboard
roshi-email-cli policy lock
```

---

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

Both the documentation site ([`site/i18n.js`](site/i18n.js)) and the local Email Studio & Intranet sign-in experience ([`email_mcp/dashboard.py`](email_mcp/dashboard.py), [`email_mcp/hosting.py`](email_mcp/hosting.py), [`email_mcp/lan_share.py`](email_mcp/lan_share.py)) support standards-based accessibility and browser locale detection:

- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/live status regions, responsive mobile navigation, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `fr`, `de`, `ja`, `ko`, `zh`, `ar` (RTL `dir="rtl"`), `pt`, and `hi`.

---

## The Wizard Nexus & Roshi Ecosystem

**Roshi's Email MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first AI & litigation communication archive ecosystem:

- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) · **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) · **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) · **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.email.local/` Studio)

---

## License

MIT © [RIAEvangelist (Roshi)](https://github.com/RIAEvangelist) — see [LICENSE](LICENSE). Commercial storefront & ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
