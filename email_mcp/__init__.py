"""Roshi's Email MCP — 100% Local-First Universal Non-Gmail Email Integration.

Supports:
  - Standard IMAP / SMTP (SSL, STARTTLS, app passwords, custom domains)
  - Proton Mail Bridge (`127.0.0.1:1143` IMAP / `127.0.0.1:1025` SMTP)
  - Microsoft 365 / Outlook via Microsoft Graph API v1.0
  - Offline `.eml`, `.mbox`, and `.pst`-extracted directory/ZIP archives
"""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-email-mcp"
SERVICE_NAME = "Roshi's Email MCP"
CANONICAL_HOSTNAME = "roshi.mail.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8826
DEFAULT_MCP_HTTP_PORT = 8926

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "imap_smtp",
    "proton_bridge",
    "microsoft_graph",
    "outlook",
    "icloud",
    "fastmail",
    "zoho",
    "custom_imap",
    "local_archive",
)

PROVIDER_META: dict[str, dict[str, object]] = {
    "imap_smtp": {
        "label": "IMAP / SMTP",
        "imap_host": "",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "",
        "smtp_port": 465,
        "smtp_security": "ssl",
        "accent": "#38bdf8",
    },
    "proton_bridge": {
        "label": "Proton Mail Bridge",
        "imap_host": "127.0.0.1",
        "imap_port": 1143,
        "imap_security": "starttls",
        "smtp_host": "127.0.0.1",
        "smtp_port": 1025,
        "smtp_security": "starttls",
        "accent": "#8b5cf6",
    },
    "microsoft_graph": {
        "label": "Microsoft 365 Graph",
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.office365.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "accent": "#0078d4",
    },
    "outlook": {
        "label": "Outlook / Hotmail",
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp-mail.outlook.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "accent": "#0ea5e9",
    },
    "icloud": {
        "label": "iCloud Mail",
        "imap_host": "imap.mail.me.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.mail.me.com",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "accent": "#60a5fa",
    },
    "fastmail": {
        "label": "Fastmail",
        "imap_host": "imap.fastmail.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.fastmail.com",
        "smtp_port": 465,
        "smtp_security": "ssl",
        "accent": "#f59e0b",
    },
    "zoho": {
        "label": "Zoho Mail",
        "imap_host": "imap.zoho.com",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "smtp.zoho.com",
        "smtp_port": 465,
        "smtp_security": "ssl",
        "accent": "#34d399",
    },
    "custom_imap": {
        "label": "Custom Domain IMAP",
        "imap_host": "",
        "imap_port": 993,
        "imap_security": "ssl",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_security": "starttls",
        "accent": "#d4a853",
    },
    "local_archive": {
        "label": "Offline Archive (.eml/.mbox)",
        "imap_host": "",
        "imap_port": 0,
        "imap_security": "none",
        "smtp_host": "",
        "smtp_port": 0,
        "smtp_security": "none",
        "accent": "#94a3b8",
    },
}
