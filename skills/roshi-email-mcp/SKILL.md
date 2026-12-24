---
name: roshi-email-mcp
description: >-
  100% local universal non-Gmail email MCP covering IMAP/SMTP (SSL, STARTTLS, app passwords,
  Proton Mail Bridge localhost support), Microsoft 365 / Outlook Graph API, and offline
  .eml/.mbox/.pst-extracted archive importer with folders, threads, attachments, watch rules,
  SHA-256 SQLite FTS5 vault, CLI-lockable privacy policy, and dry-run-safe Studio dashboard
  (`https://roshi.mail.local/`). Use when connecting non-Gmail mailboxes, syncing or searching
  emails/attachments, importing email archives, or staging dry-run email sends/replies.
---

# Roshi's Email MCP

Roshi's Email MCP connects **Hermes, OpenClaw, Antigravity, Claude Code, Codex, VS Code / Copilot, and standalone CLI scripts** to non-Gmail email accounts and local archives while keeping 100% of credentials, attachments, and SHA-256 archives on hardware you control.

## Supported Protocols & Sources
- **IMAP / SMTP** (`imap_smtp`, `outlook`, `icloud`, `fastmail`, `zoho`, `custom_imap`) — SSL/TLS, STARTTLS, app passwords, and XOAUTH2.
- **Proton Mail Bridge** (`proton_bridge`) — Localhost `127.0.0.1:1143` (IMAP) and `127.0.0.1:1025` (SMTP) with localhost self-signed TLS support.
- **Microsoft 365 / Outlook Graph API** (`microsoft_graph`) — `/me/mailFolders`, `/me/messages`, attachment downloads, and `/me/sendMail`.
- **Offline Archive Importer** (`local_archive`) — `.eml`, `.mbox`, `.zip`, and `.pst`-extracted directories (`readpst` / `pffexport`).

## Core Workflows
1. **Health & Diagnostics**: Call `email_doctor()` to inspect vault counts, hosting status, privacy policy, and Roshi ecosystem status.
2. **Configure Account (DPAPI/PBKDF2 Encrypted)**:
   - IMAP / Proton Bridge: `configure_imap_smtp_account(account_id=..., provider="proton_bridge"|"imap_smtp"|..., email_address=..., password=...)`
   - Microsoft 365 Graph: `configure_microsoft_graph_account(account_id=..., access_token=..., email_address=...)`
   - Verify connectivity & folders: `verify_email_account(account_id=...)`
3. **Sync & Import**: Call `sync_mailbox(account_id=..., folder="INBOX")` for live updates or `import_email_archive_tool(source_path=...)` for `.eml`/`.mbox`/`.zip`/`.pst`-extracted archives.
4. **Search, Threads & Export**: Call `search_email_vault(query=...)`, `list_threads(...)`, `get_thread_messages(...)`, `list_attachments(...)`, or `export_email_archive(...)` for a SHA-256 verified JSON/CSV/Markdown bundle.
5. **Dry-Run-Gated Sending & Flagging**: Always call `send_email`, `reply_to_email`, or `manage_message_state` with `dry_run=True` first to stage a preview, confirm exact recipients/subject/body/attachments with the user, and only then pass `dry_run=False, confirm=True`.
6. **Studio Dashboard**: Call `open_dashboard()` to launch `https://roshi.mail.local/` in a chromeless desktop app window (with resizable/collapsible rails, Theater & Fullscreen modes, and opt-in Intranet QR sharing via `manage_hosting`).
