# Roshi's Email MCP

100% local-first universal non-Gmail email MCP server, CLI, and Studio dashboard (`https://roshi.mail.local/`).

- **IMAP / SMTP**: SSL, STARTTLS, app passwords, custom domains, and localhost Proton Bridge support.
- **Microsoft 365 / Outlook**: Microsoft Graph API v1.0 mailbox, folder, attachment, and mail-send integration.
- **Offline Archive Importer**: `.eml`, `.mbox`, and `.pst`-extracted directories/ZIPs into a non-destructive SHA-256 SQLite FTS5 vault.
- **Security & Privacy**: DPAPI/PBKDF2 encrypted local secrets, CLI-lockable privacy policy, and dry-run-gated outbound mutations.

> Initial repository baseline. Active v0.1.0 development is tracked on `dev/initial-v0-1-0` and `qa` pending Peer QA.
