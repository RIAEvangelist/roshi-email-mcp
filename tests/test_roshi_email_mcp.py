"""Comprehensive pytest suite for Roshi's Email MCP (100% synthetic test fixtures, zero PII)."""

from __future__ import annotations

import base64
import imaplib
import json
import mailbox
import smtplib
import urllib.request
import zipfile
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
import pytest

from email_mcp import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, cli, config, crypto, dashboard, hosting, imap_smtp, importers, lan_share, policy, process_identity, server
from email_mcp.graph_api import MicrosoftGraphMailClient, store_microsoft_graph_credentials
from email_mcp.vault import EmailVault


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    roshi_home = tmp_path / "twin_roshi_home"
    monkeypatch.setenv("TWIN_ROSHI_HOME", str(roshi_home))
    monkeypatch.delenv("ROSHI_EMAIL_HOME", raising=False)
    monkeypatch.delenv("ROSHI_EMAIL_DAEMON_TOKEN", raising=False)
    return roshi_home


def _make_sample_eml(
    *,
    subject: str = "Quarterly Report",
    sender: str = "Alice Example <alice@example.com>",
    to: str = "bob@example.org",
    body: str = "Hello Bob, attached is the Q1 summary.",
    message_id: str = "<msg-1@example.com>",
    in_reply_to: str = "",
    attachment_name: str = "report.txt",
    attachment_bytes: bytes = b"Q1 numbers: 42",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = "Wed, 24 Dec 2026 09:00:00 +0000"
    msg["Message-ID"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
        msg["References"] = in_reply_to
    msg.set_content(body)
    if attachment_name:
        msg.add_attachment(attachment_bytes, maintype="text", subtype="plain", filename=attachment_name)
    return msg.as_bytes()


def test_storage_paths_and_constants(isolated_env: Path) -> None:
    assert SERVICE_ID == "roshi-email-mcp"
    assert CANONICAL_HOSTNAME == "roshi.mail.local"
    assert CANONICAL_URL == "https://roshi.mail.local"
    assert DEFAULT_DASHBOARD_PORT == 8826
    assert config.get_service_root() == (isolated_env / "email").resolve()
    assert config.get_default_config_dir() == (isolated_env / "email" / "state").resolve()
    assert config.get_default_vault_dir() == (isolated_env / "email" / "vault").resolve()
    assert config.mask_secret("supersecret12345") == "supe...2345"
    assert config.mask_secret("short") == "sh...****"


def test_process_identity_smart_app_control_safe(tmp_path: Path) -> None:
    import ast

    assert process_identity.PE_PATCHING_DISABLED is True
    assert process_identity.SMART_APP_CONTROL_SAFE is True
    src = Path(process_identity.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    names_and_attrs = {
        *(n.id for n in ast.walk(tree) if isinstance(n, ast.Name)),
        *(n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)),
        *(n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)),
    }
    for forbidden in ("BeginUpdateResourceW", "UpdateResourceW", "EndUpdateResourceW", "stamp_windows_exe_identity"):
        assert forbidden not in names_and_attrs

    venv_dir = tmp_path / "fake_venv"
    scripts_dir = venv_dir / "Scripts"
    scripts_dir.mkdir(parents=True)
    fake_py = scripts_dir / "python.exe"
    fake_py.write_bytes(b"placeholder")
    exe_path, _env = process_identity.ensure_branded_launcher(
        plugin_id=SERVICE_ID,
        display_name="Roshi's Email MCP",
        venv_dir=venv_dir,
    )
    assert not (scripts_dir / f"{SERVICE_ID}.exe").exists()
    assert exe_path.name in ("python.exe", "python", SERVICE_ID)
    res = process_identity.apply_current_process_identity(SERVICE_ID, "Roshi's Email MCP")
    assert res["smart_app_control_safe"] is True
    assert res["pe_patching_disabled"] is True


def test_crypto_roundtrip_and_tamper_detection(isolated_env: Path) -> None:
    cfg = config.get_default_config_dir()
    payload = {"email": "user@example.com", "password": "app_password_example_123"}
    enc_path = crypto.safe_account_token_path("imap:user", cfg)
    crypto.write_encrypted_json(enc_path, payload, config_dir=cfg)
    raw_text = enc_path.read_text(encoding="utf-8")
    assert "app_password_example_123" not in raw_text
    assert crypto.read_encrypted_json(enc_path, config_dir=cfg) == payload

    # Verify HMAC-stream tamper check explicitly
    master = crypto._load_or_create_master_key(cfg)
    env = crypto._hmac_stream_encrypt(b'{"k":"v"}', master)
    assert json.loads(crypto._hmac_stream_decrypt(env, master)) == {"k": "v"}
    env_bad = dict(env)
    env_bad["ct"] = base64.b64encode(b"tampered!").decode("ascii")
    with pytest.raises(crypto.SecretCryptoError):
        crypto._hmac_stream_decrypt(env_bad, master)


def test_policy_lock_ignore_and_redaction(isolated_env: Path) -> None:
    cfg = config.get_default_config_dir()
    pol = policy.EmailPolicy(
        locked=False,
        read_only_mode=False,
        ignored_senders=["blocked@example.net"],
        ignored_domains=["spamdomain.test"],
        ignored_folders=["Junk"],
        ignored_keywords=["classified_keyword"],
    )
    saved = policy.save_policy(pol, cfg, from_cli=True)
    assert saved.redact_text("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def") == "Bearer [REDACTED-TOKEN]"
    assert saved.redact_text("Your verification code is 948271") == "Your [REDACTED-2FA-CODE]"
    assert saved.redact_text("SSN 123-45-6789") == "SSN [REDACTED-SSN]"

    with pytest.raises(policy.PolicyViolationError):
        saved.assert_allowed(sender="blocked@example.net")
    with pytest.raises(policy.PolicyViolationError):
        saved.assert_allowed(sender="anyone@spamdomain.test")
    with pytest.raises(policy.PolicyViolationError):
        saved.assert_allowed(folder="Junk")
    with pytest.raises(policy.PolicyViolationError):
        saved.assert_allowed(text="contains classified_keyword inside")
    with pytest.raises(policy.PolicyViolationError):
        saved.assert_mutation_allowed("send_email", dry_run=False, confirm=False)

    # Lock via CLI -> agent update must fail
    locked = policy.load_policy(cfg)
    locked.locked = True
    locked.read_only_mode = True
    policy.save_policy(locked, cfg, from_cli=True)
    with pytest.raises(policy.PolicyLockedError):
        policy.save_policy(policy.EmailPolicy(locked=False, read_only_mode=False), cfg, from_cli=False)
    with pytest.raises(policy.PolicyViolationError):
        policy.load_policy(cfg).assert_mutation_allowed("send_email", dry_run=False, confirm=True)

    # Unlock via CLI
    unlocked = policy.load_policy(cfg)
    unlocked.locked = False
    policy.save_policy(unlocked, cfg, from_cli=True)
    assert policy.load_policy(cfg).locked is False


def test_vault_threading_fts5_deletion_and_export(isolated_env: Path) -> None:
    cfg = config.get_default_config_dir()
    vault = EmailVault(config_dir=cfg)
    vault.upsert_account(provider="imap_smtp", account_id="imap:test", email_address="me@example.com")
    vault.add_watch_rule(name="Invoice Watch", keyword="invoice", domain_filter="vendor.test")

    m1 = vault.upsert_message(
        account_id="imap:test",
        provider="imap_smtp",
        folder_name="INBOX",
        rfc_message_id="<root@vendor.test>",
        uid="101",
        subject="Invoice #1001",
        sender_name="Billing",
        sender_email="billing@vendor.test",
        to_addrs=["me@example.com"],
        body_text="Please review attached invoice #1001. Verification code is 123456.",
        attachment_blobs=[{"filename": "inv1001.pdf", "content_type": "application/pdf", "data": b"%PDF-1.4 sample"}],
        received_at="2026-12-24T08:00:00+00:00",
    )
    m2 = vault.upsert_message(
        account_id="imap:test",
        provider="imap_smtp",
        folder_name="INBOX",
        rfc_message_id="<reply@vendor.test>",
        in_reply_to="<root@vendor.test>",
        references=["<root@vendor.test>"],
        uid="102",
        subject="Re: Invoice #1001",
        sender_name="Billing",
        sender_email="billing@vendor.test",
        to_addrs=["me@example.com"],
        body_text="Updated invoice PDF attached.",
        received_at="2026-12-24T08:30:00+00:00",
    )
    assert m1["thread_id"] == m2["thread_id"]

    rules = vault.list_watch_rules()
    assert rules[0]["hits_count"] == 2

    hits = vault.search("invoice")
    assert len(hits) == 2
    assert "[REDACTED-2FA-CODE]" in hits[0]["snippet"] or "[REDACTED-2FA-CODE]" in hits[1]["snippet"]

    # Non-destructive remote deletion preservation
    marked = vault.mark_remote_deletions(account_id="imap:test", folder_name="INBOX", seen_uids={"102"})
    assert marked == 1
    preserved = vault.get_message(m1["message_id"])
    assert preserved is not None
    assert preserved["deleted_remotely_at"] != ""
    assert "invoice #1001" in preserved["original_body_text"]

    # Export bundle with SHA-256 verification
    bundle = vault.export_archive_bundle(account_id="imap:test", label="unit-test")
    assert bundle["status"] == "exported"
    assert Path(bundle["manifest_path"]).is_file()
    assert len(bundle["files"]) == 3
    assert len(bundle["manifest_sha256"]) == 64


def test_offline_importers_eml_mbox_zip_and_pst_guard(isolated_env: Path, tmp_path: Path) -> None:
    cfg = config.get_default_config_dir()
    vault = EmailVault(config_dir=cfg)

    # 1. Directory with folder structure (simulating readpst / pffexport output)
    pst_dir = tmp_path / "pst_extracted"
    (pst_dir / "Finance").mkdir(parents=True)
    (pst_dir / "Finance" / "001.eml").write_bytes(_make_sample_eml(subject="Budget Plan", message_id="<eml1@example.com>"))

    # 2. Mbox file
    mbox_path = pst_dir / "Archive.mbox"
    mb = mailbox.mbox(str(mbox_path))
    mb.add(_make_sample_eml(subject="Mbox Hello", body="Mbox searchable body alpha", message_id="<mb1@example.com>"))
    mb.add(_make_sample_eml(subject="Mbox Second", body="Mbox searchable body beta", message_id="<mb2@example.com>"))
    mb.flush()
    mb.close()

    res = importers.import_email_archive(vault, pst_dir, account_id="local_archive:pst")
    assert res["status"] == "imported"
    assert res["totals"]["eml_files"] == 1
    assert res["totals"]["mbox_messages"] == 2
    assert "Finance" in res["totals"]["folders"]
    assert len(vault.search("alpha")) == 1

    # 3. ZIP archive import
    zip_path = tmp_path / "emails.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("Legal/doc.eml", _make_sample_eml(subject="ZIP Notice", body="Zip archive gamma", message_id="<zip1@example.com>"))
    zres = importers.import_email_archive(vault, zip_path)
    assert zres["totals"]["eml_files"] == 1
    assert len(vault.search("gamma")) == 1

    # 4. Raw binary .pst detection
    raw_pst = tmp_path / "outlook.pst"
    raw_pst.write_bytes(b"!BDN\x00\x00\x00\x00binary_pst_stub")
    pres = importers.import_email_archive(vault, raw_pst)
    assert pres["status"] == "pst_extraction_required"
    assert "readpst" in pres["message"]


def test_imap_smtp_and_proton_bridge_mocked(isolated_env: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = config.get_default_config_dir()
    vault = EmailVault(config_dir=cfg)

    stored = imap_smtp.store_imap_smtp_credentials(
        account_id="proton_bridge:me",
        provider="proton_bridge",
        email_address="me@proton.me",
        password="bridge_password_xyz",
        vault=vault,
        config_dir=cfg,
    )
    assert stored["account"]["imap_host"] == "127.0.0.1"
    assert stored["account"]["imap_port"] == 1143
    assert stored["account"]["smtp_port"] == 1025
    assert stored["account"]["metadata"]["allow_localhost_self_signed"] is True

    raw_eml = _make_sample_eml(subject="Proton Welcome", body="Encrypted locally via Bridge", message_id="<pb1@proton.me>")
    sent_messages: list[Any] = []
    imap_commands: list[tuple[str, Any]] = []

    class FakeIMAP:
        def __init__(self, host: str, port: int, **_kw: Any) -> None:
            self.host = host
            self.port = port

        def starttls(self, ssl_context: Any = None) -> tuple[str, list[bytes]]:
            return ("OK", [b"TLS"])

        def login(self, user: str, pwd: str) -> tuple[str, list[bytes]]:
            assert user == "me@proton.me"
            assert pwd == "bridge_password_xyz"
            return ("OK", [b"Logged in"])

        def list(self) -> tuple[str, list[bytes]]:
            return ("OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\Sent) "/" "Sent"'])

        def select(self, mailbox_name: str, readonly: bool = False) -> tuple[str, list[bytes]]:
            imap_commands.append(("select", (mailbox_name, readonly)))
            return ("OK", [b"1"])

        def uid(self, cmd: str, *args: Any) -> tuple[str, list[Any]]:
            imap_commands.append(("uid_" + cmd, args))
            if cmd == "search":
                return ("OK", [b"55"])
            if cmd == "fetch":
                return ("OK", [(b"55 (FLAGS (\\Seen) RFC822 {100}", raw_eml), b")"])
            return ("OK", [b"ok"])

        def expunge(self) -> tuple[str, list[bytes]]:
            return ("OK", [])

        def logout(self) -> tuple[str, list[bytes]]:
            return ("BYE", [])

    class FakeSMTP:
        def __init__(self, host: str, port: int, timeout: int = 20) -> None:
            self.host = host
            self.port = port

        def ehlo(self) -> tuple[int, bytes]:
            return (250, b"ok")

        def starttls(self, context: Any = None) -> tuple[int, bytes]:
            return (220, b"Ready")

        def login(self, user: str, pwd: str) -> tuple[int, bytes]:
            return (235, b"Auth ok")

        def noop(self) -> tuple[int, bytes]:
            return (250, b"ok")

        def send_message(self, msg: EmailMessage, from_addr: str = "", to_addrs: list[str] | None = None) -> dict[str, Any]:
            sent_messages.append((msg, from_addr, to_addrs))
            return {}

        def quit(self) -> tuple[int, bytes]:
            return (221, b"Bye")

    monkeypatch.setattr(imaplib, "IMAP4", FakeIMAP)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    client = imap_smtp.ImapSmtpClient(vault=vault, config_dir=cfg)
    ver = client.verify_account("proton_bridge:me")
    assert ver["imap_ok"] is True
    assert ver["smtp_ok"] is True
    assert ver["folders_discovered"] == 2

    flds = client.list_folders("proton_bridge:me")
    assert [f["role"] for f in flds] == ["inbox", "sent"]

    sync_res = client.sync_folder("proton_bridge:me", folder="INBOX", limit=10)
    assert sync_res["synced_messages"] == 1
    assert len(vault.search("Bridge")) == 1

    # Dry-run send must NOT call SMTP
    att_file = tmp_path / "note.txt"
    att_file.write_text("hello attachment", encoding="utf-8")
    prev = client.send_email(
        account_id="proton_bridge:me",
        to_addrs=["friend@example.com"],
        subject="Hello",
        body_text="Testing dry-run first",
        attachment_paths=[str(att_file)],
    )
    assert prev["status"] == "dry_run_preview"
    assert len(sent_messages) == 0

    # Confirmed send DOES call SMTP
    sent = client.send_email(
        account_id="proton_bridge:me",
        to_addrs=["friend@example.com"],
        subject="Hello",
        body_text="Testing live send",
        attachment_paths=[str(att_file)],
        dry_run=False,
        confirm=True,
    )
    assert sent["status"] == "sent"
    assert len(sent_messages) == 1

    # Flag/move dry-run vs confirmed
    msg_id = vault.list_threads(account_id="proton_bridge:me")[0]["thread_id"]
    m_row = vault.get_thread_messages(msg_id)[0]
    m_prev = client.manage_message_flags(account_id="proton_bridge:me", message_id=m_row["message_id"], action="star")
    assert m_prev["status"] == "dry_run_preview"
    m_live = client.manage_message_flags(
        account_id="proton_bridge:me",
        message_id=m_row["message_id"],
        action="move",
        target_folder="Archive",
        dry_run=False,
        confirm=True,
    )
    assert m_live["status"] == "updated"
    assert m_live["message"]["folder_name"] == "Archive"


def test_microsoft_graph_client_mocked(isolated_env: Path) -> None:
    cfg = config.get_default_config_dir()
    vault = EmailVault(config_dir=cfg)
    store_microsoft_graph_credentials(
        account_id="m365:work",
        access_token="eyJ_synthetic_m365_token_1234567890",
        email_address="alex@contoso.example",
        vault=vault,
        config_dir=cfg,
    )

    sent_payloads: list[dict[str, Any]] = []
    patched: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/me"):
            return httpx.Response(200, json={"displayName": "Alex Example", "mail": "alex@contoso.example"})
        if path.endswith("/me/mailFolders"):
            return httpx.Response(
                200,
                json={"value": [{"id": "fld_inbox", "displayName": "Inbox", "totalItemCount": 1, "unreadItemCount": 1}]},
            )
        if "/messages" in path and path.endswith("/attachments"):
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "name": "agenda.txt",
                            "contentType": "text/plain",
                            "contentBytes": base64.b64encode(b"Agenda item 1").decode("ascii"),
                        }
                    ]
                },
            )
        if path.endswith("/messages") and request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "graph_msg_1",
                            "conversationId": "conv_1",
                            "internetMessageId": "<g1@contoso.example>",
                            "subject": "Sprint Sync",
                            "from": {"emailAddress": {"name": "Sam", "address": "sam@contoso.example"}},
                            "toRecipients": [{"emailAddress": {"address": "alex@contoso.example"}}],
                            "body": {"contentType": "text", "content": "See attached agenda for Sprint 29."},
                            "isRead": False,
                            "hasAttachments": True,
                            "receivedDateTime": "2026-12-24T08:15:00Z",
                        }
                    ]
                },
            )
        if path.endswith("/me/sendMail") and request.method == "POST":
            sent_payloads.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(202)
        if "/me/messages/" in path and request.method == "PATCH":
            patched.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(200, json={})
        return httpx.Response(404)

    cli_g = MicrosoftGraphMailClient(vault=vault, config_dir=cfg, transport=httpx.MockTransport(handler))
    v = cli_g.verify_account("m365:work")
    assert v["folders_discovered"] == 1

    s = cli_g.sync_messages("m365:work", folder="Inbox")
    assert s["synced_messages"] == 1
    assert len(vault.list_attachments(account_id="m365:work")) == 1

    prev = cli_g.send_email(
        account_id="m365:work",
        to_addrs=["sam@contoso.example"],
        subject="Re: Sprint Sync",
        body_text="Looks good",
    )
    assert prev["status"] == "dry_run_preview"
    assert len(sent_payloads) == 0

    sent = cli_g.send_email(
        account_id="m365:work",
        to_addrs=["sam@contoso.example"],
        cc_addrs=["cc@contoso.example"],
        bcc_addrs=["bcc@contoso.example"],
        subject="Re: Sprint Sync",
        body_text="Looks good",
        dry_run=False,
        confirm=True,
    )
    assert sent["status"] == "sent"
    assert len(sent_payloads) == 1
    assert sent_payloads[0]["message"]["ccRecipients"] == [{"emailAddress": {"address": "cc@contoso.example"}}]
    assert sent_payloads[0]["message"]["bccRecipients"] == [{"emailAddress": {"address": "bcc@contoso.example"}}]

    # Server MCP tool forwards bcc_addrs to Microsoft Graph and enforces ignore policy on BCC recipients
    server._VAULT = vault
    server._GRAPH = cli_g
    preview_res = json.loads(
        server.send_email(
            account_id="m365:work",
            to_addrs=["sam@contoso.example"],
            bcc_addrs=["hidden-qa@contoso.example"],
            subject="BCC Preview",
            body_text="Checking BCC draft wiring",
            dry_run=True,
        )
    )
    assert preview_res["status"] == "dry_run_preview"
    assert preview_res["draft"]["bcc"] == ["hidden-qa@contoso.example"]

    live_res = json.loads(
        server.send_email(
            account_id="m365:work",
            to_addrs=["sam@contoso.example"],
            bcc_addrs=["hidden-qa@contoso.example"],
            subject="BCC Live",
            body_text="Checking BCC live wiring",
            dry_run=False,
            confirm=True,
        )
    )
    assert live_res["status"] == "sent"
    assert len(sent_payloads) == 2
    assert sent_payloads[1]["message"]["bccRecipients"] == [{"emailAddress": {"address": "hidden-qa@contoso.example"}}]

    # Privacy ignore policy must block ignored BCC recipients/domains before staging or sending
    pol = policy.EmailPolicy(ignored_senders=["blocked-bcc@example.net"], ignored_domains=["blocked-bcc-domain.test"])
    policy.save_policy(pol, cfg, from_cli=True)
    with pytest.raises(policy.PolicyViolationError):
        cli_g.send_email(
            account_id="m365:work",
            to_addrs=["sam@contoso.example"],
            bcc_addrs=["blocked-bcc@example.net"],
            subject="Should Block",
            body_text="Blocked by sender rule",
            dry_run=True,
        )
    with pytest.raises(policy.PolicyViolationError):
        server.send_email(
            account_id="m365:work",
            to_addrs=["sam@contoso.example"],
            bcc_addrs=["anyone@blocked-bcc-domain.test"],
            subject="Should Block Domain",
            body_text="Blocked by domain rule",
            dry_run=False,
            confirm=True,
        )
    assert len(sent_payloads) == 2
    policy.save_policy(policy.EmailPolicy(), cfg, from_cli=True)

    msg_id = vault.search("Sprint 29")[0]["item_id"]
    upd = cli_g.manage_message_state(
        account_id="m365:work",
        message_id=msg_id,
        action="mark_read",
        dry_run=False,
        confirm=True,
    )
    assert upd["status"] == "updated"
    assert patched == [{"isRead": True}]


def test_hosting_lan_share_and_dashboard_http(isolated_env: Path) -> None:
    cfg = config.get_default_config_dir()
    st0 = hosting.get_hosting_status(cfg)
    assert st0["mode"] == "local_only"
    assert st0["canonical_url"] == "https://roshi.mail.local/"
    assert st0["port"] == 8826

    ok_lan_off, _ = hosting.authorize_request("192.168.1.45", {}, cfg)
    assert not ok_lan_off

    st1 = hosting.enable_intranet(cfg)
    assert st1["mode"] == "intranet"
    assert st1["token_configured"] is True
    raw_tok = hosting.load_hosting_config(cfg)["bearer_token"]
    assert raw_tok.startswith("rsh_")
    assert raw_tok not in json.dumps(st1)

    ok_lan_good, why = hosting.authorize_request("192.168.1.45", {"Authorization": f"Bearer {raw_tok}"}, cfg)
    assert ok_lan_good and why == "bearer"

    # Spin up live dashboard server on ephemeral port
    httpd, port = dashboard.serve_dashboard(port=0, state_dir=cfg, blocking=False)
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(f"{base}/api/v1/health", timeout=3) as r:
            health = json.loads(r.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["service"] == SERVICE_ID

        with urllib.request.urlopen(f"{base}/", timeout=3) as r:
            html_body = r.read().decode("utf-8")
        assert "Roshi's Email Studio" in html_body
        assert "mokugyo.png" in html_body
        assert "toggleTheater" in html_body

        with urllib.request.urlopen(f"{base}/manifest.webmanifest", timeout=3) as r:
            manifest = json.loads(r.read().decode("utf-8"))
        assert manifest["short_name"] == "Roshi Mail"

        with urllib.request.urlopen(f"{base}/api/v1/hosting/share", timeout=3) as r:
            share = json.loads(r.read().decode("utf-8"))
        assert share["intranet_enabled"] is True
        assert "<svg" in share["qr_svg"]

        # X-Forwarded-For non-loopback must fail auth check cleanly or block mutations
        req_lan = urllib.request.Request(
            f"{base}/api/v1/drafts",
            data=b"{}",
            headers={"Content-Type": "application/json", "X-Forwarded-For": "192.168.1.77", "Authorization": f"Bearer {raw_tok}"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_lan, timeout=3)
        assert exc_info.value.code == 403
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_mcp_tools_and_cli_integration(isolated_env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = config.get_default_config_dir()
    # Reinitialize module singletons against isolated_env
    server._VAULT = EmailVault(config_dir=cfg)
    server._IMAP = imap_smtp.ImapSmtpClient(vault=server._VAULT, config_dir=cfg)
    server._GRAPH = MicrosoftGraphMailClient(vault=server._VAULT, config_dir=cfg)

    doc = json.loads(server.email_doctor())
    assert doc["service_id"] == SERVICE_ID
    assert doc["canonical_url"] == "https://roshi.mail.local/"

    eml = tmp_path / "cli_sample.eml"
    eml.write_bytes(_make_sample_eml(subject="CLI Archive Test", body="Needle in email haystack", message_id="<cli1@example.com>"))

    imp = json.loads(server.import_email_archive_tool(str(eml), account_id="local_archive:cli"))
    assert imp["totals"]["messages_imported"] == 1

    hits = json.loads(server.search_email_vault("haystack"))
    assert len(hits["results"]) == 1

    # Dry-run reply
    mid = server._VAULT.get_thread_messages(server._VAULT.list_threads()[0]["thread_id"])[0]["message_id"]
    rep = json.loads(server.reply_to_email(account_id="local_archive:cli", message_id=mid, body_text="Thanks!"))
    assert rep["status"] == "dry_run_preview"

    # CLI doctor, lock, search, export
    assert cli.main(["doctor"]) == 0
    out_doc = json.loads(capsys.readouterr().out)
    assert out_doc["service_id"] == SERVICE_ID

    assert cli.main(["policy", "lock"]) == 0
    _ = capsys.readouterr()
    with pytest.raises(policy.PolicyLockedError):
        server.manage_privacy_policy(action="update", read_only_mode=False)

    assert cli.main(["policy", "unlock"]) == 0
    _ = capsys.readouterr()
    assert cli.main(["export", "--label", "cli-test"]) == 0
    exp_out = json.loads(capsys.readouterr().out)
    assert exp_out["status"] == "exported"
