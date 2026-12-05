"""Opt-in generic SMTP outbox adapter. Configuration is only read when explicitly requested."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import smtplib
import ssl
import time
import os
import stat
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SMTPConfig:
    enabled: bool
    host: str
    port: int
    sender: str
    recipients: tuple[str, ...]
    username: str
    password: str = field(repr=False)
    timeout: float
    min_interval: float
    receipt_key: bytes = field(repr=False)
    subject_prefix: str = "[Lido]"
    security: str = "starttls"


_REQUIRED = {"enabled", "host", "port", "sender", "recipients", "username", "password", "timeout", "min_interval"}
_UPPER_MAP = {"SMTP_HOST":"host", "SMTP_PORT":"port", "SMTP_SECURITY":"security",
              "SMTP_USERNAME":"username", "SMTP_PASSWORD":"password", "SMTP_FROM":"sender",
              "SMTP_TO":"recipients", "SMTP_SUBJECT_PREFIX":"subject_prefix"}


def parse_config(text: str) -> SMTPConfig:
    """Parse strict KEY=VALUE text; no shell syntax, expansion, or error echoing."""
    values: dict[str, str] = {}
    try:
        if not isinstance(text, str) or len(text) > 16_384:
            raise ValueError
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError
            key, value = line.split("=", 1)
            if key == "SMTP_SUBJECT_PREFIX" and len(value)>=2 and value[0]==value[-1] and value[0] in "\"'":
                value=value[1:-1]
            if key not in (_REQUIRED | {"security", "subject_prefix"} | set(_UPPER_MAP)) or key in values or not value or value != value.strip():
                raise ValueError
            values[key] = value
        # Accept both the phase-9 explicit schema and the established uppercase
        # SMTP settings. The uppercase form deliberately has no enabled switch:
        # the CLI's --enable remains the only invocation opt-in.
        if set(values) == set(_UPPER_MAP):
            mapped = {_UPPER_MAP[k]: v for k, v in values.items()}
            mapped.update(enabled="true", timeout="10", min_interval="2")
            values = mapped
        elif set(values) not in (_REQUIRED, _REQUIRED | {"security"}, _REQUIRED | {"subject_prefix"},
                                 _REQUIRED | {"security", "subject_prefix"}):
            raise ValueError
        if values["enabled"] not in ("true", "false"):
            raise ValueError
        host, sender = values["host"], values["sender"]
        recipients = tuple(values["recipients"].split(","))
        if (not re.fullmatch(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*", host)
                or not _valid_address(sender) or not recipients or len(recipients) != 1
                or any(not _valid_address(addr) for addr in recipients)):
            raise ValueError
        port = int(values["port"]); timeout = float(values["timeout"]); interval = float(values["min_interval"])
        if not 1 <= port <= 65535 or not 1 <= timeout <= 60 or not 0 <= interval <= 3600:
            raise ValueError
        if len(values["username"]) > 256 or len(values["password"]) > 4096:
            raise ValueError
        key = b""
        security = values.get("security", "starttls").lower()
        prefix = values.get("subject_prefix", "[Lido]")
        if security not in ("starttls", "smtps") or not prefix or len(prefix) > 100 or not prefix.isascii() or not prefix.isprintable():
            raise ValueError
        return SMTPConfig(values["enabled"] == "true", host, port, sender, recipients,
                          values["username"], values["password"], timeout, interval, key, prefix, security)
    except Exception:
        raise ValueError("invalid SMTP configuration") from None


def load_config(path: str | Path) -> SMTPConfig:
    """Read only the caller-specified path and report no path or parser detail on failure."""
    try:
        fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size>16_384: raise ValueError
            raw=os.read(fd,16_385)
            if len(raw)>16_384: raise ValueError
        finally: os.close(fd)
        return parse_config(raw.decode("utf-8"))
    except Exception:
        raise ValueError("unable to load SMTP configuration") from None


def load_receipt_key(path: str | Path) -> bytes:
    """Load a caller-generated hex key from a private regular file, without following symlinks."""
    try:
        p = Path(path)
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 260:
                raise ValueError
            raw = os.read(fd, 261)
        finally:
            os.close(fd)
        key = bytes.fromhex(raw.decode("ascii").strip())
        if not 32 <= len(key) <= 128: raise ValueError
        return key
    except Exception:
        raise ValueError("unable to load receipt key") from None


def _valid_address(value: str) -> bool:
    if len(value) > 254 or value.count("@") != 1: return False
    local, domain = value.rsplit("@", 1)
    atom = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    return bool(re.fullmatch(atom, local) and re.fullmatch(rf"{label}(?:\.{label})*", domain))


def make_receipt(event_id: str, event_type: str, key: bytes, *, recipient: str | None = None,
                 now: int | None = None, lifetime: int = 900) -> str:
    if not event_id or len(event_id) > 200 or not event_type or len(event_type) > 100 or len(key) < 32 or not 1 <= lifetime <= 86400:
        raise ValueError("invalid receipt parameters")
    if recipient is not None and not _valid_address(recipient):
        raise ValueError("invalid receipt parameters")
    issued = int(time.time() if now is None else now)
    body = {"event_id": event_id, "event_type": event_type, "issued": issued, "expires": issued + lifetime}
    if recipient is not None: body["recipient"] = recipient
    encoded = _b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    sig = _b64(hmac.new(key, encoded.encode("ascii"), hashlib.sha256).digest())
    return encoded + "." + sig


def verify_receipt(token: str, key: bytes, *, now: int | None = None) -> dict[str, Any]:
    try:
        if not isinstance(token, str) or len(token) > 1024 or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token): raise ValueError
        encoded, signature = token.split(".")
        expected = _b64(hmac.new(key, encoded.encode("ascii"), hashlib.sha256).digest())
        if len(key) < 32 or not hmac.compare_digest(signature, expected): raise ValueError
        body = json.loads(_unb64(encoded))
        current = int(time.time() if now is None else now)
        if (set(body) not in ({"event_id", "event_type", "issued", "expires"},
                              {"event_id", "event_type", "issued", "expires", "recipient"}) or not isinstance(body["event_id"], str)
                or not body["event_id"] or len(body["event_id"]) > 200 or not isinstance(body["event_type"], str)
                or not body["event_type"] or len(body["event_type"]) > 100
                or ("recipient" in body and (not isinstance(body["recipient"], str) or not _valid_address(body["recipient"])))
                or body["expires"] < current or body["issued"] > current + 60 or body["expires"] <= body["issued"]
                or body["expires"] - body["issued"] > 86400): raise ValueError
        body["token_id"] = hashlib.sha256(token.encode()).hexdigest()
        return body
    except Exception:
        raise ValueError("invalid, expired, or unauthenticated receipt") from None


def _b64(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    import base64
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def send_smtp_message(config: SMTPConfig, msg: EmailMessage, *, smtp_factory=None, smtp_ssl_factory=None) -> None:
    """Send one prepared message using the configured verified TLS mode.

    This is a transport primitive only: successful return means the SMTP server
    accepted the message, not that a mailbox received or authenticated it.
    """
    smtp_factory = smtp_factory or smtplib.SMTP
    smtp_ssl_factory = smtp_ssl_factory or smtplib.SMTP_SSL
    try:
        if config.security == "smtps":
            with smtp_ssl_factory(config.host, config.port, timeout=config.timeout,
                                  context=ssl.create_default_context()) as smtp:
                smtp.ehlo()
                _authenticate_and_send(config, smtp, msg)
        elif config.security == "starttls":
            with smtp_factory(config.host, config.port, timeout=config.timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                _authenticate_and_send(config, smtp, msg)
        else:
            raise RuntimeError("unsupported SMTP security mode")
    except Exception:
        # Never include server, account, message, or credential data in errors/logs.
        raise RuntimeError("SMTP delivery failed") from None


def _authenticate_and_send(config: SMTPConfig, smtp, msg: EmailMessage) -> None:
    smtp.login(config.username, config.password)
    refused = smtp.send_message(msg, from_addr=config.sender, to_addrs=list(config.recipients))
    if refused is None:
        refused = {}
    if not isinstance(refused, dict) or refused:
        raise RuntimeError("SMTP delivery failed")


class SMTPOutboxAdapter:
    def __init__(self, engine, config: SMTPConfig, *, clock=time.time, monotonic=time.monotonic, smtp_factory=None, smtp_ssl_factory=None):
        self.engine, self.config, self.clock = engine, config, clock
        self.smtp_factory = smtp_factory or smtplib.SMTP
        self.smtp_ssl_factory = smtp_ssl_factory or smtplib.SMTP_SSL

    def deliver_once(self, *, limit: int = 10, event_id: str | None = None) -> int:
        if not self.config.enabled:
            return 0
        items = self.engine.claim_outbox(owner="smtp-adapter", limit=1,
            lease_seconds=min(5000, max(60, int(self.config.timeout * 8 + self.config.min_interval + 10))),
            event_types=("worker.escalation", "worker.supervisor_decision", "supervisor.comment_notification", "supervisor.obligation_alert"), recipient=self.config.recipients[0],
            event_id=event_id)
        if not items: return 0
        item = items[0]
        slot = self.engine.acquire_smtp_delivery_slot(
            lease_seconds=min(5000, max(60, int(self.config.timeout * 8 + self.config.min_interval + 10))),
            min_interval=self.config.min_interval, wait_if_throttled=event_id is None)
        if slot is None:
            self.engine.release_outbox_claim(item["id"], claim_token=item["lease_token"])
            return 0
        try:
            if event_id is not None and slot["wait_seconds"] > 0:
                # Defensive for alternate Engine implementations: callbacks
                # must never sleep or retain a reservation for a future slot.
                self.engine.release_outbox_claim(item["id"], claim_token=item["lease_token"])
                return 0
            if slot["wait_seconds"] > 0: time.sleep(slot["wait_seconds"])
            # The one-row event lease covers throttle and SMTP, while the DB
            # slot serializes independent processes sharing this database.
            try:
                self._send(item)
                self.engine.acknowledge_outbox(item["id"], actor="smtp-adapter", claim_token=item["lease_token"],
                                               recipient=self.config.recipients[0])
                return 1
            except Exception:
                try: self.engine.retry_outbox(item["id"], claim_token=item["lease_token"], error="SMTP delivery failed")
                except ValueError: pass
                return 0
        finally:
            self.engine.release_smtp_delivery_slot(slot["token"])

    def _send(self, item: dict[str, Any]) -> None:
        event_id = item["id"]
        if len(self.config.recipients) != 1:
            raise RuntimeError("SMTP bridge delivery requires exactly one target recipient")
        event_type = item.get("event_type")
        if event_type not in ("worker.escalation", "worker.supervisor_decision", "supervisor.comment_notification", "supervisor.obligation_alert") or not self.engine.supervisor_outbox_eligible(event_id, self.config.recipients[0], event_type):
            raise RuntimeError("SMTP event is not eligible for this active supervisor recipient")
        msg = EmailMessage()
        msg["From"], msg["To"] = self.config.sender, ", ".join(self.config.recipients)
        msg["Subject"] = f"{self.config.subject_prefix} {event_type}"
        msg["Message-ID"] = f"<{hashlib.sha256(event_id.encode()).hexdigest()}@lido.local>"
        msg["Date"] = formatdate(self.clock(), usegmt=True)
        if event_type == "supervisor.obligation_alert":
            try:
                payload=json.loads(item["payload"])
                if (not isinstance(payload,dict) or payload.get("supervisor_id")!=item.get("target_supervisor_id")
                        or payload.get("generation")!=item.get("target_generation")
                        or payload.get("state") not in {"active","resolved"}
                        or not isinstance(payload.get("kind"),str)):
                    raise ValueError
            except Exception:
                raise RuntimeError("SMTP operational alert payload is invalid") from None
            msg.set_content("A local supervisor obligation changed state. This notice is informational only; it does not approve, authorize, or dispatch work.\n"
                f"Supervisor generation: {payload['supervisor_id']}:{payload['generation']}\n"
                f"Obligation class: {payload['kind']}\nState: {payload['state']}\n"
                f"Notification identifier: {event_id}\nInspect the authenticated local operations report for current evidence.\n")
        elif event_type == "supervisor.comment_notification":
            try:
                payload = json.loads(item["payload"])
                if (not isinstance(payload, dict) or payload.get("target_id") != item.get("target_supervisor_id")
                        or payload.get("target_generation") != item.get("target_generation")
                        or not isinstance(payload.get("reference"), str)
                        or not isinstance(payload.get("issue_url"), str)
                        or not isinstance(payload.get("comment_url"), str)):
                    raise ValueError
            except Exception:
                raise RuntimeError("SMTP event payload is invalid") from None
            msg.set_content("Untrusted wake hint only; this does not approve or authorize work.\n"
                "Use the ordinary authenticated supervisor inspect/evaluate/act path.\n"
                f"Issue: {payload['issue_url']}\nComment: {payload['comment_url']}\n"
                f"Handoff reference: {payload['reference']}\n")
        else:
            body = f"A supervisor review is available.\nEvent identifier: {event_id}\n"
            msg.set_content(body)
        send_smtp_message(self.config, msg, smtp_factory=self.smtp_factory,
                          smtp_ssl_factory=self.smtp_ssl_factory)
