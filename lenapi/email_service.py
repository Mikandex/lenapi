"""Optional SMTP, IMAP and POP email clients using the Python standard library."""
from __future__ import annotations

import asyncio
import base64
import imaplib
import mimetypes
import os
import poplib
import smtplib
import ssl
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path


def _addresses(value):
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _parse(raw, uid):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    body = message.get_body(preferencelist=("plain",))
    html = message.get_body(preferencelist=("html",))
    return {
        "id": uid, "subject": str(message.get("Subject", "")),
        "from": str(message.get("From", "")), "to": str(message.get("To", "")),
        "date": str(message.get("Date", "")), "message_id": str(message.get("Message-ID", "")),
        "message": body.get_content() if body else "",
        "html_format": html.get_content() if html else "",
        "attachments": [
            {"filename": part.get_filename(), "content_type": part.get_content_type(),
             "data": part.get_payload(decode=True) or b""}
            for part in message.iter_attachments()
        ],
    }


def _limit(limit):
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
        raise ValueError("limit must be an integer between 1 and 1000")


class EmailService:
    """Create connections per operation. Async methods offload blocking I/O."""
    def __init__(self, settings=None):
        self.settings = settings
        self.queue = None

    def _setting(self, name, default=None):
        return getattr(self.settings, name, os.getenv(name, default))

    def configure_queue(self, queue):
        """Register delivery on a BackgroundQueue in both API and worker processes."""
        if self.queue is queue:
            return queue
        if self.queue is not None:
            raise ValueError("Email delivery is already configured with a different queue")
        queue.task("lenapi.email.send")(self._deliver_job)
        self.queue = queue
        return queue

    async def _deliver_job(self, payload):
        files = [(item["name"], item["type"], base64.b64decode(item["data"]))
                 for item in payload.pop("files", [])]
        await asyncio.to_thread(self._send, payload, files)

    def _prepare(self, *, to, subject, message="", html_format=None, cc=None, bcc=None,
                 attachments=None):
        recipients = _addresses(to)
        copies, blind = _addresses(cc), _addresses(bcc)
        if not recipients:
            raise ValueError("At least one recipient is required")
        files = []
        for path in attachments or []:
            path = Path(path)
            content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
            files.append((path.name, content_type, path.read_bytes()))
        return {"to": recipients, "cc": copies, "bcc": blind, "subject": subject,
                "message": message, "html_format": html_format}, files

    def _send(self, payload, files):
        host = self._setting("EMAIL_HOST")
        sender = self._setting("EMAIL_FROM") or self._setting("EMAIL_USERNAME")
        if not host or not sender:
            raise ValueError("Configure EMAIL_HOST and EMAIL_FROM before sending email")
        tls = self._setting("EMAIL_USE_TLS", True)
        ssl_enabled = self._setting("EMAIL_USE_SSL", False)
        if not isinstance(tls, bool) or not isinstance(ssl_enabled, bool):
            raise ValueError("EMAIL_USE_TLS and EMAIL_USE_SSL must be booleans")
        if tls and ssl_enabled:
            raise ValueError("Choose either EMAIL_USE_TLS or EMAIL_USE_SSL")
        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = ", ".join(payload["to"])
        if payload["cc"]:
            msg["Cc"] = ", ".join(payload["cc"])
        msg["Subject"] = payload["subject"]
        msg.set_content(payload["message"])
        if payload["html_format"] is not None:
            msg.add_alternative(payload["html_format"], subtype="html")
        for name, content_type, data in files:
            main, sub = content_type.split("/", 1)
            msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
        timeout = float(self._setting("EMAIL_TIMEOUT", 30))
        port = int(self._setting("EMAIL_PORT", 465 if ssl_enabled else 587))
        context = ssl.create_default_context()
        client = (smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
                  if ssl_enabled else smtplib.SMTP(host, port, timeout=timeout))
        with client:
            if tls:
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            username = self._setting("EMAIL_USERNAME")
            if username:
                client.login(username, self._setting("EMAIL_PASSWORD") or "")
            refused = client.send_message(msg, from_addr=sender,
                to_addrs=payload["to"] + payload["cc"] + payload["bcc"])
        return {"refused": list(refused)}

    def send_email_sync(self, **kwargs):
        payload, files = self._prepare(**kwargs)
        return self._send(payload, files)

    async def send_email(self, *, background=False, scheduled_at=None, **kwargs):
        payload, files = await asyncio.to_thread(self._prepare, **kwargs)
        if background or scheduled_at is not None:
            if self.queue is None:
                raise RuntimeError("Configure an email BackgroundQueue before queuing email")
            import time
            from datetime import datetime
            delay = 0
            if scheduled_at is not None:
                if not isinstance(scheduled_at, datetime) or scheduled_at.tzinfo is None:
                    raise ValueError("scheduled_at must be a timezone-aware datetime")
                delay = max(0, scheduled_at.timestamp() - time.time())
            payload["files"] = [{"name": n, "type": t, "data": base64.b64encode(d).decode()}
                                for n, t, d in files]
            job = await self.queue.enqueue("lenapi.email.send", payload, delay_seconds=delay)
            return {"job_id": job}
        return await asyncio.to_thread(self._send, payload, files)

    def receive_email_sync(self, *, protocol="imap", folder="INBOX", limit=20,
                           unread_only=False, mark_read=False):
        _limit(limit)
        if protocol.lower() == "imap":
            host = self._setting("EMAIL_IMAP_HOST")
            username = self._setting("EMAIL_IMAP_USERNAME")
            password = self._setting("EMAIL_IMAP_PASSWORD")
            use_ssl = self._setting("EMAIL_IMAP_USE_SSL", True)
            if not isinstance(use_ssl, bool):
                raise ValueError("EMAIL_IMAP_USE_SSL must be a boolean")
            if not all((host, username, password)):
                raise ValueError("Configure EMAIL_IMAP_HOST, USERNAME and PASSWORD")
            port = int(self._setting("EMAIL_IMAP_PORT", 993 if use_ssl else 143))
            timeout = float(self._setting("EMAIL_TIMEOUT", 30))
            if not use_ssl:
                raise ValueError("IMAP requires SSL in this client")
            with imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(),
                                   timeout=timeout) as client:
                client.login(username, password)
                status, _ = client.select(folder, readonly=not mark_read)
                if status != "OK":
                    raise RuntimeError("Could not select IMAP folder")
                status, data = client.uid("search", None, "UNSEEN" if unread_only else "ALL")
                if status != "OK":
                    raise RuntimeError("IMAP search failed")
                results = []
                for uid in reversed((data[0] or b"").split()[-limit:]):
                    status, parts = client.uid("fetch", uid, "(RFC822)" if mark_read else "(BODY.PEEK[])")
                    if status != "OK":
                        raise RuntimeError("IMAP fetch failed")
                    raw = next((part[1] for part in parts if isinstance(part, tuple)), None)
                    if raw is not None:
                        results.append(_parse(raw, uid.decode("ascii")))
                return results
        if protocol.lower() == "pop":
            if folder != "INBOX" or unread_only or mark_read:
                raise ValueError("POP does not support folders or read status")
            host = self._setting("EMAIL_POP_HOST")
            username = self._setting("EMAIL_POP_USERNAME")
            password = self._setting("EMAIL_POP_PASSWORD")
            if not all((host, username, password)):
                raise ValueError("Configure EMAIL_POP_HOST, USERNAME and PASSWORD")
            if self._setting("EMAIL_POP_USE_SSL", True) is not True:
                raise ValueError("POP requires SSL in this client")
            client = poplib.POP3_SSL(host, int(self._setting("EMAIL_POP_PORT", 995)),
                timeout=float(self._setting("EMAIL_TIMEOUT", 30)), context=ssl.create_default_context())
            try:
                client.user(username)
                client.pass_(password)
                entries = client.uidl()[1]
                results = []
                for entry in reversed(entries[-limit:]):
                    number, uid = entry.split(maxsplit=1)
                    lines = client.retr(int(number))[1]
                    results.append(_parse(b"\r\n".join(lines) + b"\r\n", uid.decode("ascii")))
                return results
            finally:
                client.quit()
        raise ValueError("protocol must be 'imap' or 'pop'")

    async def receive_email(self, **kwargs):
        return await asyncio.to_thread(self.receive_email_sync, **kwargs)


def configure_email(app, queue=None, **queue_options):
    """Register email delivery on a queue and return it for worker discovery.

    Without a queue, use the application's SQL database and the supplied
    BackgroundQueue options. Call this during application startup in both
    the API and worker processes.
    """
    service = app.email
    if service.queue is not None:
        if queue is not None and queue is not service.queue:
            raise ValueError("Email delivery is already configured with a different queue")
        if queue_options:
            raise ValueError("Email queue is already configured")
        return service.queue
    if queue is not None and queue_options:
        raise ValueError("Pass a queue or queue options, not both")
    if queue is None:
        from .background import BackgroundQueue
        queue = BackgroundQueue(app.database, **queue_options)
    return service.configure_queue(queue)

