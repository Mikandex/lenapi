"""Optional SMTP, IMAP and POP email service."""
from __future__ import annotations

import asyncio
import base64
import imaplib
import json
import mimetypes
import os
from .ttl_store import BoundedTTLDict
import poplib
import re
import smtplib
import ssl
import stat
import threading
import time
from datetime import datetime
from functools import cached_property
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from pathlib import Path

from dotenv import dotenv_values

from .response import HTTPException


_EMAIL_ENV_SETTINGS = frozenset({
    "EMAIL_VERIFY_TLS", "EMAIL_MAX_MESSAGE_SIZE", "EMAIL_MAX_BODY_SIZE",
    "EMAIL_MAX_RECIPIENTS", "EMAIL_MAX_CONCURRENT_SENDS", "EMAIL_MAX_ATTACHMENT_SIZE",
    "EMAIL_MAX_TOTAL_ATTACHMENT_SIZE", "EMAIL_MAX_ATTACHMENTS", "EMAIL_RETAIN_SENT",
    "EMAIL_RETAIN_TIME", "EMAIL_FAILED_RETENTION_SECONDS", "EMAIL_MAX_RETRIES",
    "EMAIL_RETRY_DELAY_SECONDS", "EMAIL_RATE_LIMIT", "EMAIL_ATTACHMENT_ROOTS",
    "EMAIL_QUEUE_KEY", "EMAIL_QUEUE_ALLOW_PLAINTEXT",
})


class PartialDeliveryError(RuntimeError):
    """Some recipients were accepted; retrying the whole message can duplicate it."""


def _addresses(value):
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


def _mailbox(value):
    if not isinstance(value, str) or "\r" in value or "\n" in value:
        raise ValueError("Invalid email address")
    try:
        header = policy.default.header_factory("To", value)
        addresses = header.addresses
        if header.defects or len(addresses) != 1:
            raise ValueError
        address = addresses[0]
        if not address.username or not address.domain:
            raise ValueError
        domain = _domain(address.domain)
        return address.addr_spec, domain
    except (AttributeError, ValueError, IndexError, UnicodeError) as exc:
        raise ValueError("Invalid email address") from exc


def _domain(value):
    if not isinstance(value, str):
        raise ValueError("Invalid email domain")
    domain = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if len(domain) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in domain.split(".")
    ):
        raise ValueError("Invalid email domain")
    return domain


def _positive(value, name, minimum=1):
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def _parse(raw, uid, limits):
    if len(raw) > limits["message"]:
        raise ValueError("Incoming email exceeds the message size limit")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    body = message.get_body(preferencelist=("plain",))
    html = message.get_body(preferencelist=("html",))
    text = body.get_content() if body else ""
    markup = html.get_content() if html else ""
    if len(text.encode()) + len(markup.encode()) > limits["body"]:
        raise ValueError("Incoming email exceeds the body size limit")
    attachments, total = [], 0
    for part in message.iter_attachments():
        if len(attachments) >= limits["count"]:
            raise ValueError("Too many incoming attachments")
        data = part.get_payload(decode=True) or b""
        total += len(data)
        if len(data) > limits["attachment"] or total > limits["total"]:
            raise ValueError("Incoming attachments exceed the size limit")
        name = (part.get_filename() or "attachment").replace("\\", "/").split("/")[-1]
        name = re.sub(r"[\x00-\x1f\x7f]", "_", name).strip(". ") or "attachment"
        attachments.append({"filename": name, "content_type": part.get_content_type(), "data": data})
    return {
        "id": uid, "subject": str(message.get("Subject", "")),
        "from": str(message.get("From", "")), "to": str(message.get("To", "")),
        "date": str(message.get("Date", "")), "message_id": str(message.get("Message-ID", "")),
        "message": text, "html_format": markup, "attachments": attachments,
    }


class EmailService:
    """SMTP delivery and IMAP/POP retrieval with bounded message sizes."""
    def __init__(self, settings=None, security_store=None):
        self.settings = settings
        self.security_store = security_store
        self.queue = None
        self._slots = None
        self._slots_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._rate_windows = BoundedTTLDict()

    @cached_property
    def _email_env_file(self):
        root = Path(getattr(self.settings, "BASE_DIR", Path.cwd()))
        return dotenv_values(root / ".env")

    def _setting(self, name, default=None):
        if name in _EMAIL_ENV_SETTINGS:
            value = os.environ.get(name)
            if value is None:
                value = self._email_env_file.get(name)
            if value is None:
                return default
            if isinstance(default, bool):
                if value.lower() not in ("true", "false"):
                    raise ValueError(f"{name} must be true or false")
                return value.lower() == "true"
            if isinstance(default, int):
                return int(value)
            if isinstance(default, list):
                return json.loads(value)
            return value
        if self.settings is not None and hasattr(self.settings, name):
            return getattr(self.settings, name)
        value = os.getenv(name)
        if value is None:
            return default
        if isinstance(default, bool):
            if value.lower() not in ("true", "false"):
                raise ValueError(f"{name} must be true or false")
            return value.lower() == "true"
        if isinstance(default, int):
            return int(value)
        return value

    def _limits(self):
        defaults = {"message": ("EMAIL_MAX_MESSAGE_SIZE", 35 * 1024 * 1024),
                    "body": ("EMAIL_MAX_BODY_SIZE", 1024 * 1024),
                    "recipients": ("EMAIL_MAX_RECIPIENTS", 50),
                    "attachment": ("EMAIL_MAX_ATTACHMENT_SIZE", 10 * 1024 * 1024),
                    "total": ("EMAIL_MAX_TOTAL_ATTACHMENT_SIZE", 25 * 1024 * 1024),
                    "count": ("EMAIL_MAX_ATTACHMENTS", 10)}
        return {key: _positive(self._setting(name, default), name)
                for key, (name, default) in defaults.items()}

    def _sender(self, override=None):
        username = self._setting("EMAIL_USERNAME")
        sender = override or self._setting("EMAIL_FROM") or username
        address, domain = _mailbox(sender)
        same = self._setting("SAME_DOMAIN", True)
        if not isinstance(same, bool):
            raise ValueError("SAME_DOMAIN must be a boolean")
        if same and (not username or _mailbox(username)[1] != domain):
            raise ValueError("Sender domain must match EMAIL_USERNAME")
        def domains(name):
            values = self._setting(name, [])
            if not isinstance(values, (list, tuple, set)):
                raise ValueError(f"{name} must be a list of domains")
            return {_domain(value) for value in values}
        allowed = domains("ALLOW_EMAIL_DOMAINS")
        blocked = domains("DISALLOWED_EMAIL_DOMAINS")
        if domain in blocked or (allowed and domain not in allowed):
            raise ValueError("Sender domain is not permitted")
        return sender, address

    def _rate(self):
        value = self._setting("EMAIL_RATE_LIMIT", "100/minute")
        if value is None or value == "":
            return None
        match = re.fullmatch(r"([1-9][0-9]*)/(second|minute|hour|day)s?", str(value))
        if not match:
            raise ValueError("EMAIL_RATE_LIMIT must look like 100/minute")
        return int(match[1]), {"second": 1, "minute": 60, "hour": 3600, "day": 86400}[match[2]]

    async def _reserve_rate(self):
        rate = self._rate()
        if not rate:
            return
        limit, seconds = rate
        if self.security_store is not None:
            count, _ = await self.security_store.increment("lenapi:email:rate", seconds)
            if count > limit:
                raise TimeoutError("Email rate limit exceeded")
        else:
            self._local_rate(rate)

    def _local_rate(self, rate=None):
        rate = rate or self._rate()
        if not rate:
            return
        limit, seconds = rate
        now = time.monotonic()
        with self._rate_lock:
            expires, count = self._rate_windows.get(seconds, (now + seconds, 0))
            if count >= limit:
                raise TimeoutError("Email rate limit exceeded")
            self._rate_windows[seconds] = (expires, count + 1)

    def _prepare(self, *, to, subject, message="", html_format=None, cc=None, bcc=None,
                 attachments=None, email_from=None):
        limits = self._limits()
        self._sender(email_from)
        recipients, copies, blind = _addresses(to), _addresses(cc), _addresses(bcc)
        if not recipients or len(recipients + copies + blind) > limits["recipients"]:
            raise ValueError("Invalid number of email recipients")
        for address in recipients + copies + blind:
            _mailbox(address)
        if not isinstance(subject, str) or "\r" in subject or "\n" in subject:
            raise ValueError("Invalid email subject")
        if not isinstance(message, str) or (html_format is not None and not isinstance(html_format, str)):
            raise ValueError("Email body must be text")
        if len(message.encode()) + len((html_format or "").encode()) > limits["body"]:
            raise ValueError("Email body exceeds the size limit")
        paths = list(attachments or [])
        if len(paths) > limits["count"]:
            raise ValueError("Too many attachments")
        roots = self._setting("EMAIL_ATTACHMENT_ROOTS", [])
        if not isinstance(roots, (list, tuple)):
            raise ValueError("EMAIL_ATTACHMENT_ROOTS must be a list of directories")
        roots = [Path(root).resolve() for root in roots]
        files, total = [], 0
        for item in paths:
            path = Path(item).resolve()
            if not any(path.is_relative_to(root) for root in roots):
                raise ValueError("Attachment path is outside EMAIL_ATTACHMENT_ROOTS")
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > limits["attachment"]:
                    raise ValueError("Invalid or oversized attachment")
                data = stream.read(limits["attachment"] + 1)
            total += len(data)
            if len(data) > limits["attachment"] or total > limits["total"]:
                raise ValueError("Attachments exceed the size limit")
            files.append((path.name, mimetypes.guess_type(path.name)[0] or "application/octet-stream", data))
        payload = {"to": recipients, "cc": copies, "bcc": blind, "email_from": email_from,
                   "subject": subject, "message": message, "html_format": html_format}
        self._message(payload, files)  # Check the encoded size before storing or sending.
        return payload, files

    def _message(self, payload, files):
        limits = self._limits()
        recipients = payload["to"] + payload["cc"] + payload["bcc"]
        if not payload["to"] or len(recipients) > limits["recipients"]:
            raise ValueError("Invalid number of email recipients")
        for address in recipients:
            _mailbox(address)
        subject, body, html = payload["subject"], payload["message"], payload["html_format"]
        if not isinstance(subject, str) or "\r" in subject or "\n" in subject:
            raise ValueError("Invalid email subject")
        if not isinstance(body, str) or (html is not None and not isinstance(html, str)):
            raise ValueError("Email body must be text")
        if len(body.encode()) + len((html or "").encode()) > limits["body"]:
            raise ValueError("Email body exceeds the size limit")
        if (len(files) > limits["count"] or any(len(data) > limits["attachment"] for _, _, data in files)
                or sum(len(data) for _, _, data in files) > limits["total"]):
            raise ValueError("Attachments exceed the size limit")
        sender, envelope = self._sender(payload.get("email_from"))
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
        if len(msg.as_bytes(policy=policy.SMTP)) > self._limits()["message"]:
            raise ValueError("Encoded email exceeds the message size limit")
        return msg, envelope

    def _send(self, payload, files):
        host = self._setting("EMAIL_HOST")
        if not host:
            raise ValueError("Configure EMAIL_HOST before sending email")
        tls, implicit = self._setting("EMAIL_USE_TLS", True), self._setting("EMAIL_USE_SSL", False)
        verify = self._setting("EMAIL_VERIFY_TLS", True)
        if not all(isinstance(v, bool) for v in (tls, implicit, verify)) or tls and implicit:
            raise ValueError("Configure valid, mutually exclusive SMTP TLS and SSL settings")
        username = self._setting("EMAIL_USERNAME")
        if username and not (tls or implicit):
            raise ValueError("Authenticated SMTP requires TLS or SSL")
        if not verify:
            raise ValueError("TLS certificate verification cannot be disabled")
        msg, sender = self._message(payload, files)
        recipients = [_mailbox(a)[0] for a in payload["to"] + payload["cc"] + payload["bcc"]]
        timeout = float(self._setting("EMAIL_TIMEOUT", 30))
        port = int(self._setting("EMAIL_PORT", 465 if implicit else 587))
        concurrency = _positive(self._setting("EMAIL_MAX_CONCURRENT_SENDS", 5), "EMAIL_MAX_CONCURRENT_SENDS")
        with self._slots_lock:
            if self._slots is None:
                self._slots = (concurrency, threading.BoundedSemaphore(concurrency))
            if self._slots[0] != concurrency:
                raise ValueError("Email concurrency setting changed during execution")
            slots = self._slots[1]
        if not slots.acquire(timeout=timeout):
            raise TimeoutError("SMTP concurrency limit reached")
        try:
            context = ssl.create_default_context()
            client = (smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
                      if implicit else smtplib.SMTP(host, port, timeout=timeout))
            with client:
                if tls:
                    client.ehlo()
                    client.starttls(context=context)
                    client.ehlo()
                if username:
                    client.login(username, self._setting("EMAIL_PASSWORD") or "")
                refused = client.send_message(msg, from_addr=sender, to_addrs=recipients)
            return {"refused": list(refused)}
        finally:
            slots.release()

    def send_email_sync(self, **kwargs):
        payload, files = self._prepare(**kwargs)
        # Shared stores are asynchronous; use the async API for shared rate limits.
        if self.security_store is not None:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                from .security_store import RedisSecurityStore
                if isinstance(self.security_store, RedisSecurityStore):
                    async def send_with_isolated_store():
                        store = RedisSecurityStore(self.security_store._url)
                        try:
                            service = EmailService(self.settings, security_store=store)
                            await service._reserve_rate()
                            return await asyncio.to_thread(self._send, payload, files)
                        finally:
                            await store.close()
                    return asyncio.run(send_with_isolated_store())
                return asyncio.run(self._send_async(payload, files))
            raise RuntimeError("Use await send_email() in an async context")
        self._local_rate()
        return self._send(payload, files)

    async def _send_async(self, payload, files):
        await self._reserve_rate()
        return await asyncio.to_thread(self._send, payload, files)

    def configure_queue(self, queue):
        if self.queue is queue:
            return queue
        if self.queue is not None:
            raise ValueError("Email delivery is already configured with a different queue")
        queue.task("lenapi.email.send")(self._deliver_job)
        queue._email_service = self
        self.queue = queue
        return queue

    def _seal(self, payload):
        key = self._setting("EMAIL_QUEUE_KEY")
        if not key:
            backend = getattr(self.queue, "backend", None)
            allow_plaintext = self._setting("EMAIL_QUEUE_ALLOW_PLAINTEXT", False)
            if not isinstance(allow_plaintext, bool):
                raise ValueError("EMAIL_QUEUE_ALLOW_PLAINTEXT must be a boolean")
            if backend != "memory" and not allow_plaintext:
                raise ValueError("Set EMAIL_QUEUE_KEY for persistent email queues or explicitly allow plaintext")
            return payload
        try:
            from cryptography.fernet import Fernet
        except ImportError as exc:
            raise ImportError("EMAIL_QUEUE_KEY requires the cryptography package") from exc
        token = Fernet(key.encode()).encrypt(json.dumps(payload).encode()).decode()
        return {"sealed": token, "_scheduled": payload.get("_scheduled", False)}

    def _unseal(self, payload):
        if "sealed" not in payload:
            return payload
        key = self._setting("EMAIL_QUEUE_KEY")
        if not key:
            raise ValueError("EMAIL_QUEUE_KEY is required to read this email job")
        from cryptography.fernet import Fernet
        return json.loads(Fernet(key.encode()).decrypt(payload["sealed"].encode()))

    async def _deliver_job(self, payload):
        payload = self._unseal(payload)
        files = [(item["name"], item["type"], base64.b64decode(item["data"]))
                 for item in payload.get("files", [])]
        result = await self._send_async(payload, files)
        if result["refused"]:
            raise PartialDeliveryError("Some recipients were rejected")

    def retry_policy(self, exc):
        retries = _positive(self._setting("EMAIL_MAX_RETRIES", 1), "EMAIL_MAX_RETRIES", 0)
        delay = _positive(self._setting("EMAIL_RETRY_DELAY_SECONDS", 60), "EMAIL_RETRY_DELAY_SECONDS", 0)
        if isinstance(exc, (ValueError, PartialDeliveryError, smtplib.SMTPNotSupportedError)):
            return 0, delay
        if isinstance(exc, smtplib.SMTPRecipientsRefused):
            temporary = any(400 <= code < 500 for code, _ in exc.recipients.values())
        elif isinstance(exc, smtplib.SMTPResponseException):
            temporary = 400 <= exc.smtp_code < 500
        else:
            temporary = isinstance(exc, (OSError, TimeoutError, smtplib.SMTPServerDisconnected))
        return (retries if temporary else 0), delay

    def completion_payload(self, payload, success):
        retain = self._setting("EMAIL_RETAIN_SENT", False) if success else True
        if not isinstance(retain, bool):
            raise ValueError("EMAIL_RETAIN_SENT must be a boolean")
        name = "EMAIL_RETAIN_TIME" if success else "EMAIL_FAILED_RETENTION_SECONDS"
        seconds = _positive(self._setting(name, 3600), name, 0)
        return payload if retain and seconds else {"args": [], "kwargs": {}}

    def retention(self, success):
        if success and not self._setting("EMAIL_RETAIN_SENT", False):
            return 0
        name = "EMAIL_RETAIN_TIME" if success else "EMAIL_FAILED_RETENTION_SECONDS"
        return _positive(self._setting(name, 3600), name, 0)

    async def send_email(self, *, background=False, scheduled_at=None, **kwargs):
        if not isinstance(background, bool):
            raise ValueError("background must be a boolean")
        delay = 0
        if scheduled_at is not None:
            if isinstance(scheduled_at, bool):
                raise ValueError("scheduled_at must be seconds or an aware datetime")
            if isinstance(scheduled_at, int):
                if scheduled_at < 0:
                    raise ValueError("scheduled_at seconds must be non-negative")
                delay = scheduled_at
            elif isinstance(scheduled_at, datetime) and scheduled_at.utcoffset() is not None:
                delay = scheduled_at.timestamp() - time.time()
                if delay < 0:
                    raise ValueError("scheduled_at must be in the future")
            else:
                raise ValueError("scheduled_at must be seconds or an aware datetime")
        payload, files = await asyncio.to_thread(self._prepare, **kwargs)
        if background or scheduled_at is not None:
            if self.queue is None:
                raise RuntimeError("Configure an email BackgroundQueue before queuing email")
            payload["files"] = [{"name": n, "type": t, "data": base64.b64encode(d).decode()}
                                for n, t, d in files]
            payload["_scheduled"] = scheduled_at is not None
            sealed = self._seal(payload)
            job = await self.queue.enqueue("lenapi.email.send", sealed, delay_seconds=delay)
            return {"job_id": job}
        return await self._send_async(payload, files)

    async def email_status(self, *, job_id):
        if self.queue is None:
            raise RuntimeError("Configure an email BackgroundQueue first")
        state = await self.queue.email_job_status(job_id)
        if state is None:
            raise HTTPException(404, "Email job not found")
        return state

    async def cancel_email(self, *, job_id, scheduled=None):
        if self.queue is None:
            raise RuntimeError("Configure an email BackgroundQueue first")
        result = await self.queue.cancel_email_job(job_id, scheduled=scheduled)
        if result is None:
            raise HTTPException(404, "Email job not found")
        if result == "conflict":
            raise HTTPException(409, "Email delivery has already started or finished")
        return {"job_id": job_id, "status": "cancelled"}

    async def unqueue_email(self, *, job_id):
        return await self.cancel_email(job_id=job_id, scheduled=False)

    async def unschedule_email(self, *, job_id):
        return await self.cancel_email(job_id=job_id, scheduled=True)

    async def resend_email(self, *, job_id, background=True):
        if self.queue is None:
            raise RuntimeError("Configure an email BackgroundQueue first")
        payload = await self.queue.retained_email_payload(job_id)
        if payload is None:
            raise HTTPException(404, "Retained email not found or expired")
        data = self._unseal(payload["args"][0])
        files = [(item["name"], item["type"], base64.b64decode(item["data"]))
                 for item in data.pop("files", [])]
        if background:
            data["_scheduled"] = False
            # Revalidate under current sender and size policy before enqueueing.
            self._message(data, files)
            data["files"] = [{"name": n, "type": t, "data": base64.b64encode(d).decode()}
                             for n, t, d in files]
            return {"job_id": await self.queue.enqueue("lenapi.email.send", self._seal(data))}
        return await self._send_async(data, files)

    def receive_email_sync(self, *, protocol="imap", folder="INBOX", limit=20,
                           unread_only=False, mark_read=False):
        _positive(limit, "limit")
        if limit > 1000:
            raise ValueError("limit must be at most 1000")
        limits = self._limits()
        timeout = float(self._setting("EMAIL_TIMEOUT", 30))
        if protocol.lower() == "imap":
            host, username, password = (self._setting("EMAIL_IMAP_" + key)
                                        for key in ("HOST", "USERNAME", "PASSWORD"))
            if not all((host, username, password)) or self._setting("EMAIL_IMAP_USE_SSL", True) is not True:
                raise ValueError("Configure IMAP credentials and SSL")
            with imaplib.IMAP4_SSL(host, int(self._setting("EMAIL_IMAP_PORT", 993)),
                    ssl_context=ssl.create_default_context(), timeout=timeout) as client:
                client.login(username, password)
                status, _ = client.select(folder, readonly=not mark_read)
                if status != "OK":
                    raise RuntimeError("Could not select IMAP folder")
                status, data = client.uid("search", None, "UNSEEN" if unread_only else "ALL")
                if status != "OK":
                    raise RuntimeError("IMAP search failed")
                results = []
                for uid in reversed((data[0] or b"").split()[-limit:]):
                    status, sizes = client.uid("fetch", uid, "(RFC822.SIZE)")
                    match = re.search(rb"RFC822\.SIZE\s+(\d+)", b" ".join(x for x in sizes if isinstance(x, bytes)))
                    if status != "OK" or not match or int(match[1]) > limits["message"]:
                        raise ValueError("Incoming email size is unavailable or exceeds the limit")
                    status, parts = client.uid("fetch", uid, f"(BODY.PEEK[]<0.{limits['message'] + 1}>)")
                    if status != "OK":
                        raise RuntimeError("IMAP fetch failed")
                    raw = next((part[1] for part in parts if isinstance(part, tuple)), None)
                    if raw is not None:
                        results.append(_parse(raw, uid.decode("ascii"), limits))
                        if mark_read:
                            status, _ = client.uid("store", uid, "+FLAGS", "(\\Seen)")
                            if status != "OK":
                                raise RuntimeError("Could not mark email as read")
                return results
        if protocol.lower() == "pop":
            if folder != "INBOX" or unread_only or mark_read:
                raise ValueError("POP does not support folders or read status")
            host, username, password = (self._setting("EMAIL_POP_" + key)
                                        for key in ("HOST", "USERNAME", "PASSWORD"))
            if not all((host, username, password)) or self._setting("EMAIL_POP_USE_SSL", True) is not True:
                raise ValueError("Configure POP credentials and SSL")
            client = poplib.POP3_SSL(host, int(self._setting("EMAIL_POP_PORT", 995)),
                timeout=timeout, context=ssl.create_default_context())
            try:
                client.user(username)
                client.pass_(password)
                sizes = {int(line.split()[0]): int(line.split()[1]) for line in client.list()[1]}
                results = []
                for entry in reversed(client.uidl()[1][-limit:]):
                    number, uid = entry.split(maxsplit=1)
                    number = int(number)
                    if number not in sizes or sizes[number] > limits["message"]:
                        raise ValueError("Incoming email size is unavailable or exceeds the limit")
                    client._putcmd(f"RETR {number}")
                    client._getresp()
                    raw = bytearray()
                    while True:
                        line = client.file.readline(min(limits["message"] + 3, 65536))
                        if line == b".\r\n":
                            break
                        if not line or not line.endswith(b"\n"):
                            raise ValueError("Invalid or oversized POP message line")
                        if line.startswith(b".."):
                            line = line[1:]
                        raw.extend(line)
                        if len(raw) > limits["message"]:
                            raise ValueError("Incoming email exceeds the message size limit")
                    results.append(_parse(bytes(raw), uid.decode("ascii"), limits))
                return results
            finally:
                client.close()
        raise ValueError("protocol must be 'imap' or 'pop'")

    async def receive_email(self, **kwargs):
        return await asyncio.to_thread(self.receive_email_sync, **kwargs)


def configure_email(app, queue=None, **queue_options):
    """Register email delivery on the queue used by the worker."""
    service = app.email
    if service.queue is not None:
        if queue is not None and queue is not service.queue or queue_options:
            raise ValueError("Email delivery is already configured")
        return service.queue
    if queue is not None and queue_options:
        raise ValueError("Pass a queue or queue options, not both")
    if queue is None:
        from .background import BackgroundQueue
        queue = BackgroundQueue(app.database, **queue_options)
    return service.configure_queue(queue)

