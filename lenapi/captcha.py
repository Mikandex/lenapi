"""Optional image and arithmetic CAPTCHA challenges."""

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import string
import time
from io import BytesIO

from pydantic import BaseModel

from .production_middleware import MemoryMiddlewareStore
from .response import HTTPException, JSONResponse, Response


class _MemoryCaptchaStore(MemoryMiddlewareStore):
    async def increment(self, key, window_seconds):
        with self._lock:
            value = self._read(key)
            if value is None:
                self._values[key] = (time.monotonic() + window_seconds, "1")
                return 1, window_seconds
            expires, _ = self._values[key]
            count = int(value) + 1
            self._values[key] = (expires, str(count))
            return count, max(1, math.ceil(expires - time.monotonic()))


class CaptchaVerification(BaseModel):
    captcha_id: str
    answer: str


class Captcha:
    """Create expiring challenges and consume each successful answer once.

    Image output is generated once per challenge. Use a shared security store
    and a shared secret for deployments with multiple workers.
    """

    def __init__(self, *, app=None, type="image", image_type="b4", length=6,
                 expires=300, max_attempts=3, secret=None):
        if type not in ("image", "arithmetic"):
            raise ValueError("type must be 'image' or 'arithmetic'")
        if image_type not in ("png", "jpeg", "base64", "b4"):
            raise ValueError("image_type must be 'png', 'jpeg', 'base64', or 'b4'")
        if isinstance(length, bool) or not isinstance(length, int) or not 4 <= length <= 8:
            raise ValueError("length must be an integer between 4 and 8")
        for name, value in (("expires", expires), ("max_attempts", max_attempts)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        store = getattr(app, "security_store", None)
        self.store = store if store is not None else _MemoryCaptchaStore()
        self.namespace = getattr(app, "project_namespace", None) or "default"
        secret = (secret or getattr(app, "captcha_secret", None)
                  or os.environ.get("LENAPI_CAPTCHA_SECRET"))
        if secret is None and store is not None:
            raise ValueError("Set LENAPI_CAPTCHA_SECRET to a shared secret of at least 32 bytes")
        if secret is None:
            secret = secrets.token_bytes(32)
        if isinstance(secret, str):
            secret = secret.encode()
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("CAPTCHA secret must contain at least 32 bytes")
        self.secret = secret
        self.type, self.image_type = type, "base64" if image_type == "b4" else image_type
        self.length, self.expires, self.max_attempts = length, expires, max_attempts

    def _digest(self, challenge_id, answer):
        return hmac.new(self.secret, f"{challenge_id}:{answer.strip()}".encode(),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _key(challenge_id):
        if not isinstance(challenge_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge_id):
            return None
        return "captcha:" + challenge_id

    def _render(self, answer):
        try:
            from PIL import Image, ImageDraw, ImageFont
        except ImportError as exc:
            raise RuntimeError("Install image support with pip install 'lenapi[captcha]'") from exc
        width, height = 320, 110
        image = Image.new("RGB", (width, height), "#f4f4f4")
        draw = ImageDraw.Draw(image)
        rng = random.SystemRandom()
        colors = ("#302044", "#193b56", "#71314e", "#35572d")
        for _ in range(650):
            draw.point((rng.randrange(width), rng.randrange(height)),
                       fill=rng.choice(("#a3a9b1", "#b9a6bc", "#98ada8")))
        font = ImageFont.load_default(size=38)
        spacing = (width - 24) / len(answer)
        for i, char in enumerate(answer):
            layer = Image.new("RGBA", (66, 66))
            ImageDraw.Draw(layer).text((33, 33), char, font=font,
                                       fill=rng.choice(colors), anchor="mm")
            layer = layer.rotate(rng.randint(-25, 25), resample=Image.Resampling.BICUBIC, expand=True)
            x = int(12 + (i + 0.5) * spacing - layer.width / 2)
            y = int(height / 2 + rng.randint(-7, 7) - layer.height / 2)
            image.paste(layer, (x, y), layer)
        draw = ImageDraw.Draw(image)
        for _ in range(3):
            phase = rng.uniform(0, math.tau)
            offset = rng.randint(25, 85)
            points = [(x, int(offset + 12 * math.sin(x / 35 + phase))) for x in range(width)]
            draw.line(points, fill="#9a9eae", width=1)
        output = BytesIO()
        image.save(output, format="JPEG" if self.image_type == "jpeg" else "PNG")
        return output.getvalue()

    async def create(self, *, image_url_prefix="/captcha/image"):
        challenge_id = secrets.token_urlsafe(32)
        key = self._key(challenge_id)
        question = None
        image = None
        if self.type == "image":
            groups = ("ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghjklmnpqrstuvwxyz", "23456789")
            characters = [secrets.choice(group) for group in groups]
            characters.extend(secrets.choice("".join(groups)) for _ in range(self.length - len(groups)))
            random.SystemRandom().shuffle(characters)
            answer = "".join(characters)
            image = base64.b64encode(await asyncio.to_thread(self._render, answer)).decode("ascii")
        else:
            a, b = secrets.randbelow(9) + 1, secrets.randbelow(9) + 1
            op = secrets.choice(("+", "-"))
            if op == "-" and a < b:
                a, b = b, a
            question = f"{a} {op} {b} = ?"
            answer = str(a + b if op == "+" else a - b)
        record = {"digest": self._digest(challenge_id, answer),
                  "expires": time.time() + self.expires, "image": image}
        await self.store.set(key, json.dumps(record), ttl=self.expires)
        result = {"captcha_id": challenge_id, "type": self.type, "expires_in": self.expires}
        if question is not None:
            result["question"] = question
        elif self.image_type == "base64":
            result["image"] = "data:image/png;base64," + image
        else:
            result["image_url"] = image_url_prefix.rstrip("/") + "/" + challenge_id
        return result

    async def image(self, captcha_id):
        key = self._key(captcha_id)
        raw = await self.store.get(key) if key else None
        record = json.loads(raw) if raw else None
        if not record or not record["image"] or record["expires"] <= time.time():
            raise HTTPException(404, "CAPTCHA image not found")
        if await self.store.get(key + ":used") is not None:
            raise HTTPException(404, "CAPTCHA image not found")
        media_type = "image/jpeg" if self.image_type == "jpeg" else "image/png"
        return Response(base64.b64decode(record["image"]), media_type=media_type,
                        headers={"Cache-Control": "no-store"})

    async def verify(self, *, captcha_id, answer):
        key = self._key(captcha_id)
        raw = await self.store.get(key) if key else None
        if raw is None:
            return False
        record = json.loads(raw)
        remaining = math.ceil(record["expires"] - time.time())
        if remaining <= 0:
            return False
        count, _ = await self.store.increment(key + ":attempts", remaining)
        if count > self.max_attempts or not isinstance(answer, str) or len(answer) > 32:
            return False
        if not hmac.compare_digest(record["digest"], self._digest(captcha_id, answer)):
            return False
        if await self.store.claim(key + ":used", remaining):
            return False
        await self.store.delete(key)
        return True

    def router(self, *, prefix="/captcha"):
        """Create routes for challenges, images and standalone verification."""
        from .application import Router
        api = Router(prefix=prefix, tag_name="CAPTCHA", throttle={"ip": "30/minute"})

        @api.get("/")
        async def challenge():
            return JSONResponse(await self.create(image_url_prefix=prefix.rstrip("/") + "/image"),
                                headers={"Cache-Control": "no-store"})

        @api.get("/image/{captcha_id}")
        async def image(captcha_id: str):
            return await self.image(captcha_id)

        @api.post("/verify")
        async def verify(payload: CaptchaVerification):
            valid = await self.verify(captcha_id=payload.captcha_id, answer=payload.answer)
            return JSONResponse({"verified": valid}, status_code=200 if valid else 400,
                                headers={"Cache-Control": "no-store"})

        return api
