"""Exercise CAPTCHA routes through the ASGI application."""

import asyncio
import base64
import json
import time
from types import SimpleNamespace
from io import BytesIO

import httpx
import pytest

from lenapi import LENAPI
from lenapi.captcha import Captcha


def test_namespaced_database_security_store(tmp_path):
    from lenapi import Database
    from lenapi.security_store import DatabaseSecurityStore

    database = Database(f"sqlite:///{tmp_path / 'security.sqlite3'}")
    try:
        store = DatabaseSecurityStore(database.engine, namespace="sample")
        assert store.table.name == "sample_lenapi_security_store"
        store.table.create(database.engine)
        assert asyncio.run(store.increment("test", 60))[0] == 1
    finally:
        database.close()


def test_default_b4_uses_project_secret():
    app = LENAPI(settings=SimpleNamespace(
        SECRET_KEY="s" * 32, DATABASE_URL="sqlite:///:memory:",
        ACTIVATE_ASYNC=False, SECURITY_STORAGE="memory", TOKEN={"SECRET_KEY": "s" * 32},
    ))
    captcha = Captcha(app=app)
    assert captcha.image_type == "base64"
    assert captcha.secret == b"s" * 32
    assert Captcha(app=app, image_type="b4", secret="t" * 32).secret == b"t" * 32


def test_image_answers_mix_character_types_and_are_case_sensitive():
    captcha = Captcha(secret=b"x" * 32)
    captured = []

    def render(answer):
        captured.append(answer)
        return b"image"

    captcha._render = render

    async def run():
        for _ in range(10):
            challenge = await captcha.create()
            answer = captured[-1]
            assert any(c.isupper() for c in answer)
            assert any(c.islower() for c in answer)
            assert any(c.isdigit() for c in answer)
            assert not await captcha.verify(captcha_id=challenge["captcha_id"], answer=answer.swapcase())
            assert await captcha.verify(captcha_id=challenge["captcha_id"], answer=answer)

    asyncio.run(run())


@pytest.mark.parametrize("image_type", ["png", "jpeg", "base64"])
def test_image_challenge_routes(image_type):
    image = pytest.importorskip("PIL.Image")
    app = LENAPI()
    captcha = Captcha(app=app, type="image", image_type=image_type, secret=b"x" * 32)
    answers = {}
    original_digest = captcha._digest

    def capture_digest(challenge_id, answer):
        answers[challenge_id] = answer
        return original_digest(challenge_id, answer)

    captcha._digest = capture_digest
    app.include_router(captcha.router())

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/captcha/")
            assert response.status_code == 200, response.text
            challenge = response.json()
            assert response.headers["cache-control"] == "no-store"
            if image_type == "base64":
                data = base64.b64decode(challenge["image"].split(",", 1)[1])
            else:
                response = await client.get(challenge["image_url"])
                assert response.status_code == 200
                assert response.headers["content-type"] == "image/" + image_type
                data = response.content
            with image.open(BytesIO(data)) as rendered:
                assert rendered.size == (320, 110)
                assert rendered.format == ("JPEG" if image_type == "jpeg" else "PNG")
            payload = {"captcha_id": challenge["captcha_id"], "answer": answers[challenge["captcha_id"]]}
            assert (await client.post("/captcha/verify", json=payload)).status_code == 200
            assert (await client.post("/captcha/verify", json=payload)).status_code == 400
            if image_type != "base64":
                assert (await client.get(challenge["image_url"])).status_code == 404

    asyncio.run(run())


def test_arithmetic_routes_and_expiration():
    app = LENAPI()
    captcha = Captcha(app=app, type="arithmetic", secret=b"x" * 32)
    app.include_router(captcha.router())

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            challenge = (await client.get("/captcha/")).json()
            a, op, b, *_ = challenge["question"].split()
            answer = int(a) + int(b) if op == "+" else int(a) - int(b)
            response = await client.post("/captcha/verify", json={"captcha_id": challenge["captcha_id"], "answer": str(answer)})
            assert response.status_code == 200
            assert (await client.get("/captcha/image/invalid")).status_code == 404
            expired = await captcha.create()
            key = "captcha:" + expired["captcha_id"]
            record = json.loads(await captcha.store.get(key))
            record["expires"] = time.time() - 1
            await captcha.store.set(key, json.dumps(record), ttl=30)
            assert not await captcha.verify(captcha_id=expired["captcha_id"], answer="1")

    asyncio.run(run())
