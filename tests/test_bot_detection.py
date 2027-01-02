import asyncio

import httpx
import pytest

from lenapi import BotDetectionMiddleware, LENAPI, Request, classify_user_agent
from lenapi.captcha import Captcha


def make_app(**options):
    app = LENAPI()
    captcha = Captcha(app=app, type="arithmetic", secret="s" * 32)
    app.include_router(captcha.router())

    @app.post("/login")
    async def login(request: Request):
        data = await request.json()
        return {"email": data.get("email")}

    app.add_middleware(BotDetectionMiddleware, captcha=captcha, protected_paths=["/login"], **options)
    return app, captcha


def test_challenge_verify_and_replay_request_body():
    app, captcha = make_app(windows=[(60, 2, 40)], hard_limits={}, strict_limits={})

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.post("/login", json={"email": "a@example.com"})).status_code == 200
            response = await client.post("/login", json={"email": "a@example.com"})
            assert response.status_code == 403 and response.json()["captcha_required"]
            challenge = await captcha.create()
            a, op, b, *_ = challenge["question"].split()
            answer = str(int(a) + int(b) if op == "+" else int(a) - int(b))
            payload = {"email": "a@example.com", "captcha_id": challenge["captcha_id"], "answer": answer}
            response = await client.post("/login", json=payload)
            assert response.status_code == 200 and response.json()["email"] == "a@example.com"
            assert (await client.post("/login", json=payload)).status_code == 400

    asyncio.run(run())


def test_failed_challenges_restrict_and_hard_limit_is_independent():
    app, _ = make_app(windows=[(60, 1, 70)], hard_limits={}, strict_limits={})
    limited, _ = make_app(windows=[(60, 100, 25)], hard_limits={60: 2}, strict_limits={})

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            for _ in range(2):
                response = await client.post("/login", json={"captcha_id": "invalid", "answer": "wrong"})
                assert response.status_code == 400
            response = await client.post("/login", json={})
            assert response.status_code == 429 and "retry-after" in response.headers
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=limited), base_url="http://test") as client:
            assert (await client.post("/login", json={})).status_code == 200
            assert (await client.post("/login", json={})).status_code == 200
            response = await client.post("/login", json={})
            assert response.status_code == 429 and "retry-after" in response.headers

    asyncio.run(run())


def test_invalid_configuration():
    with pytest.raises(ValueError):
        BotDetectionMiddleware(None, captcha=None, protected_paths=[], challenge_threshold=90, block_threshold=80)


def test_strict_limits_and_unprotected_routes():
    app, _ = make_app(windows=[(60, 1, 70)], hard_limits={}, strict_limits={60: 1})

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.get("/captcha/")).status_code == 200
            assert (await client.post("/login", json={})).status_code == 403
            response = await client.post("/login", json={})
            assert response.status_code == 429
            assert response.json()["detail"] == "Rate limit exceeded"

    asyncio.run(run())


@pytest.mark.parametrize(("header", "name", "category"), [
    ("Mozilla/5.0 (compatible; Googlebot/2.1)", "Googlebot", "search_crawler"),
    ("Googlebot-Image/1.0", "Googlebot-Image", "search_crawler"),
    ("gptbot/1.2", "GPTBot", "ai_crawler"),
    ("python-requests/2.32", "python-requests", "http_client"),
    ("Mozilla/5.0 Chrome/145", None, "unknown"),
    ("GooglebotFake/1.0", None, "unknown"),
    (None, None, "missing"),
])
def test_agent_classification(header, name, category):
    assert classify_user_agent(header) == {"name": name, "category": category, "verified": False}


@pytest.mark.parametrize("enabled", [True, False])
def test_agent_state_is_informational(enabled):
    app = LENAPI()
    captcha = Captcha(app=app, type="arithmetic", secret="s" * 32)

    @app.post("/login")
    async def login(request: Request):
        return {"agent": request.state.get("bot_user_agent"),
                "risk": request.state.get("bot_risk_score")}

    app.add_middleware(BotDetectionMiddleware, captcha=captcha, protected_paths=["/login"],
                       detect_user_agents=enabled)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post("/login", headers={"User-Agent": "Googlebot/2.1"}, json={})
            assert response.status_code == 200
            assert response.json()["risk"] == 0
            assert (response.json()["agent"] is not None) == enabled

    asyncio.run(run())


def test_captcha_is_optional_and_strict_limits_still_apply():
    app = LENAPI()

    @app.post("/login")
    async def login(request: Request):
        return {"strict": request.state["bot_strict"]}

    app.add_middleware(BotDetectionMiddleware, protected_paths=["/login"],
                       windows=[(60, 1, 40)], hard_limits={}, strict_limits={60: 2})

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            for _ in range(2):
                response = await client.post("/login", json={})
                assert response.status_code == 200 and response.json()["strict"]
            response = await client.post("/login", json={})
            assert response.status_code == 429
            assert response.json()["detail"] == "Rate limit exceeded"

    asyncio.run(run())
