import asyncio

import httpx
import pytest

from lenapi import LENAPI, Router, RedirectResponse


def test_redirect_routes():
    app = LENAPI()
    router = Router(prefix="/api")
    @app.get("/old")
    def old():
        return RedirectResponse("/api/new?name=A%20B")
    @router.get("/new")
    def new():
        return {"ok": True}
    @router.post("/external")
    def external():
        return RedirectResponse("https://example.com/path", status_code=303)
    app.include_router(router)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            response = await c.get("/old")
            assert response.status_code == 307
            assert response.headers["location"] == "/api/new?name=A%20B"
            assert (await c.get("/old", follow_redirects=True)).json() == {"ok": True}
            response = await c.post("/api/external")
            assert response.status_code == 303
            assert response.headers["location"] == "https://example.com/path"
    asyncio.run(run())


@pytest.mark.parametrize("url", ["", "//evil.example", "javascript:alert(1)", "/x\r\nInjected: yes",
                                  "https://user:pass@example.com", "relative"])
def test_invalid_redirect(url):
    with pytest.raises(ValueError):
        RedirectResponse(url)


def test_invalid_status():
    with pytest.raises(ValueError):
        RedirectResponse("/", status_code=200)
