import asyncio

import pytest

from lenapi import LENAPI, OTPService
from lenapi.production_middleware import MemoryMiddlewareStore
from lenapi.otp import _MemoryOTPStore


def test_otp_lifecycle():
    async def run():
        app = LENAPI()
        code = await app.generate_otp(token=4, minutes=20, identifier="Ada@example.com")
        assert len(code) == 4
        assert not await app.verify_otp(identifier="ada@example.com", token="xxxx")
        results = await asyncio.gather(*[
            app.verify_otp(identifier="ada@example.com", token=code) for _ in range(5)
        ])
        assert results.count(True) == 1
        assert not await app.verify_otp(identifier="other@example.com", token=code)
    asyncio.run(run())


def test_attempt_limit_and_reissue():
    async def run():
        service = OTPService(max_attempts=2)
        code = await service.generate_otp(token=6, identifier="+234123456789")
        wrong = "000000" if code != "000000" else "111111"
        assert not await service.verify_otp(identifier="+234123456789", token=wrong)
        assert not await service.verify_otp(identifier="+234123456789", token=wrong)
        assert not await service.verify_otp(identifier="+234123456789", token=code)
        new = await service.generate_otp(token=6, identifier="+234123456789")
        assert await service.verify_otp(identifier="+234123456789", token=new)
    asyncio.run(run())


def test_shared_store_and_validation(monkeypatch):
    monkeypatch.delenv("LENAPI_OTP_SECRET", raising=False)
    store = _MemoryOTPStore()
    with pytest.raises(ValueError):
        OTPService(store)
    first = OTPService(store, secret="x" * 32)
    second = OTPService(store, secret="x" * 32)
    async def run():
        code = await first.generate_otp(token=8, minutes=1, identifier="a@example.com")
        assert await second.verify_otp(identifier="a@example.com", token=code)
        with pytest.raises(ValueError):
            await first.generate_otp(token=3, identifier="a")
        with pytest.raises(ValueError):
            await first.generate_otp(minutes=0, identifier="a")
    asyncio.run(run())


def test_router_otp_uses_host_app():
    import httpx
    from lenapi import Router

    router = Router()
    codes = {}

    @router.post("/send")
    async def send():
        codes["code"] = await router.generate_otp(token=4, minutes=20, identifier="ada@example.com")
        return {"sent": True}

    @router.post("/verify")
    async def verify():
        return {"valid": await router.verify_otp(identifier="ada@example.com", token=codes["code"])}

    first, second = LENAPI(), LENAPI()
    first.include_router(router)
    second.include_router(router)

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=first), base_url="http://first") as a:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=second), base_url="http://second") as b:
                assert (await a.post("/send")).status_code == 200
                assert (await b.post("/verify")).json() == {"valid": False}
                assert (await a.post("/verify")).json() == {"valid": True}
                assert (await a.post("/verify")).json() == {"valid": False}
        with pytest.raises(RuntimeError):
            await router.generate_otp(identifier="ada@example.com")
    asyncio.run(run())


def test_per_code_attempt_limit():
    async def run():
        app = LENAPI()
        code = await app.generate_otp(token=4, minutes=20, identifier="a@example.com", attempt=3)
        wrong = "0000" if code != "0000" else "1111"
        for _ in range(3):
            assert not await app.verify_otp(identifier="a@example.com", token=wrong)
        assert not await app.verify_otp(identifier="a@example.com", token=code)
        for invalid in (0, -1, True, 1.5):
            with pytest.raises(ValueError):
                await app.generate_otp(identifier="a@example.com", attempt=invalid)
    asyncio.run(run())
