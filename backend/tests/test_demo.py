import httpx
import pytest

from app import demo
from app.core.config import get_settings


async def test_a_visitor_can_look_around_but_not_reach_out(app, monkeypatch):
    await demo.fill_workspace()
    await demo.fill_workspace()  # a second start on the same data changes nothing
    async with httpx.AsyncClient(transport=httpx.ASGITransport(demo.demo_app()), base_url="http://localhost:5173/api/v1") as visitor:
        signed_in = (await visitor.post("/auth/demo", json={})).json()["data"]
        assert signed_in["roles"] == ["org_owner"] and not signed_in["mfa_enrollment_required"]
        visitor.headers["Authorization"] = f"Bearer {signed_in['access_token']}"
        cases = (await visitor.get("/incidents")).json()["data"]
        assert cases
        for method, path in (("POST", "/integrations"), ("POST", "/auth/register"), ("POST", "/auth/mfa/enroll"), ("POST", "/api-guardian/scans"), ("PATCH", f"/organizations/{demo.ORG}"),
                             ("POST", f"/incidents/{cases[0]['id']}/evidence"), ("DELETE", f"/assets/{demo.ORG}"), ("POST", "/auth/demo/../register"), ("POST", "/soar/actions")):  # fmt: skip
            refused = await visitor.request(method, path, json={})
            assert refused.status_code == 403 and refused.json()["error"]["code"] == "DEMO_ONLY", path
        assert (await visitor.post("/notifications/read-all")).status_code == 200


def test_the_demo_never_starts_in_production(monkeypatch):
    monkeypatch.setattr(get_settings(), "app_env", "staging")
    with pytest.raises(RuntimeError):
        demo.demo_app()
