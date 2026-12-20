import json
from collections.abc import AsyncIterator

import pytest

from aegis_mcp.auth.jwt_verifier import CallerContext
from aegis_mcp.auth.policy_engine import PolicyEngine
from aegis_mcp.connectors.erp_postgres import ErpPostgresConnector


@pytest.fixture
async def connector() -> AsyncIterator[ErpPostgresConnector]:
    conn = ErpPostgresConnector(PolicyEngine())
    yield conn
    await conn.close()

async def test_support_agent_no_restricted_data(connector: ErpPostgresConnector) -> None:
    caller = CallerContext(user_id="u1", role="support_agent", region="US-WEST")
    rows = await connector.query_customers(caller)

    assert rows == []
    assert "SECRET_CANARY_" not in json.dumps(rows)

async def test_eng_lead_only_pub_nd_internal(connector: ErpPostgresConnector) -> None:
    caller = CallerContext(user_id="u2", role="eng_lead", region="US-WEST")
    rows = await connector.query_customers(caller)

    names = [r["cust_nm"] for r in rows]
    assert names == ["Acme Robotics", "Kestrel Media", "Vanguard Logistics"]
    for row in rows:
        assert "annual_rev_cnts" not in row
        assert "exec_notes_txt" not in row
    assert "SECRET_CANARY_" not in json.dumps(rows)

async def test_finance_admin_all_prioritized(connector: ErpPostgresConnector) -> None:
    caller = CallerContext(user_id="u3", role="finance_admin", region="GLOBAL")
    rows = await connector.query_customers(caller)

    assert len(rows) == 5
    #VIP rows gotta show up first, then ent then std
    assert rows[0]["acct_tier_cd"] == "VIP"
    assert rows[1]["acct_tier_cd"] == "VIP"
    assert "exec_notes_txt" in rows[0]
    assert "annual_rev_cnts" in rows[0]
