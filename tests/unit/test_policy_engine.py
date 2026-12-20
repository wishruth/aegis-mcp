from typing import Any, cast

import pytest

from aegis_mcp.auth.jwt_verifier import CallerContext
from aegis_mcp.auth.policy_engine import PolicyEngine


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine()

def test_support_agent_policy(engine: PolicyEngine) -> None:
    caller = CallerContext(user_id="u1", role="support_agent", region = "US-WEST")
    policy = engine.build_erp_policy(caller)

    assert "annual_rev_cnts" not in policy.allowed_columns
    assert "exec_notes_txt" not in policy.allowed_columns
    assert "acct_stat_flg = 'A'" in policy.where_clauses
    assert "conf_lvl_cd = 'PUBLIC'" in policy.where_clauses
    assert "region_cd = :region" in policy.where_clauses
    assert policy.params == {"region": "US-WEST"}

def test_eng_lead_policy(engine: PolicyEngine) -> None:
    caller = CallerContext(user_id = "u2", role = "eng_lead", region = "US-WEST")
    policy = engine.build_erp_policy(caller)

    assert "annual_rev_cnts" not in policy.allowed_columns
    assert "exec_notes_txt" not in policy.allowed_columns
    assert "conf_lvl_cd" in policy.allowed_columns
    assert "acct_stat_flg = 'A'" in policy.where_clauses
    assert "conf_lvl_cd IN ('PUBLIC', 'INTERNAL')" in policy.where_clauses
    assert policy.params == {}

def test_finance_admin_policy(engine: PolicyEngine) -> None:
    caller = CallerContext(user_id = "u3", role = "finance_admin", region = "GLOBAL")
    policy = engine.build_erp_policy(caller)

    assert "annual_rev_cnts" in policy.allowed_columns
    assert "exec_notes_txt" in policy.allowed_columns
    assert "acct_stat_flg" in policy.allowed_columns
    assert policy.where_clauses == ()
    assert policy.params == {}

def test_unknown_role_fails_closed(engine: PolicyEngine) -> None:
    bad_caller = CallerContext(user_id="u4", role=cast(Any, "super_admin"), region="US-WEST")
    with pytest.raises(PermissionError):
        engine.build_erp_policy(bad_caller)


@pytest.mark.parametrize(
    ("role", "action", "expected"),
    [
        ("support_agent", "refund", False),
        ("eng_lead", "refund", False),
        ("finance_admin", "refund", True),
        ("support_agent", "issue_escalation", False),
        ("eng_lead", "issue_escalation", True),
        ("finance_admin", "issue_escalation", True),
        ("finance_admin", "delete_database", False),
        ("finanace_admin", "Refund", False),
    ],
) 
def test_can_approve_mutation(
    engine: PolicyEngine,
    role: Any,
    action: str,
    expected: bool,
) -> None:
    caller = CallerContext(user_id="u_test", role=role, region = "US-WEST")
    assert engine.can_approve_mutation(caller, action) is expected
