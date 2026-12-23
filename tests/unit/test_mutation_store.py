from collections.abc import AsyncIterator

import pytest

from aegis_mcp.auth.jwt_verifier import CallerContext
from aegis_mcp.auth.policy_engine import PolicyEngine
from aegis_mcp.mutations.store import MutationError, MutationStore


@pytest.fixture
async def store() -> AsyncIterator[MutationStore]:
    mutation_store = MutationStore(PolicyEngine())
    await mutation_store.ensure_schema()
    yield mutation_store
    await mutation_store.close()

async def test_stage_plus_approve_refund(store: MutationStore) -> None:
    support = CallerContext(user_id="support_1", role="support_agent", region="US-WEST")
    finance = CallerContext(user_id="finance_1", role="finance_admin", region="GLOBAL")

    staged = await store.stage_mutation(
        caller=support,
        action_type="refund",
        payload={"cust_id": 1001, "amount_cents": 5000, "reason": "duplicate_charge"},
    )
    assert staged.status == "PENDING"

    executed = await store.approve_mutation(caller=finance, mutation_id=staged.mutation_id)
    assert executed.status == "EXECUTED"
    assert executed.approved_by == "finance_1"

    # re-approving already executed mutation gotta fail - idempotency
    with pytest.raises(MutationError, match="cannot be approved"):
        await store.approve_mutation(caller=finance, mutation_id=staged.mutation_id)

async def test_unauthorized_role_cant_approve_refund(store: MutationStore) -> None:
    support = CallerContext(user_id="support_1", role="support_agent", region="US-WEST")
    eng = CallerContext(user_id="eng_1", role="eng_lead", region="US-WEST")

    staged = await store.stage_mutation(
        caller=support,
        action_type="refund",
        payload={"cust_id": 1002, "amount_cents": 2500},
    )

    with pytest.raises(PermissionError, match = "not authorized"):
        await store.approve_mutation(caller=eng, mutation_id=staged.mutation_id)

async def test_self_approval_blocked(store: MutationStore) -> None:
    finance = CallerContext(user_id="finance_1", role="finance_admin", region="GLOBAL")

    staged = await store.stage_mutation(
        caller = finance,
        action_type="refund",
        payload={"cust_id": 1003, "amount_cents": 9900},
    )

    with pytest.raises(PermissionError, match="Self-approval is prohibited"):
        await store.approve_mutation(caller=finance, mutation_id=staged.mutation_id)
