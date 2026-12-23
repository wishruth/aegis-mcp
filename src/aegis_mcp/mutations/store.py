import json
import os
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from aegis_mcp.auth.jwt_verifier import CallerContext
from aegis_mcp.auth.policy_engine import PolicyEngine

DEFAULT_DATABASE_URL = "postgresql+asyncpg://aegis_admin:aegis_dev_password@localhost:5432/legacy_erp"
ALLOWED_ACTIONS: set[str] = {'refund', 'issue_escalation'}

@dataclass(frozen=True)
class StagedMutation:
    mutation_id: str
    action_type: str
    payload: dict[str, Any]
    status: str
    proposed_by: str
    proposed_role: str
    approved_by: str | None
    created_at: datetime
    executed_at: datetime | None

class MutationError(Exception):
    """Raised when a mutation is invalid, missing, or already processed."""

class MutationStore:
    """Two-phase commit store for staging and approving high-impact mutations."""

    def __init__(
            self,
            policy_engine: PolicyEngine,
            database_url: str | None = None,
    ) -> None:
        self.policy_engine = policy_engine
        self._engine: AsyncEngine = create_async_engine(
            database_url or os.getenv("AEGIS_ERP_DATABASE_URL", DEFAULT_DATABASE_URL),
            pool_pre_ping = True,
        )

    async def ensure_schema(self) -> None:
        """Create the staged mutations table if it does not exist."""
        ddl = text(
            """
            CREATE TABLE IF NOT EXISTS t_staged_mutations (
                mutation_id   TEXT PRIMARY KEY,
                action_type   TEXT NOT NULL,
                payload_json  JSONB NOT NULL,
                status        TEXT NOT NULL DEFAULT 'PENDING',
                proposed_by   TEXT NOT NULL,
                proposed_role TEXT NOT NULL,
                approved_by   TEXT,
                created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                executed_at   TIMESTAMPTZ
            )
            """
        )
        async with self._engine.begin() as conn:
            await conn.execute(ddl)


    async def stage_mutation(
            self, 
            caller: CallerContext,
            action_type: str,
            payload: dict[str, Any],
    ) -> StagedMutation:
        """ first stage mutation in pending state for approval first"""
        if action_type not in ALLOWED_ACTIONS:
            raise MutationError(f"Unsupported mutation action: '{action_type}'")

        mutation_id = str(uuid.uuid4())
        now = datetime.now(UTC)

        insert_sql = text(
            """
            INSERT INTO t_staged_mutations (
                mutation_id, action_type, payload_json, status,
                proposed_by, proposed_role, created_at
            )
            VALUES (
                :mutation_id, :action_type, CAST(:payload_json AS JSONB), 'PENDING',
                :proposed_by, :proposed_role, :created_at
            )
            """
        )
        async with self._engine.begin() as conn:
            await conn.execute(
                insert_sql,
                {
                    "mutation_id": mutation_id,
                    "action_type": action_type,
                    "payload_json": json.dumps(payload),
                    "proposed_by": caller.user_id,
                    "proposed_role": caller.role,
                    "created_at": now,
                },
            )

        return StagedMutation(
            mutation_id=mutation_id,
            action_type=action_type,
            payload=payload,
            status='PENDING',
            proposed_by=caller.user_id,
            proposed_role=caller.role,
            approved_by=None,
            created_at=now,
            executed_at=None,
        )

    async def approve_mutation(
            self, 
            caller: CallerContext,
            mutation_id: str,
    ) -> StagedMutation:
        """ step2, auto verify rbac + seperation of duties & execute"""
        async with self._engine.begin() as conn:
            row = (
                await conn.execute(
                    text(
                        """
                        SELECT mutation_id, action_type, payload_json, status,
                               proposed_by, proposed_role, approved_by,
                               created_at, executed_at
                        FROM t_staged_mutations
                        WHERE mutation_id = :mutation_id
                        FOR UPDATE
                        """
                    ),
                    {"mutation_id": mutation_id},
                )
            ).mappings().first()

            if row is None:
                raise MutationError(f"Mutation '{mutation_id}' not found.")

            if row["status"] != "PENDING":
                raise MutationError(
                    f"Mutation '{mutation_id}' cannot be approved (status={row['status']})."
                )

            # 1 - role-based approval check first
            if not self.policy_engine.can_approve_mutation(caller, row["action_type"]):
                raise PermissionError(
                    f"Role '{caller.role}' is not authorized to approve '{row['action_type']}'."
                )

            # 2- Sep. of duties - proposer can't approve their own mutation
            if row["proposed_by"] == caller.user_id:
                raise PermissionError("Self-approval is prohibited.")
            
            executed_at = datetime.now(UTC)
            await conn.execute(
                text(
                    """
                    UPDATE t_staged_mutations
                    SET status = 'EXECUTED',
                        approved_by = :approved_by,
                        executed_at = :executed_at
                    WHERE mutation_id = :mutation_id
                    """
                ),
                {
                    "approved_by": caller.user_id,
                    "executed_at": executed_at,
                    "mutation_id": mutation_id,
                }
            )

            return StagedMutation(
                mutation_id=row["mutation_id"],
                action_type=row["action_type"],
                payload=dict(row["payload_json"]),
                status='EXECUTED',
                proposed_by=row["proposed_by"],
                proposed_role=row["proposed_role"],
                approved_by=caller.user_id,
                created_at=row["created_at"],
                executed_at=executed_at,
            )

    async def close(self) -> None:
        await self._engine.dispose()
