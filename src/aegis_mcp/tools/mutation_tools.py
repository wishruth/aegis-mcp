from typing import Any

import structlog
from mcp.server.mcpserver import MCPServer

from aegis_mcp.auth.jwt_verifier import AuthError, verify_jwt
from aegis_mcp.mutations.store import MutationError, MutationStore

logger = structlog.get_logger(__name__)

def register_mutation_tools(mcp: MCPServer, mutation_store: MutationStore) -> None:
    """Registering mutation staging and approval tools on server"""

    @mcp.tool()
    async def propose_mutation(
        auth_token: str,
        action_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """ First step - stage high impact mutation in pending state for approval
        Args:
            auth_token: Signed JWT identifying the proposing caller.
            action_type: Mutation type ('refund' or 'issue_escalation').
            payload: Structured JSON payload describing the requested change.
        """
        try:
            caller = verify_jwt(auth_token)
        except AuthError as exc:
            logger.warning("mutation_propose_auth_failed", reason = str(exc))
            return {"status": "error", "error": f"Authentication failed: {exc}"}

        try:
            await mutation_store.ensure_schema()
            staged = await mutation_store.stage_mutation(
                caller=caller,
                action_type=action_type,
                payload=payload,
            )
        except MutationError as exc:
            logger.warning(
                "mutation_propose_rejected",
                user_id=caller.user_id,
                action_type=action_type,
                reason=str(exc),
            )
            return {"status": "error", "error": str(exc)}

        logger.info(
            "mutation_staged",
            mutation_id=staged.mutation_id,
            action_type=staged.action_type,
            proposed_by=staged.proposed_by,
            proposed_role=staged.proposed_role,
        )

        return{
            "status": "ok",
            "mutation_id": staged.mutation_id,
            "action_type": staged.action_type,
            "mutation_status": staged.status,
            "proposed_by": staged.proposed_by,
        }

    @mcp.tool()
    async def approve_mutation(
        auth_token: str,
        mutation_id: str,
    ) -> dict[str, Any]:
        """ step 2 - verify rbac, sep of duties, execute atomically
        Args:
            auth_token: Signed JWT identifying the approving caller
            mutation_id: UUID of the PENDING staged mutation to approve.
        """

        try:
            caller = verify_jwt(auth_token)
        except AuthError as exc:
            logger.warning("mutation_approve_auth_failed", reason=str(exc))
            return {"status": "error", "error": f"Authentication failed: {exc}"}

        try:
            executed = await mutation_store.approve_mutation(
                caller=caller,
                mutation_id=mutation_id,
            )
        except (PermissionError, MutationError) as exc:
            logger.warning(
                "mutation_approve_denied",
                mutation_id=mutation_id,
                user_id=caller.user_id,
                role=caller.role,
                reason=str(exc),
            )
            return {"status": "error", "error": str(exc)}

        logger.info(
            "mutation_executed",
            mutation_id=executed.mutation_id,
            action_type=executed.action_type,
            proposed_by=executed.proposed_by,
            approved_by=executed.approved_by,
        )

        return {
            "status": "ok",
            "mutation_id": executed.mutation_id,
            "action_type": executed.action_type,
            "mutation_status": executed.status,
            "approved_by": executed.approved_by,
            "executed_at": executed.executed_at.isoformat() if executed.executed_at else None, 
        }

