from typing import Any

import structlog
from mcp.server.mcpserver import MCPServer

from aegis_mcp.auth.jwt_verifier import AuthError, verify_jwt
from aegis_mcp.connectors.erp_postgres import ErpPostgresConnector

logger = structlog.get_logger(__name__)

def register_read_tools(mcp: MCPServer, erp_connector: ErpPostgresConnector) -> None:
    """Register authenticated read-only MCP tools on the server."""
    
    @mcp.tool()
    async def query_erp_customers(
        auth_token: str,
        search_term: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """ Query cust recs from legacy erp within caller rbac policy
        
        Args:
            auth_token: signed jwt, identifies caller role + region
            search_term: optional case sensitive substr filter on cust nm
            limit: max num of rows to return (1-100)
        """
        try:
            caller = verify_jwt(auth_token)
        except AuthError as exc:
            logger.warning("erp_query_auth_failed", reason=str(exc))
            return {"status": "error", "error": f"Authentication failed: {exc}"}

        try:
            rows = await erp_connector.query_customers(
                caller=caller,
                search_term=search_term,
                limit=limit,
            )
        except PermissionError as exc:
            logger.warning(
                "erp_query_denied",
                user_id=caller.user_id,
                role=caller.role,
                reason=str(exc),
            )
            return {"status": "error", "error": str(exc)}

        logger.info(
            "erp_query_succeeded",
            user_id=caller.user_id,
            role=caller.role,
            region=caller.region,
            row_count=len(rows),
        )

        return {
            "status": "ok",
            "caller_role": caller.role,
            "row_count": len(rows),
            "customers": rows,
        }