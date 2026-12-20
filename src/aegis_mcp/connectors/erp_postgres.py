import os
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from aegis_mcp.auth.jwt_verifier import CallerContext
from aegis_mcp.auth.policy_engine import PolicyEngine

DEFAULT_DATABASE_URL = "postgresql+asyncpg://aegis_admin:aegis_dev_password@localhost:5432/legacy_erp"

class ErpPostgresConnector:
    """Async PostgreSQL connector that enforces PolicyEngine boundaries pre-retrieval."""

    def __init__(
            self,
            policy_engine: PolicyEngine,
            database_url: str | None = None, 
    ) -> None:
        self.policy_engine = policy_engine
        self ._engine: AsyncEngine = create_async_engine(
            database_url or os.getenv("AEGIS_ERP_DATABASE_URL", DEFAULT_DATABASE_URL),
            pool_pre_ping=True,
        )

    async def query_customers(
            self,
            caller: CallerContext,
            search_term: str | None = None,
            limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Query t_cust_mstr strictly within the caller's ErpQueryPolicy."""
        policy = self.policy_engine.build_erp_policy(caller)

        #1 need to build select only from policy column allowed list
        columns_sql = ", ".join(policy.allowed_columns)

        #2 combine mando where clauses from policy with optional user search 
        where_parts = list(policy.where_clauses)
        params: dict[str, Any] = dict(policy.params)

        if search_term:
            where_parts.append("cust_nm ILIKE :search")
            params["search"] = f"%{search_term}%"

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""

        #3 address the queue thing from logic. VIP, then ENT, then STD based on level of customer
        order_sql = """
        
            ORDER BY CASE acct_tier_cd
                WHEN 'VIP' THEN 1
                WHEN 'ENT' THEN 2
                WHEN 'STD' THEN 3
                ELSE 4
            END, cust_id ASC
        """

        params["limit"] = max(1, min(limit, 100))

        query = text(
            f"SELECT {columns_sql} FROM t_cust_mstr {where_sql} {order_sql} LIMIT :limit"
        )

        async with self._engine.connect() as conn:
            result = await conn.execute(query, params)
            return [dict(row) for row in result.mappings().all()]

    async def close(self) -> None:
        """ Get rid of the connection pool"""
        await self._engine.dispose()



