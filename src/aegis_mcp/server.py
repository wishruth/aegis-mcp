from mcp.server.mcpserver import MCPServer

from aegis_mcp.auth.policy_engine import PolicyEngine
from aegis_mcp.connectors.erp_postgres import ErpPostgresConnector
from aegis_mcp.mutations.store import MutationStore
from aegis_mcp.tools.mutation_tools import register_mutation_tools
from aegis_mcp.tools.read_tools import register_read_tools

mcp = MCPServer("AegisMCP")

policy_engine = PolicyEngine()
erp_connector = ErpPostgresConnector(policy_engine=policy_engine)
register_read_tools(mcp, erp_connector)
mutation_store = MutationStore(policy_engine=policy_engine)
register_mutation_tools(mcp, mutation_store)


@mcp.tool()
def health_check() -> dict[str, str]:
    """Verify the AegisMCP gateway is running."""
    return {
        "status": "ok",
        "service": "aegis-mcp",
        "mode": "stateless",
    }

def main() -> None:
    mcp.run(transport="streamable-http")

if __name__ == "__main__":
    main()