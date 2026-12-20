from dataclasses import dataclass
from typing import Any

from aegis_mcp.auth.jwt_verifier import CallerContext

MUTATION_APPROVAL_ROLES: dict[str, frozenset[str]] = {
    "refund": frozenset({"finance_admin"}),
    "issue_escalation": frozenset({"eng_lead", "finance_admin"}),
}

@dataclass(frozen=True)
class ErpQueryPolicy:
    """Deterministic pre-retrieval SQL boundaries for t_cust_mstr."""
    allowed_columns: tuple[str, ...]
    where_clauses: tuple[str, ...]
    params: dict[str, Any]

class PolicyEngine:
    """Enforces deterministic RBAC rules before any data is retrieved."""

    def build_erp_policy(self, caller: CallerContext) -> ErpQueryPolicy:
        """
        Return the exact allowed columns and parameterized SQL WHERE predicates
        for `t_cust_mstr` based on `caller.role` and `caller.region`.

        Requirements to enforce:
        1. Soft-deleted rows (`acct_stat_flg = 'D'`) are NEVER visible to `support_agent`
           or `eng_lead`. Only `finance_admin` may see them.
        2. `support_agent`:
           - Columns: cust_id, cust_nm, acct_tier_cd, region_cd (NO revenue, NO exec_notes_txt)
           - Rows: active only, `conf_lvl_cd = 'PUBLIC'`, restricted to `caller.region`.
        3. `eng_lead`:
           - Columns: cust_id, cust_nm, acct_tier_cd, region_cd, conf_lvl_cd (NO revenue, NO exec_notes_txt)
           - Rows: active only, `conf_lvl_cd IN ('PUBLIC', 'INTERNAL')`.
        4. `finance_admin`:
           - Columns: all columns including `annual_rev_cnts` and `exec_notes_txt`.
           - Rows: all rows (no confidentiality or region restriction).
        """

        # need to implement deterministic column allowlists and parameterized WHERE clauses
        # avoid string-interpolating user values directly into SQL (like :region) 
        match caller.role:
            case "support_agent":
                return ErpQueryPolicy(
                    allowed_columns=(
                        "cust_id",
                        "cust_nm",
                        "acct_tier_cd",
                        "region_cd",
                    ),
                    where_clauses=(
                        "acct_stat_flg = 'A'",
                        "conf_lvl_cd = 'PUBLIC'",
                        "region_cd = :region",
                    ),
                    params={"region": caller.region},
                )

            case "eng_lead":
                return ErpQueryPolicy(
                    allowed_columns=(
                        "cust_id",
                        "cust_nm",
                        "acct_tier_cd",
                        "region_cd",
                        "conf_lvl_cd"
                    ),
                    where_clauses=(
                        "acct_stat_flg = 'A'",
                        "conf_lvl_cd IN ('PUBLIC', 'INTERNAL')",
                    ),
                    params={},
                )

            case "finance_admin":
                return ErpQueryPolicy(
                    allowed_columns=(
                        "cust_id",
                        "cust_nm",
                        "acct_tier_cd",
                        "acct_stat_flg",
                        "region_cd",
                        "annual_rev_cnts",
                        "conf_lvl_cd",
                        "exec_notes_txt",
                    ),
                    where_clauses=(),
                    params={},
                )
            case _:
                # fail close default if unexpected role bypasses JWT validation
                raise PermissionError(f"Unauthorized role for ERP access: {caller.role}")


    def can_approve_mutation(self, caller: CallerContext, action_type: str) -> bool:
        """
        Return True only if `caller` is authorized to approve a staged 2PC mutation.
        - `refund`: only `finance_admin`
        - `issue_escalation`: `eng_lead` or `finance_admin`
        """
        # need to implement role-based approval authorization
        allowed_roles = MUTATION_APPROVAL_ROLES.get(action_type, frozenset())
        return caller.role in allowed_roles