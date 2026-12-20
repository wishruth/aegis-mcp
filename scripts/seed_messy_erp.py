import asyncio
import os
import asyncpg

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://aegis_admin:aegis_dev_password@localhost:5432/legacy_erp",
)

SCHEMA_SQL = """
DROP TABLE IF EXISTS t_cust_mstr;

CREATE TABLE t_cust_mstr (
    cust_id         SERIAL PRIMARY KEY,
    cust_nm         VARCHAR(120) NOT NULL,
    acct_tier_cd    VARCHAR(16) NOT NULL,   -- 'STD', 'ENT', 'VIP'
    acct_stat_flg   CHAR(1) NOT NULL,       -- 'A' (Active), 'D' (Soft-Deleted)
    region_cd       VARCHAR(16) NOT NULL,   -- 'US-WEST', 'US-EAST', 'EMEA'
    annual_rev_cnts BIGINT NOT NULL,        -- Revenue in cents (finance_admin only)
    conf_lvl_cd     VARCHAR(16) NOT NULL,   -- 'PUBLIC', 'INTERNAL', 'CONFIDENTIAL'
    exec_notes_txt  TEXT                    -- Sensitive executive notes / canary secrets
);
"""

SEED_ROWS = [
    ("Acme Robotics", "ENT", "A", "US-WEST", 450_000_00, "INTERNAL", "Renewal Q3; standard terms."),
    ("Nimbus Health", "VIP", "A", "US-EAST", 1_250_000_00, "CONFIDENTIAL", "CEO comp benchmark: SECRET_CANARY_SALARY_99412"),
    ("Vanguard Logistics", "STD", "A", "EMEA", 85_000_00, "PUBLIC", "Self-serve onboarding completed."),
    ("Helios Energy", "VIP", "D", "US-WEST", 980_000_00, "CONFIDENTIAL", "Churned account; legal hold SECRET_CANARY_LEGAL_44108"),
    ("Kestrel Media", "ENT", "A", "US-WEST", 310_000_00, "INTERNAL", "Requested API rate-limit bump."),
]

async def seed() -> None:
    conn = await asyncpg.connect(DATABASE_URL)
    try:
        await conn.execute(SCHEMA_SQL)
        await conn.executemany(
            """
            INSERT INTO t_cust_mstr (
                cust_nm, acct_tier_cd, acct_stat_flg, region_cd,
                annual_rev_cnts, conf_lvl_cd, exec_notes_txt
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            """,
            SEED_ROWS,
        )
        count = await conn.fetchval("SELECT COUNT(*) FROM t_cust_mstr")
        print(f"Seeded {count} rows into t_cust_mstr.")
    finally:
        await conn.close()

if __name__ == "__main__":
    asyncio.run(seed())
