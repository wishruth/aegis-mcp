import datetime as dt
import os
import jwt

JWT_SECRET = os.getenv("AEGIS_JWT_SECRET", "dev-insecure-secret-change-in-prod")
JWT_ALG = "HS256"

TEST_USERS = [
    {"sub": "user_support_01", "role": "support_agent", "region": "US-WEST"},
    {"sub": "user_eng_01", "role": "eng_lead", "region": "US-WEST"},
    {"sub": "user_finance_01", "role": "finance_admin", "region": "GLOBAL"},
]

def main() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    for user in TEST_USERS:
        payload = {
            **user,
            "iat": now,
            "exp": now + dt.timedelta(hours=24),
        }
        token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)
        print(f"{user['role']}:\n {token}\n")


if __name__ == "__main__":
    main()