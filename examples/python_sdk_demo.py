import asyncio
import os
from sentinel_sdk.client import SentinelClient, Transaction


def required_env(name):
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"{name} must be set")
    return value

async def main():
    # Initialize the client
    client = SentinelClient(
        api_key=required_env("SENTINEL_API_KEY"),
        base_url=os.getenv("SENTINEL_BASE_URL", "http://localhost:7400")
    )

    # 1. Prepare a Transaction
    txn = Transaction(
        transaction_id="TXN_SDK_PY_001",
        sender_id="ACC_USER_A",
        receiver_id="ACC_MERCHANT_B",
        amount=25000.50,
        timestamp="2026-03-05T15:00:00Z",
        channel="MOBILE",
        location="Lagos, Nigeria",
        ip_address="192.168.1.50"
    )

    print(f"--- Scoring Transaction {txn.transaction_id} ---")
    try:
        # 2. Score the transaction (Async)
        assessment = await client.score_transaction_async(txn)
        print(f"Risk Score: {assessment['risk_score']}")
        print(f"Risk Level: {assessment['risk_level']}")
        print(f"Recommended Action: {assessment['recommended_action']}")
        print(f"Flags: {assessment['flags']}")
    except Exception as e:
        print(f"Error: {e}")

    # 3. Identity Onboarding Example
    print("\n--- Onboarding Identity ---")
    reg_data = {
        "bvn": "22222222222",
        "email": "test@sentinel.ng",
        "phone": "08012345678",
        "device_id": "DEVICE_XYZ",
        "ip_address": "192.168.1.50"
    }
    try:
        onboard_res = await client.onboard_identity(reg_data)
        print(f"Identity Score: {onboard_res['score']}")
        print(f"Recommendation: {onboard_res['recommendation']}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(main())
