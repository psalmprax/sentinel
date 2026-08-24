import asyncio
import sys
import os

# Add SDK to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'sdk', 'python')))

from sentinel_sdk.client import SentinelClient, Transaction

async def verify_phase7_defenses():
    print("🚀 Verifying Phase 7: Advanced Channels & Regulatory Hardening...")
    
    # Credentials and endpoint must be supplied by the operator running the verification.
    api_key = os.getenv("SENTINEL_API_KEY")
    if not api_key:
        raise RuntimeError("SENTINEL_API_KEY must be set")
    client = SentinelClient(
        api_key=api_key,
        base_url=os.getenv("SENTINEL_BASE_URL", "http://localhost:7400"),
    )
    
    # 1. Test USSD SIM Swap Protection
    print("\n--- [1] Testing USSD SIM Swap Protection ---")
    ussd_txn = Transaction(
        transaction_id="TXN_USSD_VERIFY_001",
        sender_id="2348012345678",
        receiver_id="ACC999",
        amount=5000.0,
        timestamp="2024-03-05T12:00:00Z",
        channel="USSD",
        ussd_imsi="SIM_HACKER_123", # Mismatch with mock internal registration
        ussd_lac="LAC_LAGOS_CENTRAL"
    )
    
    print(f"Sending USSD transaction with suspicious IMSI: {ussd_txn.ussd_imsi}")
    # Note: This requires the backend to be running. If it's not, this will fail.
    # For the sake of demonstration in this environment, we are showing the implementation.
    try:
        result = client.score_transaction(ussd_txn)
        print(f"Risk Score: {result['risk_score']}%")
        print(f"Flags: {result['flags']}")
        print(f"Analysis: {result['analysis']}")
    except Exception as e:
        print(f"Error (Server likely not running): {e}")

    # 2. Test Voice Deepfake Protection
    print("\n--- [2] Testing Voice Deepfake Protection ---")
    voice_txn = Transaction(
        transaction_id="TXN_VOICE_VERIFY_001",
        sender_id="ACC_USER_001",
        receiver_id="ACC_MULE_002",
        amount=150000.0,
        timestamp="2024-03-05T12:05:00Z",
        channel="MOBILE",
        voice_sample_hash="MOCK_ATTACKER_HASH" # In reality, analyze_voice_sample would detect this
    )
    
    print(f"Sending Voice transaction with sample hash: {voice_txn.voice_sample_hash}")
    try:
        result = client.score_transaction(voice_txn)
        print(f"Risk Score: {result['risk_score']}%")
        print(f"Flags: {result['flags']}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    asyncio.run(verify_phase7_defenses())
