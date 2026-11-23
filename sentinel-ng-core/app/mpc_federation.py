"""
MPC Federation Service for Privacy-Preserving Inter-Bank Queries
================================================================
Enables commitment-based fraud detection queries between banks in the
SentinelNG federation. Account identifiers are hashed into commitments before
leaving the querying bank, and responses are YES/NO only.

Honest scope note: this module provides commitment hashing plus optional
HMAC-based tamper-evidence (see FederationResponseBinder). It is NOT secure
multi-party computation or zero-knowledge proof; the responder still learns
the queried commitment, and response integrity requires a shared
FEDERATION_RESPONSE_SECRET. Production deployments must configure that
secret; without it this service refuses to run.

Transport: there is no bank-to-bank RPC. Peers contribute HMAC-SHA256(FEDERATION_PSI_KEY, account) commitments
to a shared protected store, and a lookup is one query against that store, reported as one source. Earlier
versions answered for a hard-coded list of named banks from this bank's own data; that was removed.
"""

import hashlib
import hmac
import json
import logging
import os
import asyncio
import secrets
from typing import Dict, List, Optional, Any, Tuple
from collections import deque
from datetime import datetime, timedelta, timezone
from enum import Enum
from dataclasses import dataclass
from .agent_tools import BaseTool
from pydantic import Field

logger = logging.getLogger("sentinel.mpc_federation")


class QueryType(Enum):
    """Types of privacy-preserving queries."""
    FRAUDSTER_CHECK = "fraudster_check"  # Is this account known fraudster?
    MULE_NETWORK_CHECK = "mule_network_check"  # Part of mule network?
    RISK_SCORE_QUERY = "risk_score_query"  # What's the risk score?
    DEVICE_FINGERPRINT = "device_fingerprint"  # Same device used?
    TRANSACTION_PATTERN = "transaction_pattern"  # Suspicious pattern?


class CommitmentType(Enum):
    """Types of cryptographic commitments."""
    PEDERSEN = "pedersen"
    HASH_COMMITMENT = "hash_commitment"
    ZHASH = "zhash"


@dataclass
class MPCQuery:
    """Represents an MPC query between banks."""
    query_id: str
    source_bank: str
    target_bank: str
    query_type: QueryType
    commitment: str
    nonce: str
    timestamp: datetime
    account_commitment: str  # Hashed account ID
    response_commitment: str  # Commitment for response


@dataclass
class MPCResponse:
    """Represents an MPC response."""
    query_id: str
    target_bank: str
    commitment_response: str  # Encrypted yes/no
    proof: str  # Zero-knowledge proof
    timestamp: datetime


class CryptographicCommitment:
    """Cryptographic commitment schemes for privacy-preserving queries."""
    
    @staticmethod
    def create_hash_commitment(value: str, nonce: str) -> str:
        """Create a hash commitment: H(value || nonce)"""
        combined = f"{value}:{nonce}"
        return hashlib.sha256(combined.encode()).hexdigest()
    
    @staticmethod
    def verify_commitment(value: str, nonce: str, commitment: str) -> bool:
        """Verify a hash commitment."""
        expected = CryptographicCommitment.create_hash_commitment(value, nonce)
        return expected == commitment
    
    @staticmethod
    def create_pedersen_commitment(value: int, randomness: str) -> Tuple[str, str]:
        """
        Create Pedersen commitment: g^value * h^randomness mod p
        Simplified version using hash-based commitment.
        """
        combined = f"{value}:{randomness}:{secrets.token_hex(16)}"
        commitment = hashlib.sha512(combined.encode()).hexdigest()
        return commitment, randomness
    
    _process_key = secrets.token_bytes(32)

    @staticmethod
    def create_zhash(value: str) -> str:
        """Keyed BLAKE2b of an account identifier. Account numbers are short and guessable, so an unkeyed hash
        would be reversible by brute force: the key is FEDERATION_PSI_KEY, or a per-process random key when
        none is configured (development)."""
        configured = os.getenv("FEDERATION_PSI_KEY", "").strip().encode()
        key = hashlib.sha256(configured).digest() if configured else CryptographicCommitment._process_key
        return hashlib.blake2b(value.strip().lower().encode(), key=key, digest_size=32).hexdigest()


class FederationResponseBinder:
    """
    HMAC-based integrity binding for federation responses.

    This is NOT zero-knowledge cryptography and does not claim to be: it does
    not hide the YES/NO result, and it proves nothing about the responder's
    database. What it provides, when FEDERATION_RESPONSE_SECRET is shared
    between peers, is tamper-evidence — a response cannot be altered in
    transit or forged without the shared key. Genuine privacy-preserving
    computation would require real secure MPC/ZK machinery.
    """

    @staticmethod
    def _shared_secret() -> str:
        return os.getenv("FEDERATION_RESPONSE_SECRET", "")

    @staticmethod
    def generate_proof(query_commitment: str, result: bool, responder: str = "") -> Dict:
        """Bind a YES/NO result to the query commitment (HMAC when key configured)."""
        proof_id = secrets.token_hex(16)
        result_bit = "1" if result else "0"
        secret = FederationResponseBinder._shared_secret()

        proof = {
            "proof_id": proof_id,
            "commitment": query_commitment,
            "result_bit": result_bit,
            "mac": None,
            "responder": responder,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if secret:
            proof["mac"] = hmac.new(
                secret.encode(),
                f"{query_commitment}:{responder}:{result_bit}".encode(),
                hashlib.sha256,
            ).hexdigest()
        return proof

    @staticmethod
    def verify_proof(proof: Dict, query_commitment: str, expected_result: bool, responder: str = "") -> bool:
        """
        Verify the binding. With a shared key configured this checks both the
        commitment match and the HMAC; without one it fails closed in
        production (integrity unverifiable) and passes only in development.
        """
        if not proof or proof.get("commitment") != query_commitment:
            return False

        expected_bit = "1" if expected_result else "0"
        if proof.get("result_bit") != expected_bit:
            return False

        secret = FederationResponseBinder._shared_secret()
        if not secret:
            if os.getenv("ENV", "development").lower() == "production":
                logger.error("FEDERATION_RESPONSE_SECRET unset; cannot verify response integrity")
                return False
            return True  # development-only demo mode, explicitly unverified

        mac = hmac.new(
            secret.encode(),
            f"{query_commitment}:{responder}:{expected_bit}".encode(),
            hashlib.sha256,
        ).hexdigest()
        provided_mac = proof.get("mac")
        return isinstance(provided_mac, str) and hmac.compare_digest(provided_mac, mac)


class FederationProtectedStore:
    """
    Production protected store for fraudster commitments.

    Peers share identifier commitments through a secure channel; each entry
    is HMAC-SHA256(FEDERATION_PSI_KEY, normalized_account_id). The store is
    backed by Redis (FEDERATION_PROTECTED_STORE_URL, key prefix configurable)
    or a JSON file (FEDERATION_PROTECTED_STORE_PATH). Lookup answers YES/NO
    only — no record metadata leaves the responder.
    """

    REDIS_KEY_PREFIX = "sentinel:fed_psi:"

    @staticmethod
    def _psi_key() -> str:
        return os.getenv("FEDERATION_PSI_KEY", "").strip()

    @staticmethod
    def commitment_for(account_identifier: str) -> str:
        """HMAC commitment using the operator-provisioned PSI key."""
        return hmac.new(FederationProtectedStore._psi_key().encode(), account_identifier.strip().lower().encode(),
                        hashlib.sha256).hexdigest()

    @classmethod
    def configuration_errors(cls) -> List[str]:
        errors = []
        if not cls._psi_key():
            errors.append("FEDERATION_PSI_KEY must be set (>=32 chars)")
        elif len(cls._psi_key()) < 32:
            errors.append("FEDERATION_PSI_KEY must be >=32 chars")
        if not os.getenv("FEDERATION_PROTECTED_STORE_URL", "").strip() and not os.getenv("FEDERATION_PROTECTED_STORE_PATH", "").strip():
            errors.append("Set FEDERATION_PROTECTED_STORE_URL (redis) or FEDERATION_PROTECTED_STORE_PATH (json file)")
        if not os.getenv("FEDERATION_RESPONSE_SECRET", "").strip():
            errors.append("FEDERATION_RESPONSE_SECRET must be set for response integrity binding")
        return errors

    @classmethod
    def contains(cls, account_identifier: str) -> Optional[bool]:
        """
        Returns True/False for a definitive answer, None when the store is
        unreachable (callers must treat that as UNRESOLVED, never CLEAR).
        """
        commitment = cls.commitment_for(account_identifier)

        redis_url = os.getenv("FEDERATION_PROTECTED_STORE_URL", "").strip()
        if redis_url:
            try:
                import redis  # type: ignore
                client = redis.Redis.from_url(redis_url, socket_timeout=3, decode_responses=True)
                return bool(client.exists(cls.REDIS_KEY_PREFIX + commitment))
            except Exception as exc:
                logger.error("[MPC] Protected store (redis) unreachable: %s", exc)
                return None

        path = os.getenv("FEDERATION_PROTECTED_STORE_PATH", "").strip()
        try:
            with open(path, "r", encoding="utf-8") as handle:
                entries = json.load(handle)
            entries_set = set(entries) if isinstance(entries, list) else set(entries.keys())
            return commitment in entries_set
        except Exception as exc:
            logger.error("[MPC] Protected store file unreadable at %s: %s", path, exc)
            return None


class ECDHPrivateSetIntersection:
    """
    Diffie-Ehrsam-style blinded PSI over Curve25519 (classic Huberman–Zaverucha
    construction): both parties hash identifiers onto the curve and blind them
    with their own scalar; the client re-blinds the server's response and both
    sides compare curve-point encodings. The responder learns nothing beyond
    intersection size, the querier learns nothing beyond membership.

    This class provides the cryptographic core. Wire-to-wire transport between
    banks remains deployment work (mutually-authenticated TLS RPC).
    """

    LABEL = b"SentinelNG-FedPSI-v1"

    @staticmethod
    def _hash_to_point(value: str):
        """Map an identifier deterministically to an X25519 u-coordinate."""
        digest = hashlib.sha512(ECDHPrivateSetIntersection.LABEL + b":" + value.encode()).digest()
        # Clamp-free u-coordinate from uniform bytes; X25519 accepts any 32-byte u.
        return digest[:32]

    def __init__(self, private_scalar: Optional[bytes] = None):
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        self._key = X25519PrivateKey.from_private_bytes(private_scalar) if private_scalar else X25519PrivateKey.generate()

    def public_bytes(self) -> bytes:
        from cryptography.hazmat.primitives import serialization
        return self._key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def blind(self, value: str) -> bytes:
        """First-message blinding: scalar-multiply the hashed identifier."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        point = X25519PublicKey.from_public_bytes(self._hash_to_point(value))
        return self._key.exchange(point)

    def reblind(self, blinded_value: bytes) -> bytes:
        """
        Responder-side: apply this party's scalar to an already-blinded value.
        X25519's exchange is commutative on the shared point, which is what
        makes client.reblind(server.blind(v)) == server.reblind(client.blind(v)).
        """
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        point = X25519PublicKey.from_public_bytes(blinded_value[:32])
        return self._key.exchange(point)


# Backwards-compatible alias for earlier imports.
ZKProofVerifier = FederationResponseBinder


class MPCFederationNode:
    """
    Represents a node in the MPC federation (a bank).
    """
    def __init__(self, bank_code: str, bank_name: str):
        self.bank_code = bank_code
        self.bank_name = bank_name
        self.public_key = secrets.token_hex(32)
        self.is_online = True
        self.last_heartbeat = datetime.now(timezone.utc)
        
    def __repr__(self):
        return f"MPCNode({self.bank_code})"


class MPCFederationService:
    """
    Manages MPC federation for privacy-preserving inter-bank queries.
    """
    
    # Peer banks come from configuration only (FEDERATION_PEERS='{"CODE": "Bank name", ...}'). There is no
    # bank-to-bank RPC yet: peers contribute HMAC commitments to the shared protected store, and every
    # lookup is one query against that store, reported as exactly that.
    FEDERATION_NODES: Dict[str, MPCFederationNode] = {}

    @staticmethod
    def _configured_peers() -> Dict[str, MPCFederationNode]:
        try:
            peers = json.loads(os.getenv("FEDERATION_PEERS", "{}") or "{}")
        except ValueError:
            peers = {}
        return {str(code): MPCFederationNode(str(code), str(cfg.get("name", code) if isinstance(cfg, dict) else cfg))
                for code, cfg in (peers or {}).items()}

    def __init__(self, my_bank_code: str = "SENTINEL"):
        self.my_bank_code = my_bank_code
        self.my_node = MPCFederationNode(my_bank_code, "SentinelNG")
        self.pending_queries: Dict[str, MPCQuery] = {}
        self.query_history: deque = deque(maxlen=1000)
        self.fraud_database: Dict[str, Dict] = self._init_fraud_database()
        
    def _init_fraud_database(self) -> Dict:
        """
        Development-only demo records. Production requires a real protected
        store wired by the deployment; an empty dict makes every lookup fail
        closed to UNRESOLVED rather than guessing.
        """
        if os.getenv("ENV", "development").lower() == "production":
            logger.warning("[MPC] No production federation store configured; lookups will be unresolved")
            return {}
        return {
            "ACC999": {
                "status": "CONFIRMED_FRAUDSTER",
                "risk_score": 95,
                "fraud_types": ["MULE_ACCOUNT", "MONEY_LAUNDERING"],
                "first_seen": "2024-01-15",
                "reports": 12
            },
            "ACC888": {
                "status": "SUSPECTED_MULE",
                "risk_score": 75,
                "fraud_types": ["MULE_NETWORK_MEMBER"],
                "first_seen": "2024-03-20",
                "reports": 5
            },
            "ACC777": {
                "status": "DEVICE_SPOOFING",
                "risk_score": 80,
                "fraud_types": ["DEVICE_FRAUD", "ACCOUNT_TAKEOVER"],
                "first_seen": "2024-02-10",
                "reports": 8
            }
        }
    
    def create_query(
        self, 
        target_bank: str, 
        query_type: QueryType, 
        account_identifier: str
    ) -> MPCQuery:
        """
        Create a privacy-preserving query to another bank.
        
        The account identifier is hashed so the target bank doesn't know
        which specific account we're querying.
        """
        query_id = secrets.token_hex(16)
        
        # Generate cryptographic commitments
        nonce = secrets.token_hex(32)
        account_commitment = CryptographicCommitment.create_zhash(account_identifier)
        commitment = CryptographicCommitment.create_hash_commitment(account_commitment, nonce)
        
        query = MPCQuery(
            query_id=query_id,
            source_bank=self.my_bank_code,
            target_bank=target_bank,
            query_type=query_type,
            commitment=commitment,
            nonce=nonce,
            timestamp=datetime.now(timezone.utc),
            account_commitment=account_commitment,
            response_commitment=""
        )
        
        self.pending_queries[query_id] = query
        while len(self.pending_queries) > 1000:                  # bounded: oldest queries drop first
            self.pending_queries.pop(next(iter(self.pending_queries)))
        
        logger.info(f"Created MPC query {query_id} to {target_bank} for {query_type.value}")
        
        return query
    
    def process_query(self, query: MPCQuery, target_bank: str,
                      account_identifier: Optional[str] = None) -> MPCResponse:
        """
        Process an incoming MPC query from another bank.

        The target bank can only respond YES/NO (is fraudster / is not fraudster)
        without revealing any additional information.

        Development consults the demo store. Production consults the
        operator-provisioned protected store (HMAC commitments via Redis or a
        JSON file) — an unreachable store yields an explicit UNRESOLVED
        response, never a fabricated CLEAR.
        """
        result_state = "CLEAR"
        if os.getenv("ENV", "development").lower() == "production":
            errors = FederationProtectedStore.configuration_errors()
            if errors:
                raise RuntimeError(
                    "Federation protected store not configured: " + "; ".join(errors)
                )
            answer = FederationProtectedStore.contains(account_identifier or "")
            if answer is None:
                result_state = "UNRESOLVED"
            elif answer:
                result_state = "CONFIRMED_FRAUDSTER"
        else:
            record = self.fraud_database.get(account_identifier or "")
            if record and record.get("status") == "CONFIRMED_FRAUDSTER":
                result_state = "CONFIRMED_FRAUDSTER"

        is_fraudster = result_state == "CONFIRMED_FRAUDSTER"
        result_value = {"CONFIRMED_FRAUDSTER": 1, "CLEAR": 0}.get(result_state, -1)

        # Integrity binding (HMAC when FEDERATION_RESPONSE_SECRET is shared)
        proof = FederationResponseBinder.generate_proof(query.commitment, is_fraudster, responder=target_bank)

        response = MPCResponse(
            query_id=query.query_id,
            target_bank=target_bank,
            commitment_response=str(result_value),
            proof=json.dumps(proof),
            timestamp=datetime.now(timezone.utc)
        )

        # Record in history
        self.query_history.append({
            "query_id": query.query_id,
            "source": query.source_bank,
            "target": target_bank,
            "type": query.query_type.value,
            "timestamp": query.timestamp.isoformat(),
            "result": result_state
        })

        logger.info(f"Processed MPC query {query.query_id}: {result_state}")

        return response
    
    def verify_response(self, response: MPCResponse, query: MPCQuery) -> Tuple[bool, str]:
        """
        Verify an MPC response from another bank.

        Returns: (is_valid, result_description)
        """
        try:
            proof = json.loads(response.proof)
            result_value = int(response.commitment_response)

            if result_value not in (0, 1):
                # Unresolvable store on the responder side: integrity may still
                # be verifiable, but there is no YES/NO to trust.
                if not FederationResponseBinder.verify_proof(proof, query.commitment, False, response.target_bank):
                    return False, "Response binding verification failed"
                return True, "UNRESOLVED"

            is_fraudster = result_value == 1

            # Verify the integrity binding against the actual claimed result
            if not FederationResponseBinder.verify_proof(proof, query.commitment, is_fraudster, response.target_bank):
                return False, "Response binding verification failed"

            return True, "CONFIRMED_FRAUDSTER" if is_fraudster else "CLEAR"

        except Exception as e:
            logger.error(f"Response verification failed: {str(e)}")
            return False, f"Verification error: {str(e)}"
    
    async def query_peer_banks(
        self, 
        account_identifier: str, 
        query_type: QueryType = QueryType.FRAUDSTER_CHECK
    ) -> Dict:
        """
        Query all peer banks for information about an account.
        
        Uses MPC to preserve privacy - banks only learn if the account
        is a fraudster, not the account holder's identity.
        """
        if os.getenv("ENV", "development").lower() == "production" and os.getenv("FEDERATION_ENABLED", "false").lower() != "true":
            return {
                "status": "UNAVAILABLE",
                "error": "FEDERATION_PROVIDER_NOT_CONFIGURED",
                "aggregated_result": "UNKNOWN",
                "threat_level": "UNKNOWN",
                "queried_banks": [],
                "responses": [],
            }

        production = os.getenv("ENV", "development").lower() == "production"
        source = "SHARED_PROTECTED_STORE" if production else "DEVELOPMENT_DEMO_STORE"
        query = self.create_query(source, query_type, account_identifier)
        response = self.process_query(query, source, account_identifier=account_identifier)
        is_valid, result = self.verify_response(response, query)
        self.pending_queries.pop(query.query_id, None)
        confirmed = is_valid and result == "CONFIRMED_FRAUDSTER"
        unresolved = not is_valid or result == "UNRESOLVED"
        responses = [{"source": source, "result": result, "valid": is_valid,
                      "timestamp": response.timestamp.isoformat()}]
        # Live answers from peer banks (private set intersection, app/federation_psi.py), when the account's
        # bank is known: "<bank code>:<account>".
        reporting_banks = []
        bank_code, _, account = account_identifier.partition(":")
        if account:
            from .federation_psi import identifier, querier

            ident = identifier(bank_code, account)
            for bank, answers in (await querier.check([ident])).items():
                hit = answers.get(ident)
                responses.append({"source": bank, "result": {True: "CONFIRMED_FRAUDSTER", False: "CLEAR",
                                                             None: "UNAVAILABLE"}[hit], "valid": hit is not None,
                                  "timestamp": datetime.now(timezone.utc).isoformat()})
                if hit:
                    reporting_banks.append(bank)
        sources = (1 if confirmed else 0) + len(reporting_banks)
        return {
            "query_id": query.query_id,
            "account_commitment": query.account_commitment,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": source,
            "queried_banks": [r["source"] for r in responses[1:]],
            "peer_contributors": sorted(self._configured_peers()),
            "responses": responses,
            "aggregated_result": "FRAUDSTER_DETECTED" if sources else ("UNRESOLVED" if unresolved else "CLEAR"),
            # Each independent source counts once: two reporting banks is corroboration, one is not.
            "threat_level": "CRITICAL" if sources >= 2 else "HIGH" if sources else ("UNKNOWN" if unresolved else "LOW"),
        }

    def get_federation_status(self) -> Dict:
        peers = self._configured_peers()
        return {
            "my_bank": self.my_bank_code,
            "transport": "shared protected store (bank-to-bank RPC not implemented)",
            "federation_size": len(peers),
            "online_nodes": 0,
            "nodes": [{"bank_code": n.bank_code, "bank_name": n.bank_name, "role": "contributor"}
                      for n in peers.values()],
            "queries_recorded": len(self.query_history),
        }


class MPCAgentTool(BaseTool):
    """
    CrewAI tool for agents to perform MPC federation queries.
    """
    name: str = "MPC Federation Query"
    description: str = """
    Perform privacy-preserving queries to other banks in the federation.
    Use this to check if an account is known to other banks as a fraudster
    without revealing the account holder's identity.
    
    Input: JSON with query_type, account_id, and target_banks (optional).
    Returns: Aggregated responses from federation banks with threat assessment.
    """

    async def _arun(self, query_type: str = "fraudster_check", account_id: str = "", 
                    target_banks: str = "") -> str:
        """Execute MPC federation query asynchronously."""
        try:
            mpc_service = MPCFederationService()
            qt = QueryType(query_type) if query_type in [e.value for e in QueryType] else QueryType.FRAUDSTER_CHECK
            result = await mpc_service.query_peer_banks(account_id, qt)
            return json.dumps(result, indent=2)
        except Exception as e:
            logger.error(f"MPC async query failed: {str(e)}")
            return json.dumps({"error": str(e), "status": "FAILED"})

    def _run(self, query_type: str = "fraudster_check", account_id: str = "", 
             target_banks: str = "") -> str:
        """Execute MPC federation query."""
        try:
            mpc_service = MPCFederationService()
            
            # Parse query type
            qt = QueryType(query_type) if query_type in [e.value for e in QueryType] else QueryType.FRAUDSTER_CHECK
            
            # Run the query on its own loop; inside a running loop that means another thread (blocking the
            # running loop's own thread on it would deadlock).
            try:
                asyncio.get_running_loop()
                in_loop = True
            except RuntimeError:
                in_loop = False
            if in_loop:
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(asyncio.run, mpc_service.query_peer_banks(account_id, qt)).result(timeout=30)
            else:
                result = asyncio.run(mpc_service.query_peer_banks(account_id, qt))
            return json.dumps(result, indent=2)
            
        except Exception as e:
            logger.error(f"MPC query failed: {str(e)}")
            return json.dumps({
                "error": str(e),
                "status": "FAILED",
                "fallback": "Direct database lookup recommended"
            })


# Singleton instance
mpc_federation = MPCFederationService()
mpc_agent_tool = MPCAgentTool()
