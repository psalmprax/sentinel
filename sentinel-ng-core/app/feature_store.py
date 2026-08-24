"""
Feature Store for ML Model Training & Inference
Manages versioned feature sets for consistent training and serving.

Core Capabilities:
- Feature registration and versioning
- Online serving (real-time inference)
- Offline batch retrieval (model training)
- Feature freshness monitoring
- Entity-level feature storage (per account/device)
"""
import time
import logging
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta, timezone
from collections import defaultdict

logger = logging.getLogger("sentinel.ml.featurestore")


class FeatureDefinition:
    """Metadata for a registered feature."""
    __slots__ = ['name', 'dtype', 'entity_type', 'description', 'version',
                 'created_at', 'ttl_seconds', 'source']

    def __init__(self, name: str, dtype: str = "float", entity_type: str = "account",
                 description: str = "", version: int = 1, ttl_seconds: int = 3600,
                 source: str = "realtime"):
        self.name = name
        self.dtype = dtype
        self.entity_type = entity_type
        self.description = description
        self.version = version
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.ttl_seconds = ttl_seconds
        self.source = source

    def to_dict(self) -> dict:
        return {
            "name": self.name, "dtype": self.dtype,
            "entity_type": self.entity_type, "description": self.description,
            "version": self.version, "created_at": self.created_at,
            "ttl_seconds": self.ttl_seconds, "source": self.source,
        }


class FeatureValue:
    """A stored feature value with timestamp for freshness tracking."""
    __slots__ = ['value', 'timestamp', 'version']

    def __init__(self, value: Any, version: int = 1):
        self.value = value
        self.timestamp = time.time()
        self.version = version


class FeatureStore:
    """
    In-memory feature store with versioning and TTL eviction.
    
    In production: replace with Feast, Tecton, or Redis-backed store.
    
    Storage Layout:
    - features[entity_type][entity_id][feature_name] → FeatureValue
    - registry[feature_name] → FeatureDefinition
    - history[entity_type][entity_id][feature_name] → [FeatureValue, ...]
    """

    def __init__(self):
        self.registry: Dict[str, FeatureDefinition] = {}
        self.features: Dict[str, Dict[str, Dict[str, FeatureValue]]] = defaultdict(
            lambda: defaultdict(dict)
        )
        self.history: Dict[str, Dict[str, Dict[str, List[FeatureValue]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(list))
        )
        self.stats = {"writes": 0, "reads": 0, "cache_hits": 0, "evictions": 0}
        self._register_default_features()

    def _register_default_features(self):
        """Register SentinelNG's built-in feature definitions."""
        defaults = [
            # Account features
            ("account_total_deposits", "float", "account", "Cumulative deposit total"),
            ("account_total_withdrawals", "float", "account", "Cumulative withdrawal total"),
            ("account_txn_count", "int", "account", "Total transaction count"),
            ("account_avg_amount", "float", "account", "Average transaction amount"),
            ("account_max_amount", "float", "account", "Maximum single transaction"),
            ("account_unique_recipients", "int", "account", "Number of unique recipients"),
            ("account_withdrawal_ratio", "float", "account", "Withdrawal/deposit ratio"),
            ("account_last_activity_hours", "float", "account", "Hours since last transaction"),
            ("account_risk_score", "float", "account", "Current risk score from ML"),

            # Device features
            ("device_last_ip", "str", "device", "Last known IP address"),
            ("device_last_location", "str", "device", "Last known location"),
            ("device_txn_count", "int", "device", "Transactions on this device"),
            ("device_account_count", "int", "device", "Accounts using this device"),
            ("device_is_rooted", "bool", "device", "Device rootkit/jailbreak detected"),

            # Graph features
            ("graph_in_degree", "int", "account", "Incoming transaction count"),
            ("graph_out_degree", "int", "account", "Outgoing transaction count"),
            ("graph_network_position", "str", "account", "Network role classification"),
            ("graph_risk_boost", "float", "account", "Graph-derived risk boost"),

            # Geo features
            ("geo_home_zone", "str", "account", "Account's home geographic zone"),
            ("geo_distance_km", "float", "account", "Last transaction distance from home"),
            ("geo_cross_border_count", "int", "account", "Cross-border transaction count"),
        ]

        for name, dtype, entity_type, desc in defaults:
            self.register_feature(FeatureDefinition(
                name=name, dtype=dtype, entity_type=entity_type, description=desc
            ))

    # ──────────────────── Feature Registration ────────────────────

    def register_feature(self, definition: FeatureDefinition):
        """Register a new feature definition."""
        self.registry[definition.name] = definition
        logger.debug(f"[FEATURE_STORE] Registered: {definition.name} v{definition.version}")

    def get_registry(self) -> List[dict]:
        """Returns all registered feature definitions."""
        return [fd.to_dict() for fd in self.registry.values()]

    # ──────────────────── Online Serving (Real-Time) ────────────────────

    def set_feature(self, entity_type: str, entity_id: str,
                    feature_name: str, value: Any, version: int = 1):
        """Set a feature value for an entity (real-time write)."""
        fv = FeatureValue(value, version)
        self.features[entity_type][entity_id][feature_name] = fv

        # Append to history (capped at 100 entries)
        hist = self.history[entity_type][entity_id][feature_name]
        hist.append(fv)
        if len(hist) > 100:
            hist.pop(0)

        self.stats["writes"] += 1

    def get_feature(self, entity_type: str, entity_id: str,
                    feature_name: str) -> Optional[Any]:
        """Get a single feature value (real-time read)."""
        self.stats["reads"] += 1

        entity_features = self.features.get(entity_type, {}).get(entity_id, {})
        fv = entity_features.get(feature_name)

        if fv is None:
            return None

        # TTL check
        definition = self.registry.get(feature_name)
        if definition and (time.time() - fv.timestamp) > definition.ttl_seconds:
            self.stats["evictions"] += 1
            del entity_features[feature_name]
            return None

        self.stats["cache_hits"] += 1
        return fv.value

    def get_feature_vector(self, entity_type: str, entity_id: str,
                           feature_names: List[str]) -> Dict[str, Any]:
        """Get multiple features at once for model inference."""
        result = {}
        for name in feature_names:
            val = self.get_feature(entity_type, entity_id, name)
            result[name] = val if val is not None else 0.0
        return result

    # ──────────────────── Batch Operations (Training) ────────────────────

    def set_features_batch(self, entity_type: str, entity_id: str,
                           features: Dict[str, Any]):
        """Set multiple features at once."""
        for name, value in features.items():
            self.set_feature(entity_type, entity_id, name, value)

    def get_all_entity_features(self, entity_type: str,
                                entity_id: str) -> Dict[str, Any]:
        """Get all features for an entity."""
        entity_features = self.features.get(entity_type, {}).get(entity_id, {})
        return {
            name: fv.value for name, fv in entity_features.items()
            if self._is_fresh(name, fv)
        }

    def get_training_dataset(self, entity_type: str,
                             feature_names: List[str]) -> List[Dict[str, Any]]:
        """
        Export feature vectors for all entities — used for model training.
        Returns list of {entity_id, feature1, feature2, ...}.
        """
        dataset = []
        entities = self.features.get(entity_type, {})
        for entity_id, features in entities.items():
            row = {"entity_id": entity_id}
            for name in feature_names:
                fv = features.get(name)
                row[name] = fv.value if fv and self._is_fresh(name, fv) else 0.0
            dataset.append(row)
        return dataset

    # ──────────────────── Feature History ────────────────────

    def get_feature_history(self, entity_type: str, entity_id: str,
                            feature_name: str, limit: int = 20) -> List[dict]:
        """Get historical values of a feature for trend analysis."""
        hist = self.history.get(entity_type, {}).get(entity_id, {}).get(feature_name, [])
        return [
            {"value": fv.value, "timestamp": fv.timestamp, "version": fv.version}
            for fv in hist[-limit:]
        ]

    # ──────────────────── Update from Transaction ────────────────────

    def update_from_transaction(self, sender_id: str, receiver_id: str,
                                amount: float, channel: str,
                                is_new_recipient: bool = False,
                                device_id: Optional[str] = None,
                                ip_address: Optional[str] = None,
                                location: Optional[str] = None):
        """
        Update feature store from a new transaction.
        Called by the scoring pipeline after each transaction.
        """
        # Update sender account features
        current_deposits = self.get_feature("account", sender_id, "account_total_deposits") or 0.0
        current_withdrawals = self.get_feature("account", sender_id, "account_total_withdrawals") or 0.0
        current_count = self.get_feature("account", sender_id, "account_txn_count") or 0
        current_max = self.get_feature("account", sender_id, "account_max_amount") or 0.0
        current_recipients = self.get_feature("account", sender_id, "account_unique_recipients") or 0

        new_withdrawals = current_withdrawals + amount
        new_count = current_count + 1
        new_avg = new_withdrawals / max(new_count, 1)

        self.set_features_batch("account", sender_id, {
            "account_total_withdrawals": new_withdrawals,
            "account_txn_count": new_count,
            "account_avg_amount": new_avg,
            "account_max_amount": max(current_max, amount),
            "account_unique_recipients": current_recipients + (1 if is_new_recipient else 0),
            "account_withdrawal_ratio": new_withdrawals / max(current_deposits, 1.0),
            "account_last_activity_hours": 0.0,
        })

        # Update receiver deposits
        recv_deposits = self.get_feature("account", receiver_id, "account_total_deposits") or 0.0
        self.set_feature("account", receiver_id, "account_total_deposits", recv_deposits + amount)

        # Update device features
        if device_id:
            dev_count = self.get_feature("device", device_id, "device_txn_count") or 0
            self.set_features_batch("device", device_id, {
                "device_txn_count": dev_count + 1,
                "device_last_ip": ip_address or "",
                "device_last_location": location or "",
            })

    # ──────────────────── Utilities ────────────────────

    def _is_fresh(self, feature_name: str, fv: FeatureValue) -> bool:
        """Check if a feature value is within its TTL."""
        definition = self.registry.get(feature_name)
        if definition:
            return (time.time() - fv.timestamp) <= definition.ttl_seconds
        return True  # No definition = no TTL

    def get_stats(self) -> dict:
        """Returns feature store performance stats."""
        total_entities = sum(
            len(entities) for entities in self.features.values()
        )
        total_features = sum(
            sum(len(feats) for feats in entities.values())
            for entities in self.features.values()
        )
        return {
            "registered_features": len(self.registry),
            "total_entities": total_entities,
            "total_feature_values": total_features,
            "writes": self.stats["writes"],
            "reads": self.stats["reads"],
            "cache_hits": self.stats["cache_hits"],
            "evictions": self.stats["evictions"],
            "hit_rate": round(
                self.stats["cache_hits"] / max(self.stats["reads"], 1), 4
            ),
        }

    def clear_entity(self, entity_type: str, entity_id: str):
        """Remove all features for an entity."""
        if entity_type in self.features and entity_id in self.features[entity_type]:
            del self.features[entity_type][entity_id]


# Singleton
feature_store = FeatureStore()
