"""
PaySim Data Loader for African Mobile Money Fraud Detection
Loads and transforms the PaySim synthetic dataset, which simulates
mobile money transactions modeled after services like M-Pesa and Paga (Nigeria).

PaySim Dataset:
- 6.3 million transactions
- 5 transaction types: CASH_IN, CASH_OUT, TRANSFER, PAYMENT, DEBIT
- 8,213 labeled fraud cases (~0.13% fraud rate)
- Realistic African mobile money patterns

Source: https://www.kaggle.com/datasets/ealaxi/paysim1
Paper: "PaySim: A financial mobile money simulator for fraud detection"
       (Lopez-Rojas, Elmir, Axelsson - 2016)
"""
import csv
import math
import random
import logging
import os
from typing import List, Dict, Tuple, Optional
from pathlib import Path

from .ml_pipeline import FEATURE_NAMES
from .feature_engineering import FeatureExtractor

logger = logging.getLogger("sentinel.ml.paysim")

# PaySim CSV columns
PAYSIM_COLUMNS = [
    "step", "type", "amount", "nameOrig", "oldbalanceOrg", "newbalanceOrig",
    "nameDest", "oldbalanceDest", "newbalanceDest", "isFraud", "isFlaggedFraud"
]

# Map PaySim transaction types to SentinelNG channels
TYPE_TO_CHANNEL = {
    "CASH_IN": "ATM",
    "CASH_OUT": "ATM",
    "TRANSFER": "BANK_TRANSFER",
    "PAYMENT": "POS",
    "DEBIT": "USSD",
}


class PaySimLoader:
    """
    Loads PaySim CSV data and transforms it into SentinelNG feature vectors
    for model training.
    """

    def __init__(self, csv_path: Optional[str] = None):
        self.csv_path = csv_path or os.getenv(
            "PAYSIM_CSV_PATH",
            "/tmp/paysim/PS_20174392719_1491204439457_log.csv"  # nosec B108 - offline research dataset
        )
        self.extractor = FeatureExtractor()
        self.stats = {
            "total_loaded": 0,
            "fraud_count": 0,
            "legit_count": 0,
            "skipped": 0,
        }

    def load_and_transform(self, max_samples: int = 100000,
                           fraud_ratio: float = 0.05) -> Tuple[List[List[float]], List[int]]:
        """
        Load PaySim CSV and transform into ML-ready feature vectors.
        
        Args:
            max_samples: Maximum number of samples to load
            fraud_ratio: Desired ratio of fraud samples (PaySim default is 0.13%)
        
        Returns:
            (X, y) where X is feature matrix and y is label vector
        """
        csv_path = Path(self.csv_path)

        if csv_path.exists():
            return self._load_from_csv(csv_path, max_samples, fraud_ratio)
        else:
            logger.warning(f"[PAYSIM] CSV not found at {csv_path}. Generating PaySim-style synthetic data.")
            return self._generate_paysim_synthetic(max_samples, fraud_ratio)

    def _load_from_csv(self, csv_path: Path, max_samples: int,
                       fraud_ratio: float) -> Tuple[List[List[float]], List[int]]:
        """Load actual PaySim CSV file."""
        logger.info(f"[PAYSIM] Loading from {csv_path}...")

        fraud_samples = []
        legit_samples = []

        with open(csv_path, 'r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                try:
                    is_fraud = int(row.get("isFraud", 0))
                    features = self._transform_paysim_row(row)

                    if is_fraud == 1:
                        fraud_samples.append((features, 1))
                    else:
                        legit_samples.append((features, 0))

                    if len(fraud_samples) + len(legit_samples) >= max_samples * 10:
                        break  # Stop reading after enough samples
                except (ValueError, KeyError) as e:
                    self.stats["skipped"] += 1
                    continue

        # Balance dataset to desired fraud ratio
        n_fraud = len(fraud_samples)
        n_legit_needed = int(n_fraud / max(fraud_ratio, 0.01)) - n_fraud
        n_legit_needed = min(n_legit_needed, len(legit_samples), max_samples - n_fraud)

        random.shuffle(legit_samples)
        selected_legit = legit_samples[:n_legit_needed]

        combined = fraud_samples + selected_legit
        random.shuffle(combined)

        X = [item[0] for item in combined]
        y = [item[1] for item in combined]

        self.stats.update({
            "total_loaded": len(combined),
            "fraud_count": sum(y),
            "legit_count": len(y) - sum(y),
        })

        logger.info(f"[PAYSIM] Loaded {len(combined)} samples "
                     f"({sum(y)} fraud, {len(y) - sum(y)} legit)")
        return X, y

    def _transform_paysim_row(self, row: dict) -> List[float]:
        """Transform a single PaySim row into a feature vector."""
        amount = float(row.get("amount", 0))
        txn_type = row.get("type", "TRANSFER")
        channel = TYPE_TO_CHANNEL.get(txn_type, "WEB")
        step = int(row.get("step", 0))  # 1 step = 1 hour in PaySim

        old_balance_orig = float(row.get("oldbalanceOrg", 0))
        new_balance_orig = float(row.get("newbalanceOrig", 0))
        old_balance_dest = float(row.get("oldbalanceDest", 0))
        new_balance_dest = float(row.get("newbalanceDest", 0))

        # Derive hour from step (PaySim step = 1 hour, repeats every 24)
        hour = step % 24

        # Derive behavioral features from balance changes
        balance_change = old_balance_orig - new_balance_orig
        sender_emptied = new_balance_orig == 0 and old_balance_orig > 0

        # Extract features using our feature engineering pipeline
        features_dict = self.extractor.extract_all_features(
            amount=amount,
            currency="NGN",
            channel=channel,
            timestamp=f"2024-01-01T{hour:02d}:00:00Z",
            sender_id=row.get("nameOrig", "UNKNOWN"),
            receiver_id=row.get("nameDest", "UNKNOWN"),
            total_deposits=old_balance_orig,
            total_withdrawals=max(old_balance_orig - new_balance_orig, 0),
            account_status="ACTIVE",
            total_txn_count=max(step, 1),
            is_new_recipient=random.random() < 0.3,  # Approximate
        )

        # Add PaySim-specific features
        features_dict["amount_log"] = math.log1p(amount)
        features_dict["is_large"] = 1.0 if amount > 200000 else 0.0  # PaySim scale

        # Sender emptied account → strong fraud signal
        if sender_emptied:
            features_dict["is_ratio_spike"] = 1.0
            features_dict["withdrawal_deposit_ratio"] = 5.0

        # Build feature vector in the correct order
        return [features_dict.get(f, 0.0) for f in FEATURE_NAMES]

    def _generate_paysim_synthetic(self, n_samples: int,
                                   fraud_ratio: float) -> Tuple[List[List[float]], List[int]]:
        """
        Generate PaySim-style synthetic data when the CSV is not available.
        Mimics PaySim's distribution patterns more accurately than our
        generic SyntheticDataGenerator.
        """
        logger.info(f"[PAYSIM] Generating {n_samples} PaySim-style synthetic samples...")

        n_fraud = int(n_samples * fraud_ratio)
        n_legit = n_samples - n_fraud
        X, y = [], []

        # PaySim transaction type distribution (from the paper)
        type_weights = {
            "CASH_OUT": 0.35,
            "PAYMENT": 0.34,
            "CASH_IN": 0.22,
            "TRANSFER": 0.08,
            "DEBIT": 0.01,
        }

        # Legitimate transactions
        for _ in range(n_legit):
            txn_type = random.choices(
                list(type_weights.keys()),
                weights=list(type_weights.values())
            )[0]

            # PaySim amount distributions (from paper analysis)
            if txn_type == "CASH_OUT":
                amount = random.lognormvariate(9.5, 1.2)
            elif txn_type == "PAYMENT":
                amount = random.lognormvariate(8, 1.5)
            elif txn_type == "TRANSFER":
                amount = random.lognormvariate(10, 1.8)
            else:
                amount = random.lognormvariate(9, 1.3)

            amount = min(amount, 10_000_000)
            step = random.randint(1, 720)  # 30 days
            hour = step % 24

            features = self._build_paysim_feature_vector(
                amount=amount,
                channel=TYPE_TO_CHANNEL[txn_type],
                hour=hour,
                old_balance=amount * random.uniform(1.5, 10),
                is_fraud=False,
                step=step,
            )
            X.append(features)
            y.append(0)

        # Fraudulent transactions (PaySim fraud is primarily TRANSFER and CASH_OUT)
        for _ in range(n_fraud):
            txn_type = random.choice(["TRANSFER", "CASH_OUT"])
            amount = random.lognormvariate(12, 1.5)  # Fraud amounts are much higher
            amount = min(amount, 10_000_000)
            step = random.randint(1, 720)
            hour = step % 24

            features = self._build_paysim_feature_vector(
                amount=amount,
                channel=TYPE_TO_CHANNEL[txn_type],
                hour=hour,
                old_balance=amount * random.uniform(0.8, 1.1),  # Often drains account
                is_fraud=True,
                step=step,
            )
            X.append(features)
            y.append(1)

        # Shuffle
        combined = list(zip(X, y))
        random.shuffle(combined)
        X, y = zip(*combined)

        self.stats.update({
            "total_loaded": n_samples,
            "fraud_count": n_fraud,
            "legit_count": n_legit,
        })

        return list(X), list(y)

    def _build_paysim_feature_vector(self, amount: float, channel: str,
                                      hour: int, old_balance: float,
                                      is_fraud: bool, step: int) -> List[float]:
        """Build a feature vector matching PaySim patterns."""
        withdrawal_ratio = amount / max(old_balance, 1.0)

        features_dict = self.extractor.extract_all_features(
            amount=amount,
            currency="NGN",
            channel=channel,
            timestamp=f"2024-01-01T{hour:02d}:00:00Z",
            sender_id=f"C{random.randint(100000, 999999)}",
            receiver_id=f"M{random.randint(100000, 999999)}" if is_fraud else f"C{random.randint(100000, 999999)}",
            total_deposits=old_balance,
            total_withdrawals=amount if is_fraud else old_balance * random.uniform(0.1, 0.5),
            account_status="ACTIVE",
            total_txn_count=max(step // 24, 1),
            is_new_recipient=random.random() < (0.8 if is_fraud else 0.15),
            ip_address=None if (is_fraud and random.random() < 0.5) else "1.2.3.4",
            is_cross_border=random.random() < (0.2 if is_fraud else 0.02),
        )

        # Fraud-specific overrides
        if is_fraud:
            features_dict["withdrawal_deposit_ratio"] = min(withdrawal_ratio, 5.0)
            features_dict["is_ratio_spike"] = 1.0 if withdrawal_ratio > 0.9 else 0.0
            features_dict["amount_deviation_from_avg"] = random.uniform(3, 10)
            features_dict["is_night"] = 1.0 if random.random() < 0.4 else 0.0
            features_dict["device_changed"] = float(random.random() < 0.4)
            features_dict["ip_changed"] = float(random.random() < 0.5)

        return [features_dict.get(f, 0.0) for f in FEATURE_NAMES]

    def get_stats(self) -> dict:
        return self.stats


def train_on_paysim(csv_path: Optional[str] = None, n_samples: int = 50000) -> dict:
    """
    Convenience function to train all models on PaySim data.
    """
    from .ml_pipeline import FraudModelTrainer
    from .ensemble_scorer import EnsembleScorer

    loader = PaySimLoader(csv_path)
    X, y = loader.load_and_transform(max_samples=n_samples)

    # Train single model
    trainer = FraudModelTrainer()
    single_metrics = trainer.train(X, y, data_source="paysim")

    # Train ensemble
    ensemble = EnsembleScorer()
    ensemble_metrics = ensemble.train(X, y)

    result = {
        "data_source": "paysim",
        "samples": len(X),
        "fraud_count": sum(y),
        "legit_count": len(y) - sum(y),
        "single_model_metrics": single_metrics,
        "ensemble_metrics": ensemble_metrics,
        "loader_stats": loader.get_stats(),
    }

    logger.info(f"[PAYSIM] Training complete: {result}")
    return result


# Singleton
paysim_loader = PaySimLoader()
