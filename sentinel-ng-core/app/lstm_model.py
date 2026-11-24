"""
LSTM Sequence Model for Temporal Fraud Detection
Detects fraud patterns in transaction sequences:
- Velocity anomalies (sudden burst of transactions)
- Behavioral drift (spending pattern changes)
- Time-series anomalies (unusual transaction timing)

Pure-Python implementation — no PyTorch/TensorFlow required.
For GPU acceleration, swap in a PyTorch LSTM.
"""
import math
import random
import logging
import pickle
from typing import List, Dict, Tuple, Optional
from datetime import datetime
from pathlib import Path
import os

logger = logging.getLogger("sentinel.ml.lstm")

MODEL_DIR = Path(os.getenv("MODEL_DIR", "/tmp/sentinel_models"))  # nosec B108 - development default; production config refuses /tmp (app/config.py)
LSTM_PATH = MODEL_DIR / "lstm_v1.pkl"

# Sequence features: amount, hour, channel, time_delta, is_fraud_context
SEQ_FEATURE_DIM = 5
HIDDEN_SIZE = 32
SEQUENCE_LENGTH = 10  # Look at last 10 transactions


class LSTMCell:
    """
    Pure-Python LSTM cell implementation.
    
    Gates:
    - Forget gate: decides what to drop from cell state
    - Input gate: decides what new info to store
    - Output gate: decides what to output from cell state
    """

    def __init__(self, input_size: int, hidden_size: int):
        self.input_size = input_size
        self.hidden_size = hidden_size

        # Xavier initialization
        scale = math.sqrt(2.0 / (input_size + hidden_size))
        combined = input_size + hidden_size

        # Forget gate weights
        self.Wf = [[random.gauss(0, scale) for _ in range(combined)] for _ in range(hidden_size)]
        self.bf = [1.0] * hidden_size  # Initialize forget bias to 1 (remember by default)

        # Input gate weights
        self.Wi = [[random.gauss(0, scale) for _ in range(combined)] for _ in range(hidden_size)]
        self.bi = [0.0] * hidden_size

        # Candidate weights
        self.Wc = [[random.gauss(0, scale) for _ in range(combined)] for _ in range(hidden_size)]
        self.bc = [0.0] * hidden_size

        # Output gate weights
        self.Wo = [[random.gauss(0, scale) for _ in range(combined)] for _ in range(hidden_size)]
        self.bo = [0.0] * hidden_size

    @staticmethod
    def _sigmoid(x: float) -> float:
        return 1.0 / (1.0 + math.exp(-max(min(x, 500), -500)))

    @staticmethod
    def _tanh(x: float) -> float:
        return math.tanh(max(min(x, 500), -500))

    def _matmul_bias(self, W: List[List[float]], b: List[float],
                     x: List[float]) -> List[float]:
        """Matrix-vector multiplication + bias."""
        result = []
        for j in range(self.hidden_size):
            val = b[j]
            for i in range(len(x)):
                val += W[j][i] * x[i]
            result.append(val)
        return result

    def forward(self, x: List[float], h_prev: List[float],
                c_prev: List[float]) -> Tuple[List[float], List[float]]:
        """
        LSTM forward pass for a single timestep.
        Returns (h_next, c_next).
        """
        # Concatenate input and previous hidden state
        combined = x + h_prev

        # Forget gate
        f_raw = self._matmul_bias(self.Wf, self.bf, combined)
        f = [self._sigmoid(v) for v in f_raw]

        # Input gate
        i_raw = self._matmul_bias(self.Wi, self.bi, combined)
        i = [self._sigmoid(v) for v in i_raw]

        # Candidate cell state
        c_raw = self._matmul_bias(self.Wc, self.bc, combined)
        c_tilde = [self._tanh(v) for v in c_raw]

        # New cell state = forget * old + input * candidate
        c_next = [f[j] * c_prev[j] + i[j] * c_tilde[j] for j in range(self.hidden_size)]

        # Output gate
        o_raw = self._matmul_bias(self.Wo, self.bo, combined)
        o = [self._sigmoid(v) for v in o_raw]

        # Hidden state = output * tanh(cell)
        h_next = [o[j] * self._tanh(c_next[j]) for j in range(self.hidden_size)]

        return h_next, c_next


class SequenceFraudDetector:
    """
    LSTM-based sequence fraud detector.
    
    Analyzes the temporal sequence of a user's transactions
    to detect behavioral anomalies that single-transaction
    scoring would miss.
    
    Key Patterns Detected:
    1. Velocity anomaly — sudden burst of transactions
    2. Amount escalation — progressive amount increases (testing limits)
    3. Channel switching — unusual channel changes (web→ATM→mobile)
    4. Time pattern break — transactions at unusual hours
    5. Rapid recipient changes — many new recipients in sequence
    """

    def __init__(self):
        self.lstm = LSTMCell(SEQ_FEATURE_DIM, HIDDEN_SIZE)
        self.output_weights = [random.gauss(0, 0.1) for _ in range(HIDDEN_SIZE)]
        self.output_bias = 0.0
        self.is_trained = False

    def _encode_transaction(self, txn: dict) -> List[float]:
        """Encode a single transaction into a fixed-size feature vector."""
        amount_norm = min(txn.get("amount", 0) / 1_000_000, 1.0)

        hour = txn.get("hour", 12)
        hour_sin = math.sin(2 * math.pi * hour / 24)

        channel_map = {"WEB": 0.0, "MOBILE": 0.25, "ATM": 0.5, "POS": 0.75, "USSD": 1.0}
        channel = channel_map.get(txn.get("channel", "WEB").upper(), 0.5)

        # Time delta from previous transaction (in hours, capped)
        time_delta = min(txn.get("time_delta_hours", 24) / 168, 1.0)  # Normalize to week

        # Contextual risk flag
        is_new_recipient = 1.0 if txn.get("is_new_recipient", False) else 0.0

        return [amount_norm, hour_sin, channel, time_delta, is_new_recipient]

    def predict_sequence_risk(self, transaction_history: List[dict]) -> dict:
        """
        Analyze a sequence of transactions and return risk assessment.
        
        Args:
            transaction_history: List of transaction dicts (oldest first),
                                 each with: amount, hour, channel, time_delta_hours, is_new_recipient
        """
        if not transaction_history:
            return {"sequence_risk": 0.0, "patterns": [], "confidence": 0.0}

        # Pad or truncate to SEQUENCE_LENGTH
        if len(transaction_history) < SEQUENCE_LENGTH:
            padding = [{"amount": 0, "hour": 12, "channel": "WEB",
                        "time_delta_hours": 24, "is_new_recipient": False}]
            transaction_history = padding * (SEQUENCE_LENGTH - len(transaction_history)) + transaction_history
        else:
            transaction_history = transaction_history[-SEQUENCE_LENGTH:]

        # Run LSTM over the sequence
        h = [0.0] * HIDDEN_SIZE
        c = [0.0] * HIDDEN_SIZE

        hidden_states = []
        for txn in transaction_history:
            x = self._encode_transaction(txn)
            h, c = self.lstm.forward(x, h, c)
            hidden_states.append(h[:])

        # Output layer: sigmoid on final hidden state
        z = sum(w * h_val for w, h_val in zip(self.output_weights, h)) + self.output_bias
        sequence_risk = 1.0 / (1.0 + math.exp(-max(min(z, 500), -500)))

        # Pattern detection (rule-based on raw sequence)
        patterns = self._detect_sequence_patterns(transaction_history)

        # Boost risk based on detected patterns
        pattern_boost = len(patterns) * 0.05
        final_risk = min(sequence_risk + pattern_boost, 1.0)

        return {
            "sequence_risk": round(final_risk, 4),
            "sequence_score": round(final_risk * 100, 2),
            "lstm_raw_output": round(sequence_risk, 4),
            "patterns_detected": patterns,
            "pattern_count": len(patterns),
            "sequence_length": len(transaction_history),
            "confidence": round(min(len(transaction_history) / SEQUENCE_LENGTH, 1.0), 2),
        }

    def _detect_sequence_patterns(self, history: List[dict]) -> List[str]:
        """Detect known fraudulent sequence patterns."""
        patterns = []
        amounts = [t.get("amount", 0) for t in history]
        hours = [t.get("hour", 12) for t in history]
        deltas = [t.get("time_delta_hours", 24) for t in history]
        channels = [t.get("channel", "WEB") for t in history]

        # 1. Velocity anomaly — more than 5 transactions with <1h gaps
        rapid_count = sum(1 for d in deltas[-5:] if d < 1.0)
        if rapid_count >= 3:
            patterns.append("VELOCITY_ANOMALY")

        # 2. Amount escalation — each transaction larger than previous
        if len(amounts) >= 4:
            recent = amounts[-4:]
            if all(recent[i] < recent[i+1] for i in range(len(recent)-1)) and recent[-1] > recent[0] * 2:
                patterns.append("AMOUNT_ESCALATION")

        # 3. Night clustering — 3+ consecutive night transactions
        night_streak = 0
        for h in hours[-5:]:
            if h < 6 or h > 22:
                night_streak += 1
            else:
                night_streak = 0
        if night_streak >= 3:
            patterns.append("NIGHT_CLUSTERING")

        # 4. Channel hopping — 3+ different channels in last 5 transactions
        recent_channels = set(channels[-5:])
        if len(recent_channels) >= 3:
            patterns.append("CHANNEL_HOPPING")

        # 5. New recipient burst — 3+ new recipients in sequence
        new_recip_count = sum(1 for t in history[-5:] if t.get("is_new_recipient", False))
        if new_recip_count >= 3:
            patterns.append("NEW_RECIPIENT_BURST")

        # 6. Round amount sequence — multiple round amounts in succession
        round_count = sum(1 for a in amounts[-5:] if a > 0 and a % 1000 == 0)
        if round_count >= 3:
            patterns.append("ROUND_AMOUNT_SEQUENCE")

        # 7. Dormancy break — long gap followed by rapid activity
        if len(deltas) >= 3 and deltas[-3] > 168 and deltas[-1] < 2:  # Week dormant, then rapid
            patterns.append("DORMANCY_BREAK")

        return patterns

    def train(self, sequences: List[List[dict]], labels: List[int],
              epochs: int = 30, lr: float = 0.001):
        """
        Train LSTM on labeled transaction sequences.
        Uses truncated backpropagation through time (TBPTT) approximation.
        """
        logger.info(f"[LSTM] Training on {len(sequences)} sequences, {epochs} epochs...")

        for epoch in range(epochs):
            total_loss = 0.0
            for seq, label in zip(sequences, labels):
                # Forward pass
                result = self.predict_sequence_risk(seq)
                pred = result["lstm_raw_output"]

                # Binary cross-entropy loss
                eps = 1e-7
                loss = -(label * math.log(pred + eps) + (1 - label) * math.log(1 - pred + eps))
                total_loss += loss

                # Simplified gradient update (output layer only for speed)
                error = pred - label
                h = [0.0] * HIDDEN_SIZE
                c = [0.0] * HIDDEN_SIZE
                for txn in seq[-SEQUENCE_LENGTH:]:
                    x = self._encode_transaction(txn)
                    h, c = self.lstm.forward(x, h, c)

                for j in range(HIDDEN_SIZE):
                    self.output_weights[j] -= lr * error * h[j]
                self.output_bias -= lr * error

            if (epoch + 1) % 10 == 0:
                avg_loss = total_loss / max(len(sequences), 1)
                logger.info(f"[LSTM] Epoch {epoch+1}/{epochs}, Loss: {avg_loss:.4f}")

        self.is_trained = True
        self._save()
        logger.info("[LSTM] Training complete")

    def _save(self):
        try:
            with open(LSTM_PATH, "wb") as f:
                pickle.dump({
                    "lstm": self.lstm,
                    "output_weights": self.output_weights,
                    "output_bias": self.output_bias,
                }, f)
        except Exception as e:
            logger.error(f"[LSTM] Save failed: {e}")

    def _load(self):
        try:
            if LSTM_PATH.exists():
                from .model_governance import load_verified_artifact
                data = load_verified_artifact(LSTM_PATH, "lstm")
                self.lstm = data["lstm"]
                self.output_weights = data["output_weights"]
                self.output_bias = data["output_bias"]
                self.is_trained = True
        except Exception as e:
            logger.error(f"[LSTM] Load failed: {e}")


# Singleton
sequence_detector = SequenceFraudDetector()
