"""Model governance for artifacts on disk (ensemble and ML-engine files).

Regulated fraud decisioning has to answer: which exact model artifact made this
decision, who trained it, on what data, and who approved it for production?
This registry records every trained artifact with its SHA-256 lineage, gates
production promotion behind explicit approval by a named person
(DRAFT -> PENDING_APPROVAL -> APPROVED -> RETIRED) and keeps an immutable status
trail. Development is exempt (bootstrap models auto-approve); production is strict.

It complements ``model_registry``, which trains champion/challenger models from
analyst outcomes and keeps them in the database.
"""
import hashlib
import json
from pathlib import Path
import logging
import os
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from sqlmodel import Field, SQLModel, Session, select

logger = logging.getLogger("sentinel.model_governance")


class ModelStatus(str, Enum):
    DRAFT = "DRAFT"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    RETIRED = "RETIRED"
    REJECTED = "REJECTED"


class ModelRecord(SQLModel, table=True):
    """Lineage + approval record for one trained model artifact."""
    __tablename__ = "model_record"

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)                       # e.g. "ensemble", "fraud_xgb"
    version: int                                        # monotonic per name
    artifact_sha256: str                                # integrity of the .pkl/.joblib
    artifact_path: str
    algorithm: str = ""
    dataset_source: str = ""                            # synthetic | paysim | kafka_stream | ...
    dataset_samples: int = 0
    metrics_json: str = "{}"
    status: str = ModelStatus.DRAFT.value
    created_by: str = "system"
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    parent_version: Optional[int] = None
    notes: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    deployed_at: Optional[str] = None                   # when this artifact became the serving file
    deployed_by: Optional[str] = None


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return "unavailable"
    return digest.hexdigest()


class ModelRegistry:
    """Registration, approval workflow, and the production promotion gate."""

    def __init__(self):
        self._is_production = os.getenv("ENV", "development").lower() == "production"

    @staticmethod
    def _require_production_approval() -> bool:
        return os.getenv("ENV", "development").lower() == "production"

    def register(
        self,
        name: str,
        artifact_path,
        algorithm: str = "",
        dataset_source: str = "",
        dataset_samples: int = 0,
        metrics: Optional[Dict] = None,
        notes: str = "",
        created_by: str = "system",
        parent_version: Optional[int] = None,
    ) -> Dict:
        """Register a freshly-trained artifact. Auto-approves only outside production."""
        from .database import engine
        version_hash = sha256_file(artifact_path)
        with Session(engine) as session:
            latest = session.exec(
                select(ModelRecord).where(ModelRecord.name == name)
                .order_by(ModelRecord.version.desc())
            ).first()
            version = (latest.version + 1) if latest else 1
            status = (
                ModelStatus.DRAFT.value if self._require_production_approval()
                else ModelStatus.APPROVED.value
            )
            record = ModelRecord(
                name=name,
                version=version,
                artifact_sha256=version_hash,
                artifact_path=str(artifact_path),
                algorithm=algorithm,
                dataset_source=dataset_source or "unknown",
                dataset_samples=dataset_samples,
                metrics_json=json.dumps(metrics or {}),
                status=status,
                created_by=created_by,
                notes=notes,
                parent_version=parent_version,
                approved_by=None if self._require_production_approval() else "dev_auto_approval",
                approved_at=None if self._require_production_approval() else datetime.now(timezone.utc).isoformat(),
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            result = self._to_dict(record)
        logger.info("[REGISTRY] Registered %s v%d (%s)", name, version, status)
        return result

    def transition(self, record_id: int, new_status: ModelStatus, actor: str,
                   require_approval_flow: bool = True) -> Dict:
        """
        Apply a governance state transition. Only PENDING_APPROVAL/APPROVED
        artifacts may be promoted to APPROVED; RETIRED is terminal.
        """
        from .database import engine
        allowed = {
            ModelStatus.PENDING_APPROVAL: {ModelStatus.APPROVED, ModelStatus.REJECTED},
            ModelStatus.DRAFT: {ModelStatus.PENDING_APPROVAL, ModelStatus.REJECTED},
            ModelStatus.APPROVED: {ModelStatus.RETIRED},
        }
        with Session(engine) as session:
            record = session.get(ModelRecord, record_id)
            if record is None:
                raise ValueError(f"model record {record_id} not found")
            current = ModelStatus(record.status)
            if current == ModelStatus.RETIRED:
                raise ValueError("retired models are immutable")
            if require_approval_flow and new_status not in allowed.get(current, set()):
                raise ValueError(f"cannot move {name_str(current)} -> {name_str(new_status)}")
            if (new_status == ModelStatus.APPROVED and self._require_production_approval()
                    and actor and actor == record.created_by):
                raise ValueError("four-eyes: the approver must not be the person who created the artifact")
            record.status = new_status.value
            if new_status == ModelStatus.APPROVED:
                if self._require_production_approval() and not actor:
                    raise ValueError("production approval requires an identified approver")
                record.approved_by = actor or "dev_auto_approval"
                record.approved_at = datetime.now(timezone.utc).isoformat()
            session.add(record)
            session.commit()
            session.refresh(record)
            return self._to_dict(record)

    def deploy(self, record_id: int, actor: str) -> Dict:
        """Make an approved artifact the serving file for its model, atomically.

        The artifact is re-hashed against its record, copied beside the serving file and moved into place in one
        rename, so a worker never reads half a file. Earlier deployed versions of the same model are retired,
        so their files can no longer pass verification if copied back. Every worker reloads within
        MODEL_RELOAD_SECONDS (each checks the serving file before scoring).
        """
        from .database import engine

        if not actor:
            raise ValueError("deployment requires an identified actor")
        with Session(engine) as session:
            record = session.get(ModelRecord, record_id)
            if record is None:
                raise ValueError(f"model record {record_id} not found")
            if record.status != ModelStatus.APPROVED.value:
                raise ValueError(f"only APPROVED artifacts can be deployed (this one is {record.status})")
            target = serving_path(record.name)
            blob = Path(record.artifact_path).read_bytes()
            if hashlib.sha256(blob).hexdigest() != record.artifact_sha256:
                raise ValueError("the artifact on disk no longer matches its registered digest")
            if Path(record.artifact_path).resolve() != target.resolve():
                tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
                with open(tmp, "wb") as handle:
                    handle.write(blob)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, target)
            previous = session.exec(select(ModelRecord).where(
                ModelRecord.name == record.name, ModelRecord.id != record.id,
                ModelRecord.status == ModelStatus.APPROVED.value, ModelRecord.deployed_at.is_not(None))).all()
            for old in previous:
                old.status = ModelStatus.RETIRED.value
                old.notes = (old.notes + f" | retired when v{record.version} was deployed").strip(" |")
                session.add(old)
            record.deployed_at = datetime.now(timezone.utc).isoformat()
            record.deployed_by = actor
            session.add(record)
            session.commit()
            session.refresh(record)
            logger.info("[REGISTRY] Deployed %s v%d to %s by %s", record.name, record.version, target, actor)
            return self._to_dict(record)

    def active_approved(self, name: str) -> Optional[Dict]:
        """The currently-approved record for a model name (highest version)."""
        from .database import engine
        with Session(engine) as session:
            record = session.exec(
                select(ModelRecord)
                .where(ModelRecord.name == name)
                .where(ModelRecord.status == ModelStatus.APPROVED.value)
                .order_by(ModelRecord.version.desc())
            ).first()
            return self._to_dict(record) if record else None

    def verify_artifact_integrity(self, record_id: int) -> bool:
        """Recompute the artifact hash from disk against the registered digest."""
        from .database import engine
        with Session(engine) as session:
            record = session.get(ModelRecord, record_id)
            if record is None:
                return False
            return sha256_file(record.artifact_path) == record.artifact_sha256

    def list_records(self, name: Optional[str] = None) -> List[Dict]:
        from .database import engine
        with Session(engine) as session:
            statement = select(ModelRecord)
            if name:
                statement = statement.where(ModelRecord.name == name)
            records = session.exec(statement.order_by(ModelRecord.id.desc())).all()
            return [self._to_dict(r) for r in records]

    @staticmethod
    def _to_dict(record: ModelRecord) -> Dict:
        try:
            metrics = json.loads(record.metrics_json)
        except (ValueError, TypeError):
            metrics = {}
        return {
            "id": record.id,
            "name": record.name,
            "version": record.version,
            "artifact_path": record.artifact_path,
            "artifact_sha256": record.artifact_sha256[:16],
            "algorithm": record.algorithm,
            "dataset_source": record.dataset_source,
            "dataset_samples": record.dataset_samples,
            "metrics": metrics,
            "status": record.status,
            "created_by": record.created_by,
            "approved_by": record.approved_by,
            "approved_at": record.approved_at,
            "parent_version": record.parent_version,
            "notes": record.notes,
            "created_at": record.created_at,
            "deployed_at": record.deployed_at,
            "deployed_by": record.deployed_by,
        }


class UnverifiedArtifactError(RuntimeError):
    """A model file that does not match an approved, registered artifact."""


def load_verified_artifact(path, name: str):
    """Unpickle a model file only if it is the artifact governance approved.

    Unpickling runs code, so a file swapped on disk is code execution. The bytes are read
    once, hashed, compared with the approved record for ``name`` and only then loaded (no
    gap between check and use). In production an unregistered or modified file is refused;
    elsewhere it loads with a warning, so local experiments keep working.
    """
    import pickle
    from pathlib import Path

    blob = Path(path).read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    verified = False
    try:
        verified = digest in _approved_digests(name)
    except Exception as exc:  # registry unavailable
        logger.warning("Model governance lookup failed for %s: %s", name, exc)
    if not verified:
        message = (f"Model artifact {path} for '{name}' is not an approved registered artifact "
                   f"(sha256 {digest[:16]}…)")
        if os.getenv("ENV", "development").strip().lower() == "production":
            raise UnverifiedArtifactError(message)
        logger.warning("%s; loading anyway outside production", message)
    return pickle.loads(blob)  # noqa: S301  # nosec B301 - production loads only reviewer-approved SHA-256 digests


def _approved_digests(name: str) -> set:
    """Digests of every approved (not retired) artifact of this model: approving a candidate must not make the
    file still being served fail verification before the candidate is deployed."""
    from .database import engine
    with Session(engine) as session:
        return set(session.exec(select(ModelRecord.artifact_sha256).where(
            ModelRecord.name == name, ModelRecord.status == ModelStatus.APPROVED.value)).all())


def serving_path(name: str) -> Path:
    if name == "ml_classifier":
        from . import ml_pipeline
        return Path(ml_pipeline.MODEL_PATH)
    if name == "ensemble":
        from . import ensemble_scorer
        return Path(ensemble_scorer.ENSEMBLE_PATH)
    raise ValueError(f"no serving path for model '{name}'")


def _full_sha(record_id: int) -> Optional[str]:
    from .database import engine
    with Session(engine) as session:
        record = session.get(ModelRecord, record_id)
        return record.artifact_sha256 if record else None


def name_str(status: ModelStatus) -> str:
    return status.value


model_governance = ModelRegistry()
