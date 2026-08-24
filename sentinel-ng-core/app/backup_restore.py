import os
import subprocess
import shutil
from datetime import datetime, timezone
from typing import Dict, Optional


class BackupService:
    """Database backup and restore automation."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        self.backup_dir = os.getenv("BACKUP_DIR", "/backups")
        self.s3_bucket = os.getenv("S3_BACKUP_BUCKET", "")
    
    def _get_db_path(self) -> str:
        if "sqlite" in self.db_url:
            return self.db_url.replace("sqlite:///", "")
        return ""
    
    def create_backup(self, tenant_id: Optional[str] = None) -> Dict:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_id = f"backup_{timestamp}"
        
        db_path = self._get_db_path()
        
        if not db_path:
            return {"error": "Backup only supported for SQLite"}
        
        os.makedirs(self.backup_dir, exist_ok=True)
        backup_file = os.path.join(self.backup_dir, f"{backup_id}.db")
        
        try:
            shutil.copy2(db_path, backup_file)
            
            backup_info = {
                "backup_id": backup_id,
                "timestamp": timestamp,
                "file": backup_file,
                "size_bytes": os.path.getsize(backup_file),
                "status": "success"
            }
            
            if self.s3_bucket:
                self._upload_to_s3(backup_file, backup_id)
                backup_info["s3_location"] = f"s3://{self.s3_bucket}/{backup_id}.db"
            
            return backup_info
            
        except Exception as e:
            return {"error": str(e), "status": "failed"}
    
    def restore_backup(self, backup_id: str) -> Dict:
        backup_file = os.path.join(self.backup_dir, f"{backup_id}.db")
        
        if not os.path.exists(backup_file):
            if self.s3_bucket:
                self._download_from_s3(backup_file, backup_id)
            else:
                return {"error": "Backup not found"}
        
        db_path = self._get_db_path()
        
        if not db_path:
            return {"error": "Restore only supported for SQLite"}
        
        try:
            shutil.copy2(backup_file, db_path)
            return {"status": "success", "restored_from": backup_file}
        except Exception as e:
            return {"error": str(e), "status": "failed"}
    
    def list_backups(self) -> list:
        if not os.path.exists(self.backup_dir):
            return []
        
        backups = []
        for f in os.listdir(self.backup_dir):
            if f.endswith(".db"):
                full_path = os.path.join(self.backup_dir, f)
                backups.append({
                    "backup_id": f.replace(".db", ""),
                    "file": full_path,
                    "size_bytes": os.path.getsize(full_path),
                    "created": datetime.fromtimestamp(os.path.getctime(full_path)).isoformat()
                })
        
        return sorted(backups, key=lambda x: x["created"], reverse=True)
    
    def delete_backup(self, backup_id: str) -> bool:
        backup_file = os.path.join(self.backup_dir, f"{backup_id}.db")
        
        if os.path.exists(backup_file):
            os.remove(backup_file)
            return True
        
        return False
    
    def _upload_to_s3(self, file_path: str, backup_id: str):
        try:
            import boto3
            s3 = boto3.client("s3")
            s3.upload_file(
                file_path,
                self.s3_bucket,
                f"{backup_id}.db"
            )
        except Exception as e:
            print(f"S3 upload failed: {e}")
    
    def _download_from_s3(self, file_path: str, backup_id: str):
        try:
            import boto3
            s3 = boto3.client("s3")
            s3.download_file(self.s3_bucket, f"{backup_id}.db", file_path)
        except Exception as e:
            print(f"S3 download failed: {e}")


backup_service = BackupService()
