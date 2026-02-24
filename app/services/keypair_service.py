from sqlalchemy.orm import Session
from app.models.user import User
from app.models.user_keypair import UserKeyPair
from typing import Optional, Tuple


class KeyPairService:
    """
    Service for managing user RSA key pairs.
    All crypto (generation, encryption) must happen client-side; the server only stores blobs.
    """
    
    def __init__(self, db: Session):
        self.db = db
    
    def get_user_public_key(self, user_id: int) -> Optional[str]:
        """Get user's active public key in PEM format"""
        key_pair = self._get_active_keypair(user_id)
        if not key_pair:
            return None
        return key_pair.public_key_pem
    
    def get_user_encrypted_private_key(self, user_id: int) -> Optional[Tuple[str, str]]:
        """
        Get user's encrypted private key blob and salt.
        """
        key_pair = self._get_active_keypair(user_id)
        if not key_pair:
            return None
        return key_pair.encrypted_private_key, key_pair.key_salt
    
    def list_user_keypairs(self, user_id: int, include_inactive: bool = False):
        """List all key pairs for a user"""
        query = self.db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id)
        
        if not include_inactive:
            query = query.filter(UserKeyPair.is_active == True)
        
        return query.order_by(UserKeyPair.created_at.desc()).all()
    
    def revoke_keypair(self, keypair_id: int, user_id: int) -> bool:
        """Revoke/deactivate a specific key pair"""
        key_pair = self.db.query(UserKeyPair).filter(
            UserKeyPair.id == keypair_id,
            UserKeyPair.user_id == user_id
        ).first()
        
        if not key_pair:
            return False
        
        key_pair.is_active = False
        self.db.commit()
        
        return True
    
    def get_all_public_keys(self) -> dict:
        """Get all users' public keys for encryption purposes"""
        keypairs = self.db.query(UserKeyPair).filter(
            UserKeyPair.is_active == True
        ).join(User).all()
        
        return {
            kp.user_id: {
                "username": kp.user.username,
                "public_key": kp.public_key_pem
            }
            for kp in keypairs
        }
    
    def store_encrypted_private_key(
        self, 
        user_id: int, 
        encrypted_private_key: str, 
        key_salt: str,
        public_key_pem: str = None
    ) -> bool:
        """Store or update user's encrypted private key vault. Requires public key."""
        if not public_key_pem or not encrypted_private_key or not key_salt:
            return False
        try:
            # Deactivate existing keypairs
            self._deactivate_user_keypairs(user_id)
            
            # Create new keypair record
            keypair = UserKeyPair(
                user_id=user_id,
                public_key_pem=public_key_pem,
                encrypted_private_key=encrypted_private_key,
                key_salt=key_salt,
                key_algorithm="RSA-4096",
                is_active=True
            )
            
            self.db.add(keypair)
            self.db.commit()
            self.db.refresh(keypair)
            
            return True
            
        except Exception:
            self.db.rollback()
            return False
    
    def get_encrypted_private_key(self, user_id: int) -> Optional[dict]:
        """Get user's encrypted private key vault data"""
        keypair = self._get_active_keypair(user_id)
        if not keypair:
            return None
        
        return {
            "encrypted_private_key": keypair.encrypted_private_key,
            "key_salt": keypair.key_salt,
            "created_at": keypair.created_at.isoformat(),
            "key_algorithm": keypair.key_algorithm
        }
    
    def _get_active_keypair(self, user_id: int) -> Optional[UserKeyPair]:
        """Get user's active key pair"""
        return self.db.query(UserKeyPair).filter(
            UserKeyPair.user_id == user_id,
            UserKeyPair.is_active == True
        ).order_by(UserKeyPair.created_at.desc()).first()
    
    def _deactivate_user_keypairs(self, user_id: int) -> None:
        """Deactivate all existing key pairs for user"""
        self.db.query(UserKeyPair).filter(
            UserKeyPair.user_id == user_id,
            UserKeyPair.is_active == True
        ).update({"is_active": False})
