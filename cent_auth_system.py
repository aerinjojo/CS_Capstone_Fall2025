"""
Centralized Identity Authentication System
Simulates NYU's current centralized authentication system


"""

import time
import random
from typing import Dict, List, Tuple
from dataclasses import dataclass


@dataclass
class CentralizedAuthToken:
    token_id: str
    user_id: str
    issued_at: float
    expires_at: float
    session_data: Dict
    
    def is_valid(self) -> bool:
        return time.time() < self.expires_at


class CentralizedAuthSystem:
    """
    Microsoft Entra + Duo + AWS architecture
    """
    
    def __init__(self, base_latency: float = 0.15):
        self.base_latency = base_latency  # Base latency for US-China connection
        self.mfa_latency = 0.08  # Additional MFA (Duo) latency
        self.active_tokens: Dict[str, CentralizedAuthToken] = {}
        self.revoked_tokens: Dict[str, float] = {}  # token_id -> revocation_time
        self.token_ttl = 3600  # 1 hour session tokens
        self.revocation_propagation_delay = 5.0  # Slow global propagation
        self.auth_log: List[Dict] = []
    
    def authenticate(self, user_id: str) -> Tuple[bool, str, Dict]:
        """
        Simulate full centralized authentication flow:
        Client (Shanghai) -> Microsoft Entra (US) -> Duo (HK) -> AWS (US East)
        """
        start_time = time.time()
        metrics = {
            "steps": [],
            "latencies": {}
        }
        
        # Step 1: Request to Microsoft Entra (US)
        time.sleep(self.base_latency)
        metrics["steps"].append("entra_request")
        metrics["latencies"]["entra_request"] = self.base_latency
        
        # Step 2: MFA challenge via Duo (Hong Kong)
        mfa_latency = self.mfa_latency + random.uniform(0, 0.05)
        time.sleep(mfa_latency)
        metrics["steps"].append("duo_mfa")
        metrics["latencies"]["duo_mfa"] = mfa_latency
        
        # Step 3: Token issuance from AWS
        aws_latency = 0.05 + random.uniform(0, 0.03)
        time.sleep(aws_latency)
        metrics["steps"].append("aws_token_issue")
        metrics["latencies"]["aws_token_issue"] = aws_latency
        
        # Generate token
        token_id = f"token-{int(time.time() * 1000)}-{user_id}"
        issued_at = time.time()
        expires_at = issued_at + self.token_ttl
        
        token = CentralizedAuthToken(
            token_id=token_id,
            user_id=user_id,
            issued_at=issued_at,
            expires_at=expires_at,
            session_data={"source": "entra", "mfa": "duo"}
        )
        
        self.active_tokens[token_id] = token
        
        total_latency = time.time() - start_time
        metrics["total_latency"] = total_latency
        metrics["login_steps"] = 3
        metrics["privacy_exposure"] = "high"  # Data passes through 3 external providers
        
        self.auth_log.append({
            "user_id": user_id,
            "token_id": token_id,
            "timestamp": time.time(),
            "success": True,
            "latency": total_latency
        })
        
        return True, token_id, metrics
    
    def validate_token(self, token_id: str) -> Tuple[bool, str, Dict]:
        """Validate a token (simulates offline validation with occasional revocation checks)"""
        start_time = time.time()
        
        # Check if token exists
        if token_id not in self.active_tokens:
            return False, "Token not found", {"latency": time.time() - start_time}
        
        token = self.active_tokens[token_id]
        
        # Check expiration (local check, fast)
        if not token.is_valid():
            return False, "Token expired", {"latency": time.time() - start_time}
        
        # Check revocation (slow - needs to query central revocation list)
        # Simulate that revocation checks happen only occasionally due to caching
        if random.random() < 0.3:  # 30% of validations actually check revocation
            time.sleep(0.05)  # Network latency to revocation service
            if token_id in self.revoked_tokens:
                revocation_time = self.revoked_tokens[token_id]
                # Check if revocation has propagated (delayed)
                if time.time() - revocation_time > self.revocation_propagation_delay:
                    return False, "Token revoked", {"latency": time.time() - start_time}
        
        return True, "Valid", {"latency": time.time() - start_time}
    
    def revoke_token(self, token_id: str):
        """Revoke a token (slow propagation to all validators)"""
        if token_id in self.active_tokens:
            self.revoked_tokens[token_id] = time.time()
            print(f"[Centralized] Token {token_id} revoked (propagation delay: {self.revocation_propagation_delay}s)")

