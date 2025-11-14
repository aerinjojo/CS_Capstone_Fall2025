"""
Decentralized Identity Authentication System

This module implements a permissioned blockchain-based DID system
with Issuer, Holder, and Verifier nodes.
"""

import hashlib
import json
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
import secrets
from collections import defaultdict


@dataclass
class VerifiableCredential:
    """Represents a cryptographically signed credential"""
    vc_id: str
    holder_did: str
    issuer_did: str
    issued_at: float
    expires_at: float
    claims: Dict
    signature: str
    nonce: Optional[str] = None
    
    def to_dict(self):
        return asdict(self)
    
    def is_expired(self) -> bool:
        return time.time() > self.expires_at


@dataclass
class VerifiablePresentation:
    """Represents a presentation of credentials with challenge binding"""
    vp_id: str
    holder_did: str
    credential: VerifiableCredential
    challenge: str
    timestamp: float
    signature: str
    
    def to_dict(self):
        return asdict(self)


@dataclass
class Block:
    """Blockchain block containing credential events"""
    index: int
    timestamp: float
    transactions: List[Dict]
    previous_hash: str
    nonce: int
    hash: str


class CryptoUtils:
    """Cryptographic utilities for signing and verification"""
    
    @staticmethod
    def generate_keypair() -> Tuple[str, str]:
        """Generate a public/private key pair (simulated)"""
        private_key = secrets.token_hex(32)
        public_key = hashlib.sha256(private_key.encode()).hexdigest()
        return private_key, public_key
    
    @staticmethod
    def sign(data: str, private_key: str) -> str:
        """Sign data with private key"""
        # Simulated signing: incorporate the public key derived from the private key
        # so the verifier can validate using only the public key in this simulation.
        public_key = hashlib.sha256(private_key.encode()).hexdigest()
        combined = f"{data}:{public_key}"
        return hashlib.sha256(combined.encode()).hexdigest()
    
    @staticmethod
    def verify_signature(data: str, signature: str, public_key: str) -> bool:
        """Verify signature using the issuer's public key (simulation).

        This function recomputes the expected signature using the public key
        (the real implementation would use asymmetric verification).
        """
        expected_sig = hashlib.sha256(f"{data}:{public_key}".encode()).hexdigest()
        return signature == expected_sig
    
    @staticmethod
    def hash_data(data: str) -> str:
        """Create SHA-256 hash of data"""
        return hashlib.sha256(data.encode()).hexdigest()


class Blockchain:
    """Permissioned blockchain ledger for credential events"""
    
    def __init__(self):
        self.chain: List[Block] = []
        # In a permissioned design we commit authorized transactions immediately
        # instead of using a mining/pending pool model.
        self.revocation_registry: Dict[str, float] = {}  # vc_id -> revocation_timestamp
        self.authorized_nodes: Dict[str, str] = {}  # node_did -> public_key
        self.create_genesis_block()
    
    def create_genesis_block(self):
        """Create the first block in the chain"""
        genesis_block = Block(
            index=0,
            timestamp=time.time(),
            transactions=[{"type": "genesis", "data": "Genesis Block"}],
            previous_hash="0",
            nonce=0,
            hash=""
        )
        genesis_block.hash = self.calculate_hash(genesis_block)
        self.chain.append(genesis_block)
    
    def calculate_hash(self, block: Block) -> str:
        """Calculate hash for a block"""
        block_data = f"{block.index}{block.timestamp}{json.dumps(block.transactions)}{block.previous_hash}{block.nonce}"
        return hashlib.sha256(block_data.encode()).hexdigest()
    
    def register_authorized_node(self, node_did: str, public_key: str):
        """Register a node (by DID) that is allowed to commit transactions to the ledger."""
        self.authorized_nodes[node_did] = public_key

    def add_transaction(self, transaction: Dict):
        """Add and immediately commit a transaction if the signer is authorized.

        Permissioned behavior: transactions that include an authorized signer DID
        (for example 'issuer_did') are committed as single-transaction blocks
        right away. Unauthorized attempts are rejected.
        """
        transaction['timestamp'] = time.time()

        # Determine the signing DID from common transaction fields
        signer_did = transaction.get('issuer_did') or transaction.get('verifier_did') or transaction.get('holder_did')

        # Allow genesis type without signer
        if transaction.get('type') == 'genesis' and signer_did is None:
            signer_authorized = True
        else:
            signer_authorized = signer_did in self.authorized_nodes

        if not signer_authorized:
            print(f"[Blockchain] Unauthorized transaction attempt by {signer_did}")
            return None

        # Commit as a new block containing only this transaction
        previous_block = self.chain[-1]
        new_block = Block(
            index=len(self.chain),
            timestamp=time.time(),
            transactions=[transaction],
            previous_hash=previous_block.hash,
            nonce=0,
            hash=""
        )
        new_block.hash = self.calculate_hash(new_block)

        # Process revocations immediately
        for tx in new_block.transactions:
            if tx.get('type') == 'revocation':
                self.revocation_registry[tx['vc_id']] = tx['timestamp']

        self.chain.append(new_block)
        return new_block
    
    # Note: mining/pending transaction pool removed in favor of immediate commits
    
    def is_revoked(self, vc_id: str) -> bool:
        """Check if a credential is revoked"""
        return vc_id in self.revocation_registry
    
    def get_credential_history(self, vc_id: str) -> List[Dict]:
        """Get all transactions related to a credential"""
        history = []
        for block in self.chain:
            for tx in block.transactions:
                if tx.get('vc_id') == vc_id:
                    history.append(tx)
        return history


class IssuerNode:
    """Credential issuer (e.g., NYU registrar)"""
    
    def __init__(self, node_id: str, blockchain: Blockchain):
        self.node_id = node_id
        self.did = f"did:nyu:issuer:{node_id}"
        self.private_key, self.public_key = CryptoUtils.generate_keypair()
        self.blockchain = blockchain
        # Register this issuer as an authorized writer on the permissioned ledger
        self.blockchain.register_authorized_node(self.did, self.public_key)
        self.student_database = {}  # student_id -> student_info
        self.issued_credentials = {}  # vc_id -> VerifiableCredential
    
    def register_student(self, student_id: str, student_info: Dict):
        """Register a student in the database"""
        self.student_database[student_id] = student_info
        print(f"[Issuer] Registered student {student_id}")
    
    def issue_credential(self, holder_did: str, student_id: str, validity_days: int = 365) -> Optional[VerifiableCredential]:
        """Issue a verifiable credential to a student"""
        # Validate student exists
        if student_id not in self.student_database:
            print(f"[Issuer] Student {student_id} not found in database")
            return None
        
        student_info = self.student_database[student_id]
        
        # Create credential
        vc_id = f"vc:{secrets.token_hex(16)}"
        issued_at = time.time()
        expires_at = issued_at + (validity_days * 24 * 3600)
        
        claims = {
            "student_id": student_id,
            "name": student_info.get("name"),
            "email": student_info.get("email"),
            "status": "active"
        }
        
        # Sign credential
        credential_data = f"{vc_id}{holder_did}{self.did}{issued_at}{expires_at}{json.dumps(claims)}"
        signature = CryptoUtils.sign(credential_data, self.private_key)
        
        credential = VerifiableCredential(
            vc_id=vc_id,
            holder_did=holder_did,
            issuer_did=self.did,
            issued_at=issued_at,
            expires_at=expires_at,
            claims=claims,
            signature=signature
        )
        
        # Record on blockchain
        self.blockchain.add_transaction({
            "type": "issuance",
            "vc_id": vc_id,
            "holder_did": holder_did,
            "issuer_did": self.did,
            "issued_at": issued_at
        })
        
        self.issued_credentials[vc_id] = credential
        print(f"[Issuer] Issued credential {vc_id} to {holder_did}")
        
        return credential
    
    def revoke_credential(self, vc_id: str):
        """Revoke a credential"""
        if vc_id not in self.issued_credentials:
            print(f"[Issuer] Credential {vc_id} not found")
            return False
        # Commit revocation immediately to the permissioned ledger
        self.blockchain.add_transaction({
            "type": "revocation",
            "vc_id": vc_id,
            "issuer_did": self.did,
            "revoked_at": time.time()
        })
        
        print(f"[Issuer] Revoked credential {vc_id}")
        return True


class HolderNode:
    """Credential holder (student with digital wallet)"""
    
    def __init__(self, node_id: str, student_id: str):
        self.node_id = node_id
        self.student_id = student_id
        self.did = f"did:nyu:holder:{node_id}"
        self.private_key, self.public_key = CryptoUtils.generate_keypair()
        self.wallet: Dict[str, VerifiableCredential] = {}  # vc_id -> credential
        self.presentation_log: List[Dict] = []
    
    def store_credential(self, credential: VerifiableCredential):
        """Store credential in wallet"""
        self.wallet[credential.vc_id] = credential
        print(f"[Holder {self.student_id}] Stored credential {credential.vc_id} in wallet")
    
    def create_presentation(self, credential: VerifiableCredential, challenge: str) -> VerifiablePresentation:
        """Create a verifiable presentation in response to a challenge"""
        vp_id = f"vp:{secrets.token_hex(16)}"
        timestamp = time.time()
        
        # Sign presentation with challenge binding
        presentation_data = f"{vp_id}{self.did}{credential.vc_id}{challenge}{timestamp}"
        signature = CryptoUtils.sign(presentation_data, self.private_key)
        
        presentation = VerifiablePresentation(
            vp_id=vp_id,
            holder_did=self.did,
            credential=credential,
            challenge=challenge,
            timestamp=timestamp,
            signature=signature
        )
        
        # Log presentation
        self.presentation_log.append({
            "vp_id": vp_id,
            "timestamp": timestamp,
            "challenge": challenge
        })
        
        return presentation


class VerifierNode:
    """Credential verifier (authentication service)"""
    
    def __init__(self, node_id: str, blockchain: Blockchain):
        self.node_id = node_id
        self.did = f"did:nyu:verifier:{node_id}"
        self.private_key, self.public_key = CryptoUtils.generate_keypair()
        self.blockchain = blockchain
        self.active_challenges: Dict[str, float] = {}  # challenge -> timestamp
        self.verification_log: List[Dict] = []
        self.challenge_ttl = 300  # 5 minutes
        self.cache: Dict[str, Tuple[bool, float]] = {}  # vc_id -> (valid, cache_time)
        self.cache_ttl = 60  # 1 minute cache
    
    def create_challenge(self) -> str:
        """Create a unique challenge for presentation request"""
        challenge = secrets.token_hex(32)
        self.active_challenges[challenge] = time.time()
        return challenge
    
    def verify_presentation(self, presentation: VerifiablePresentation, issuer_public_key: str) -> Tuple[bool, str, Dict]:
        """Verify a presentation and return (success, reason, metrics)"""
        start_time = time.time()
        metrics = {
            "verification_start": start_time,
            "checks_performed": []
        }
        
        credential = presentation.credential
        
        # Check 1: Challenge validity
        if presentation.challenge not in self.active_challenges:
            metrics["checks_performed"].append("challenge_invalid")
            return False, "Invalid or expired challenge", metrics
        
        challenge_age = time.time() - self.active_challenges[presentation.challenge]
        if challenge_age > self.challenge_ttl:
            metrics["checks_performed"].append("challenge_expired")
            return False, "Challenge expired", metrics
        
        metrics["checks_performed"].append("challenge_valid")
        
        # Check 2: Presentation timestamp freshness (anti-replay)
        presentation_age = time.time() - presentation.timestamp
        if presentation_age > 60:  # Must be created within last minute
            metrics["checks_performed"].append("presentation_stale")
            return False, "Presentation too old (replay attack suspected)", metrics
        
        metrics["checks_performed"].append("presentation_fresh")
        
        # Check 3: Credential expiration
        if credential.is_expired():
            metrics["checks_performed"].append("credential_expired")
            return False, "Credential expired", metrics
        
        metrics["checks_performed"].append("credential_not_expired")
        
        # Check 4: Revocation status (with cache)
        cache_hit = False
        if credential.vc_id in self.cache:
            cached_valid, cache_time = self.cache[credential.vc_id]
            if time.time() - cache_time < self.cache_ttl:
                cache_hit = True
                is_revoked = not cached_valid
                metrics["checks_performed"].append("revocation_check_cached")
        
        if not cache_hit:
            # Check blockchain (simulate ledger query latency)
            time.sleep(0.01)  # Simulate network/disk I/O
            is_revoked = self.blockchain.is_revoked(credential.vc_id)
            self.cache[credential.vc_id] = (not is_revoked, time.time())
            metrics["checks_performed"].append("revocation_check_ledger")
        
        if is_revoked:
            metrics["checks_performed"].append("credential_revoked")
            return False, "Credential has been revoked", metrics
        
        metrics["checks_performed"].append("credential_not_revoked")
        
        # Check 5: Credential signature
        credential_data = f"{credential.vc_id}{credential.holder_did}{credential.issuer_did}{credential.issued_at}{credential.expires_at}{json.dumps(credential.claims)}"
        if not CryptoUtils.verify_signature(credential_data, credential.signature, issuer_public_key):
            metrics["checks_performed"].append("credential_signature_invalid")
            return False, "Invalid credential signature", metrics
        
        metrics["checks_performed"].append("credential_signature_valid")
        
        # All checks passed
        metrics["verification_end"] = time.time()
        metrics["total_latency"] = metrics["verification_end"] - start_time
        
        # Mark challenge as used
        del self.active_challenges[presentation.challenge]
        
        # Log successful verification
        self.verification_log.append({
            "vp_id": presentation.vp_id,
            "holder_did": presentation.holder_did,
            "timestamp": time.time(),
            "result": "success"
        })
        
        return True, "Authentication successful", metrics


class DIDAuthenticationSystem:
    """Main system orchestrator"""
    
    def __init__(self):
        self.blockchain = Blockchain()
        self.issuer = IssuerNode("nyu-registrar", self.blockchain)
        self.verifier = VerifierNode("nyu-auth", self.blockchain)
        self.holders: Dict[str, HolderNode] = {}
        self.metrics = {
            "issuances": [],
            "authentications": [],
            "revocations": []
        }
    
    def register_and_issue_credential(self, student_id: str, student_info: Dict) -> HolderNode:
        """Register student and issue credential"""
        # Register student with issuer
        self.issuer.register_student(student_id, student_info)
        
        # Create holder (student wallet)
        holder = HolderNode(f"holder-{student_id}", student_id)
        self.holders[student_id] = holder
        
        # Issue credential
        credential = self.issuer.issue_credential(holder.did, student_id)
        
    # In permissioned ledger model transactions are committed immediately
    # by `Blockchain.add_transaction` when issued by an authorized node.
        
        # Store in holder's wallet
        if credential:
            holder.store_credential(credential)
        
        return holder
    
    def authenticate(self, student_id: str) -> Tuple[bool, str, Dict]:
        """Perform authentication flow"""
        if student_id not in self.holders:
            return False, "Student not registered", {}
        
        holder = self.holders[student_id]
        
        # Step 1: Verifier creates challenge
        challenge = self.verifier.create_challenge()
        
        # Step 2: Holder creates presentation
        if not holder.wallet:
            return False, "No credentials in wallet", {}
        
        credential = list(holder.wallet.values())[0]
        presentation = holder.create_presentation(credential, challenge)
        
        # Step 3: Verifier validates presentation
        success, reason, metrics = self.verifier.verify_presentation(
            presentation, 
            self.issuer.public_key
        )
        
        # Record metrics
        self.metrics["authentications"].append({
            "student_id": student_id,
            "timestamp": time.time(),
            "success": success,
            "reason": reason,
            "latency": metrics.get("total_latency", 0)
        })
        
        return success, reason, metrics
    
    def get_system_stats(self) -> Dict:
        """Get system statistics"""
        total_auth = len(self.metrics["authentications"])
        successful_auth = sum(1 for a in self.metrics["authentications"] if a["success"])
        
        if total_auth > 0:
            avg_latency = sum(a["latency"] for a in self.metrics["authentications"]) / total_auth
        else:
            avg_latency = 0
        
        return {
            "total_blocks": len(self.blockchain.chain),
            "total_holders": len(self.holders),
            "total_issuances": len(self.issuer.issued_credentials),
            "total_authentications": total_auth,
            "successful_authentications": successful_auth,
            "failed_authentications": total_auth - successful_auth,
            "average_auth_latency": avg_latency,
            "revoked_credentials": len(self.blockchain.revocation_registry)
        }


# Example Usage
if __name__ == "__main__":
    print("=== Initializing DID Authentication System ===\n")
    
    system = DIDAuthenticationSystem()
    
    # Register students
    print("--- Credential Issuance Phase ---")
    alice = system.register_and_issue_credential(
        "N12345678",
        {"name": "Alice Chen", "email": "ac1234@nyu.edu"}
    )
    
    bob = system.register_and_issue_credential(
        "N87654321",
        {"name": "Bob Wang", "email": "bw5678@nyu.edu"}
    )
    
    print("\n--- Authentication Phase ---")
    
    # Successful authentication
    success, reason, metrics = system.authenticate("N12345678")
    print(f"\nAlice Authentication: {success}")
    print(f"Reason: {reason}")
    print(f"Latency: {metrics.get('total_latency', 0):.4f}s")
    
    # Another successful authentication
    success, reason, metrics = system.authenticate("N87654321")
    print(f"\nBob Authentication: {success}")
    print(f"Reason: {reason}")
    
    print("\n--- Revocation Test ---")
    
    # Revoke Alice's credential
    alice_vc_id = list(alice.wallet.values())[0].vc_id
    system.issuer.revoke_credential(alice_vc_id)
    
    # Try to authenticate with revoked credential
    success, reason, metrics = system.authenticate("N12345678")
    print(f"\nAlice Authentication (after revocation): {success}")
    print(f"Reason: {reason}")
    
    print("\n--- System Statistics ---")
    stats = system.get_system_stats()
    for key, value in stats.items():
        print(f"{key}: {value}")