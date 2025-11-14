"""
Replay Attack Simulation and Performance Comparison
Centralized vs Decentralized Authentication Models
"""

import time
from typing import Dict, List, Tuple
from dataclasses import dataclass
import statistics


class ReplayAttackSimulator:
    """Simulates replay attacks on both authentication systems"""
    from cent_auth_system import CentralizedAuthSystem
    
    def __init__(self):
        self.attack_log: List[Dict] = []
    
    def capture_and_replay_centralized(
        self, 
        centralized_system: CentralizedAuthSystem,
        user_id: str,
        replay_delay: float = 1.0,
        num_replays: int = 5
    ) -> Dict:
        """
        Simulate replay attack on centralized system:
        1. Capture legitimate token
        2. Replay it multiple times
        3. Measure success rate and acceptance window
        """
        print(f"\n=== Replay Attack: Centralized System ===")
        print(f"Target: {user_id}, Replays: {num_replays}, Delay: {replay_delay}s")
        
        # Step 1: Capture legitimate authentication
        success, token_id, auth_metrics = centralized_system.authenticate(user_id)
        print(f"[Attacker] Captured token: {token_id}")
        
        time.sleep(replay_delay)
        
        # Step 2: Replay the captured token
        results = {
            "attack_type": "replay",
            "system": "centralized",
            "token_id": token_id,
            "replays": [],
            "success_count": 0,
            "detection_latency": None
        }
        
        for i in range(num_replays):
            time.sleep(1)  # Space out replay attempts
            
            replay_start = time.time()
            is_valid, reason, metrics = centralized_system.validate_token(token_id)
            
            replay_result = {
                "attempt": i + 1,
                "timestamp": replay_start,
                "success": is_valid,
                "reason": reason,
                "time_since_capture": replay_start - auth_metrics.get("total_latency", 0)
            }
            
            results["replays"].append(replay_result)
            
            if is_valid:
                results["success_count"] += 1
                print(f"[Attacker] Replay #{i+1}: SUCCESS (token still valid)")
            else:
                print(f"[Attacker] Replay #{i+1}: BLOCKED ({reason})")
                if results["detection_latency"] is None:
                    results["detection_latency"] = replay_start - auth_metrics.get("total_latency", 0)
        
        results["acceptance_window"] = results["success_count"] * 1.0  # Rough estimate
        results["success_rate"] = results["success_count"] / num_replays
        
        self.attack_log.append(results)
        return results
    
    def capture_and_replay_decentralized(
        self,
        did_system,
        student_id: str,
        replay_delay: float = 1.0,
        num_replays: int = 5
    ) -> Dict:
        """
        Simulate replay attack on DID system:
        1. Capture legitimate presentation
        2. Replay it multiple times
        3. Measure detection through challenge-binding and timestamp checks
        """
        print(f"\n=== Replay Attack: Decentralized System ===")
        print(f"Target: {student_id}, Replays: {num_replays}, Delay: {replay_delay}s")
        
        # Step 1: Perform legitimate authentication and capture presentation
        holder = did_system.holders[student_id]
        challenge = did_system.verifier.create_challenge()
        
        credential = list(holder.wallet.values())[0]
        presentation = holder.create_presentation(credential, challenge)
        
        print(f"[Attacker] Captured presentation: {presentation.vp_id}")
        
        # Verify the original (should succeed)
        orig_success, orig_reason, orig_metrics = did_system.verifier.verify_presentation(
            presentation,
            did_system.issuer.private_key
        )
        print(f"[Attacker] Original auth: {orig_success} ({orig_reason})")
        
        time.sleep(replay_delay)
        
        # Step 2: Replay the captured presentation
        results = {
            "attack_type": "replay",
            "system": "decentralized",
            "vp_id": presentation.vp_id,
            "replays": [],
            "success_count": 0,
            "detection_latency": None
        }
        
        for i in range(num_replays):
            time.sleep(1)
            
            replay_start = time.time()
            
            # Try to replay the SAME presentation (with same challenge and timestamp)
            is_valid, reason, metrics = did_system.verifier.verify_presentation(
                presentation,
                did_system.issuer.private_key
            )
            
            replay_result = {
                "attempt": i + 1,
                "timestamp": replay_start,
                "success": is_valid,
                "reason": reason,
                "time_since_capture": replay_start - orig_metrics.get("verification_start", 0)
            }
            
            results["replays"].append(replay_result)
            
            if is_valid:
                results["success_count"] += 1
                print(f"[Attacker] Replay #{i+1}: SUCCESS (presentation accepted)")
            else:
                print(f"[Attacker] Replay #{i+1}: BLOCKED ({reason})")
                if results["detection_latency"] is None:
                    results["detection_latency"] = replay_start - orig_metrics.get("verification_start", 0)
        
        results["acceptance_window"] = results["success_count"] * 1.0
        results["success_rate"] = results["success_count"] / num_replays
        
        self.attack_log.append(results)
        return results


class PerformanceComparison:
    """Compare performance metrics between centralized and decentralized systems"""
    
    def __init__(self):
        self.results = {
            "centralized": {},
            "decentralized": {}
        }
    
    def benchmark_authentication_flow(self, num_iterations: int = 10):
        """Benchmark normal authentication flow for both systems"""
        from did_auth_system import DIDAuthenticationSystem
        from cent_auth_system import CentralizedAuthSystem
        
        print("\n=== Benchmarking Authentication Performance ===\n")
        
        # Setup systems
        centralized = CentralizedAuthSystem()
        decentralized = DIDAuthenticationSystem()
        
        # Prepare test users
        test_users = []
        for i in range(num_iterations):
            student_id = f"N1234567{i}"
            student_info = {
                "name": f"Student {i}",
                "email": f"student{i}@nyu.edu"
            }
            decentralized.register_and_issue_credential(student_id, student_info)
            test_users.append((f"user_{i}", student_id))
        
        # Benchmark centralized system
        print("--- Centralized System ---")
        centralized_latencies = []
        centralized_steps = []
        
        for user_id, _ in test_users:
            success, token, metrics = centralized.authenticate(user_id)
            centralized_latencies.append(metrics["total_latency"])
            centralized_steps.append(metrics["login_steps"])
        
        # Benchmark decentralized system
        print("\n--- Decentralized System ---")
        decentralized_latencies = []
        decentralized_steps = []
        
        for _, student_id in test_users:
            success, reason, metrics = decentralized.authenticate(student_id)
            if success:
                decentralized_latencies.append(metrics["total_latency"])
                decentralized_steps.append(len(metrics["checks_performed"]))
        
        # Calculate statistics
        self.results["centralized"] = {
            "avg_latency": statistics.mean(centralized_latencies),
            "median_latency": statistics.median(centralized_latencies),
            "stddev_latency": statistics.stdev(centralized_latencies) if len(centralized_latencies) > 1 else 0,
            "min_latency": min(centralized_latencies),
            "max_latency": max(centralized_latencies),
            "avg_steps": statistics.mean(centralized_steps),
            "privacy_exposure": "High (3 external providers)",
            "architecture": "Centralized (Microsoft + Duo + AWS)"
        }
        
        self.results["decentralized"] = {
            "avg_latency": statistics.mean(decentralized_latencies),
            "median_latency": statistics.median(decentralized_latencies),
            "stddev_latency": statistics.stdev(decentralized_latencies) if len(decentralized_latencies) > 1 else 0,
            "min_latency": min(decentralized_latencies),
            "max_latency": max(decentralized_latencies),
            "avg_steps": statistics.mean(decentralized_steps),
            "privacy_exposure": "Low (on-campus verification)",
            "architecture": "Decentralized (Local Fabric nodes)"
        }
        
        return self.results
    
    def print_comparison(self):
        """Print detailed comparison table"""
        print("\n" + "="*80)
        print("PERFORMANCE COMPARISON: Centralized vs Decentralized Authentication")
        print("="*80)
        
        metrics = [
            ("Average Latency", "avg_latency", "s"),
            ("Median Latency", "median_latency", "s"),
            ("Std Dev Latency", "stddev_latency", "s"),
            ("Min Latency", "min_latency", "s"),
            ("Max Latency", "max_latency", "s"),
            ("Average Steps", "avg_steps", ""),
            ("Privacy Exposure", "privacy_exposure", ""),
            ("Architecture", "architecture", "")
        ]
        
        print(f"\n{'Metric':<25} {'Centralized':<30} {'Decentralized':<30}")
        print("-" * 85)
        
        for label, key, unit in metrics:
            cent_val = self.results["centralized"].get(key, "N/A")
            decent_val = self.results["decentralized"].get(key, "N/A")
            
            if isinstance(cent_val, float):
                cent_str = f"{cent_val:.4f}{unit}"
                decent_str = f"{decent_val:.4f}{unit}"
            else:
                cent_str = str(cent_val)
                decent_str = str(decent_val)
            
            print(f"{label:<25} {cent_str:<30} {decent_str:<30}")
        
        print("\n" + "="*80)


def run_full_simulation():
    """Run complete simulation and comparison"""
    from did_auth_system import DIDAuthenticationSystem
    from cent_auth_system import CentralizedAuthSystem
    
    print("\n" + "="*80)
    print("FULL ATTACK SIMULATION AND PERFORMANCE COMPARISON")
    print("NYU Authentication: Centralized vs Decentralized DID")
    print("="*80)
    
    # Initialize systems
    centralized = CentralizedAuthSystem(base_latency=0.15)
    decentralized = DIDAuthenticationSystem()
    attacker = ReplayAttackSimulator()
    
    # Setup test student in decentralized system
    student_id = "N12345678"
    decentralized.register_and_issue_credential(
        student_id,
        {"name": "Alice Chen", "email": "ac1234@nyu.edu"}
    )
    
    # Test 1: Replay attack on centralized system
    cent_results = attacker.capture_and_replay_centralized(
        centralized,
        user_id="alice_chen",
        replay_delay=2.0,
        num_replays=5
    )
    
    # Test 2: Replay attack on decentralized system
    decent_results = attacker.capture_and_replay_decentralized(
        decentralized,
        student_id=student_id,
        replay_delay=2.0,
        num_replays=5
    )
    
    # Print attack results summary
    print("\n" + "="*80)
    print("REPLAY ATTACK RESULTS SUMMARY")
    print("="*80)
    
    print(f"\nCentralized System:")
    print(f"  Success Rate: {cent_results['success_rate']*100:.1f}%")
    print(f"  Successful Replays: {cent_results['success_count']}/{len(cent_results['replays'])}")
    print(f"  Acceptance Window: ~{cent_results['acceptance_window']:.1f}s")
    print(f"  Detection Latency: {cent_results['detection_latency'] or 'Not detected'}s")
    
    print(f"\nDecentralized System:")
    print(f"  Success Rate: {decent_results['success_rate']*100:.1f}%")
    print(f"  Successful Replays: {decent_results['success_count']}/{len(decent_results['replays'])}")
    print(f"  Acceptance Window: ~{decent_results['acceptance_window']:.1f}s")
    print(f"  Detection Latency: {decent_results['detection_latency']}s")
    
    # Run performance benchmark
    print("\n" + "="*80)
    comparison = PerformanceComparison()
    comparison.benchmark_authentication_flow(num_iterations=10)
    comparison.print_comparison()
    
    # Final recommendations
    print("\n" + "="*80)
    print("KEY FINDINGS & RECOMMENDATIONS")
    print("="*80)
    print("""
1. REPLAY ATTACK RESILIENCE
   - Centralized: Vulnerable to replay within revocation propagation window (5s+)
   - Decentralized: Immediate detection via challenge-binding and timestamp validation

2. LATENCY
   - Centralized: Higher due to cross-border routing (Shanghai -> US -> HK -> US)
   - Decentralized: Lower with local on-campus verification nodes

3. PRIVACY
   - Centralized: Data passes through 3 external providers (Microsoft, Duo, AWS)
   - Decentralized: Verification stays on-campus with minimal metadata exposure

4. SINGLE POINT OF FAILURE
   - Centralized: AWS outage disrupts all authentication (observed Oct 2025)
   - Decentralized: Distributed nodes maintain service if individual nodes fail

5. RECOMMENDATIONS
   - Consider hybrid approach: DID for on-campus resources, federated for external
   - Implement short-lived credentials (1-24h) to reduce revocation window
   - Deploy verifier nodes geographically close to user populations
   - Use hardware security modules (HSM) for production key management
    """)


if __name__ == "__main__":
    run_full_simulation()