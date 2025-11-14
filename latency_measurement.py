"""
Network Latency Measurement Tool
Measure actual latencies for your capstone report

This script helps you gather real-world measurements to justify
the simulation parameters.
"""

import time
import statistics
import subprocess
import re
from typing import List, Dict, Optional
import requests

class LatencyMeasurement:
    """Measure network latencies to various endpoints"""
    
    def __init__(self):
        self.results = {}
    
    def ping_latency(self, host: str, count: int = 10) -> Optional[Dict]:
        """
        Measure ICMP ping latency to a host
        Note: This requires ping to be available on your system
        """
        print(f"Pinging {host}...")
        
        try:
            # Run ping command (works on Unix/Linux/Mac)
            result = subprocess.run(
                ['ping', '-c', str(count), host],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            # Parse output for latency values
            output = result.stdout
            latencies = []
            
            # Extract time values (format: time=XX.X ms)
            for line in output.split('\n'):
                match = re.search(r'time[=<](\d+\.?\d*)', line)
                if match:
                    latencies.append(float(match.group(1)))
            
            if latencies:
                return {
                    'host': host,
                    'count': len(latencies),
                    'min': min(latencies),
                    'max': max(latencies),
                    'avg': statistics.mean(latencies),
                    'median': statistics.median(latencies),
                    'stddev': statistics.stdev(latencies) if len(latencies) > 1 else 0,
                    'unit': 'ms'
                }
        except Exception as e:
            print(f"Error pinging {host}: {e}")
            return None
    
    def http_latency(self, url: str, iterations: int = 10) -> Dict:
        """
        Measure HTTP request latency
        This includes DNS, TCP handshake, TLS, and HTTP processing
        """
        print(f"Measuring HTTP latency to {url}...")
        
        latencies = []
        
        for i in range(iterations):
            try:
                start = time.time()
                response = requests.get(url, timeout=10)
                latency = (time.time() - start) * 1000  # Convert to ms
                latencies.append(latency)
                time.sleep(0.5)  # Don't hammer the server
            except Exception as e:
                print(f"Request {i+1} failed: {e}")
        
        if latencies:
            return {
                'url': url,
                'count': len(latencies),
                'min': min(latencies),
                'max': max(latencies),
                'avg': statistics.mean(latencies),
                'median': statistics.median(latencies),
                'stddev': statistics.stdev(latencies) if len(latencies) > 1 else 0,
                'unit': 'ms'
            }
        else:
            return {'url': url, 'error': 'All requests failed'}
    
    def measure_nyu_infrastructure(self) -> Dict:
        """
        Measure latencies to NYU and related authentication services
        
        """
        print("\n" + "="*70)
        print("MEASURING NYU AUTHENTICATION INFRASTRUCTURE LATENCIES")
        print("="*70)
        
        measurements = {}
        
        # Key endpoints (these are examples - use actual NYU endpoints if you have access)
        endpoints = {
            'microsoft_entra': {
                'description': 'Microsoft Login',
                'hosts': ['login.microsoftonline.com'],
                'urls': ['https://login.microsoftonline.com']
            },

            'china_local': {
                'description': 'Local China CDN',
                'hosts': ['www.baidu.com'],  # Example local endpoint
                'urls': ['https://www.baidu.com']
            }
        }
        
        for key, endpoint in endpoints.items():
            print(f"\n--- {endpoint['description']} ---")
            measurements[key] = {}
            
            # Ping measurement
            if endpoint['hosts']:
                for host in endpoint['hosts']:
                    ping_result = self.ping_latency(host, count=10)
                    if ping_result:
                        measurements[key]['ping'] = ping_result
                        print(f"  Ping: {ping_result['avg']:.2f}ms (±{ping_result['stddev']:.2f}ms)")
            
            # HTTP measurement
            if endpoint['urls']:
                for url in endpoint['urls']:
                    http_result = self.http_latency(url, iterations=5)
                    if 'error' not in http_result:
                        measurements[key]['http'] = http_result
                        print(f"  HTTP: {http_result['avg']:.2f}ms (±{http_result['stddev']:.2f}ms)")
        
        self.results = measurements
        return measurements
    
    def generate_report(self) -> str:
        """Generate a report with recommended simulation parameters"""
        report = "\n" + "="*70 + "\n"
        report += "RECOMMENDED SIMULATION PARAMETERS\n"
        report += "="*70 + "\n\n"
        
        if not self.results:
            return report + "No measurements available. Run measure_nyu_infrastructure() first.\n"
        
        # Calculate base latency (Shanghai to US)
        if 'nyu_main' in self.results and 'http' in self.results['nyu_main']:
            us_latency = self.results['nyu_main']['http']['avg'] / 1000  # Convert to seconds
            report += f"1. base_latency = {us_latency:.3f}  # Shanghai to US (measured: {self.results['nyu_main']['http']['avg']:.1f}ms)\n"
        else:
            report += "1. base_latency = 0.150  # Shanghai to US (default estimate)\n"
        
        # Local network latency (for DID system comparison)
        if 'china_local' in self.results and 'ping' in self.results['china_local']:
            local_latency = self.results['china_local']['ping']['avg'] / 1000
            report += f"3. local_latency = {local_latency:.3f}  # Local network (measured: {self.results['china_local']['ping']['avg']:.1f}ms)\n"
        else:
            report += "3. local_latency = 0.010  # Local network (default estimate)\n"
        
        report += "\n# Standard authentication parameters\n"
        report += "4. token_ttl = 3600  # 1 hour (Microsoft Entra default)\n"
        report += "5. revocation_propagation_delay = 5.0  # CDN/cache invalidation delay\n"
        
        return report
    
    def export_measurements(self, filename: str = "latency_measurements.json"):
        """Export measurements to JSON for your report"""
        import json
        
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        print(f"\nMeasurements exported to {filename}")


def simulate_authentication_timing():
    """
    Simulate the timing breakdown of both systems
    (use this if you can't measure real endpoints)
    """
    print("\n" + "="*70)
    print("AUTHENTICATION FLOW TIMING BREAKDOWN")
    print("="*70)
    
    print("\nCENTRALIZED SYSTEM (Microsoft Entra + Duo + AWS):")
    print("-" * 70)
    
    centralized_steps = [
        ("1. Client → Microsoft Entra (Shanghai → US)", 0.150),
        ("2. Entra → Duo MFA (US → Hong Kong)", 0.080),
        ("3. Duo → Client push notification", 0.050),
        ("4. User approval (human factor)", 2.000),
        ("5. Duo → Entra (Hong Kong → US)", 0.080),
        ("6. Entra → AWS token validation (US East)", 0.050),
        ("7. AWS → Entra token issuance", 0.030),
        ("8. Entra → Client (US → Shanghai)", 0.150),
    ]
    
    total_centralized = sum(latency for _, latency in centralized_steps)
    
    for step, latency in centralized_steps:
        print(f"  {step:<50} {latency*1000:>6.0f}ms")
    print(f"  {'TOTAL (excluding user approval):':<50} {(total_centralized-2.0)*1000:>6.0f}ms")
    print(f"  {'TOTAL (including user approval):':<50} {total_centralized*1000:>6.0f}ms")
    
    print("\n\nDECENTRALIZED SYSTEM (Local DID Nodes):")
    print("-" * 70)
    
    decentralized_steps = [
        ("1. Holder → Verifier (campus network)", 0.005),
        ("2. Verifier generates challenge", 0.002),
        ("3. Challenge → Holder", 0.005),
        ("4. Holder creates VP (crypto signing)", 0.010),
        ("5. VP → Verifier", 0.005),
        ("6. Verifier checks ledger (local)", 0.010),
        ("7. Verifier validates signature", 0.008),
        ("8. Response → Holder", 0.005),
    ]
    
    total_decentralized = sum(latency for _, latency in decentralized_steps)
    
    for step, latency in decentralized_steps:
        print(f"  {step:<50} {latency*1000:>6.0f}ms")
    print(f"  {'TOTAL:':<50} {total_decentralized*1000:>6.0f}ms")
    
    print("\n" + "="*70)
    print(f"PERFORMANCE IMPROVEMENT: {total_centralized/total_decentralized:.1f}x faster")
    print("="*70)


# Usage examples
if __name__ == "__main__":
    print("""
NYU Authentication Latency Measurement Tool
===========================================

This script will help you gather real measurements for your capstone report.

IMPORTANT: For best results, run this FROM NYU SHANGHAI CAMPUS NETWORK
           to get accurate latencies to US-based services.

Choose an option:
1. Measure real network latencies (requires campus network)
2. Show simulated timing breakdown (works anywhere)
    """)
    
    choice = input("Enter choice (1 or 2): ").strip()
    
    if choice == "1":
        print("\n⚠️  NOTE: This will send network requests to various endpoints.")
        print("Some requests may be blocked by firewalls or require VPN.\n")
        
        proceed = input("Proceed with measurements? (y/n): ").strip().lower()
        
        if proceed == 'y':
            measurer = LatencyMeasurement()
            measurer.measure_nyu_infrastructure()
            
            print("\n" + measurer.generate_report())
            
            export = input("\nExport measurements to JSON? (y/n): ").strip().lower()
            if export == 'y':
                measurer.export_measurements()
    
    elif choice == "2":
        simulate_authentication_timing()
        
        print("\n\nRECOMMENDED PARAMETERS FOR SIMULATION:")
        print("="*70)
        print("""
# In CentralizedAuthSystem.__init__():
self.base_latency = 0.150        # Shanghai → US East Coast
self.mfa_latency = 0.080         # Duo MFA (Hong Kong)
self.aws_latency = 0.050         # AWS token validation
self.token_ttl = 3600            # 1 hour session
self.revocation_propagation_delay = 5.0  # Global cache invalidation

# In DID system:
local_network_latency = 0.005    # Campus LAN
crypto_operation = 0.010         # Signing/verification
ledger_query = 0.010             # Local blockchain read
        """)
    
    else:
        print("Invalid choice. Exiting.")