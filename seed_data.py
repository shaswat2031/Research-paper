"""
High-Fidelity Synthetic Dataset Generator (v3.0 - Realistic Behavior)
-----------------------------------------------------------
Generates 30,000 requests from 600+ distinct users.
Simulates burst patterns, session clustering, and timing-based anomalies.
"""

from database_models import SessionLocal, SecurityEvent, NetworkNode, init_db
from datetime import datetime, timedelta, timezone
import random
import json
import hashlib

def seed_realistic_dataset():
    print("Wiping Database...")
    init_db()
    db = SessionLocal()
    
    print("Generating 30,000 Realistic Samples (600+ Users)...")
    
    total_requests = 30000
    benign_ratio = 0.8
    benign_count = int(total_requests * benign_ratio) # 24,000
    attack_count = total_requests - benign_count      # 6,000
    total_nodes_target = 620
    
    locations = [
        "New York, USA", "San Francisco, USA", "London, UK", "Berlin, DE", 
        "Paris, FR", "Tokyo, JP", "Mumbai, IN", "Toronto, CA", "Sydney, AU", "Singapore, SG"
    ]
    attack_locations = ["Moscow, RU", "Beijing, CN", "Pyongyang, KP", "Tehran, IR", "Lagos, NG"]
    
    browsers = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/119.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/118.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) Chrome/119.0.0.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1) Version/17.1 Mobile/15E148 Safari/604.1"
    ]

    def create_node(node_type="benign"):
        ip = f"{random.randint(100, 200)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
        loc = random.choice(locations) if node_type == "benign" else random.choice(attack_locations)
        ua = random.choice(browsers)
        hashed_fp = hashlib.sha256(ua.encode()).hexdigest()
        
        node = NetworkNode(
            ip_address=ip,
            hashed_device_fingerprint=hashed_fp,
            last_knowledge_location=loc,
            last_device_fingerprint=hashed_fp,
            request_count=0,
            risk_score=100.0 if node_type == "benign" else 15.0
        )
        db.add(node)
        db.commit()
        return node

    print(f"Creating {total_nodes_target} distinct network nodes...")
    benign_nodes = [create_node("benign") for _ in range(540)]
    attacker_nodes = [create_node("attack") for _ in range(80)]

    print("\nRECURRING BENIGN TRAFFIC (Realistic Sessions & Timing)...")
    requests_generated = 0
    while requests_generated < benign_count:
        node = random.choice(benign_nodes)
        session_start = datetime.now(timezone.utc) - timedelta(days=random.randint(0, 10))
        session_length = random.randint(5, 20)
        
        for r in range(session_length):
            if requests_generated >= benign_count: break
            
            # Human-like timing (random interval between requests)
            request_time = session_start + timedelta(seconds=r * random.randint(10, 60))
            
            event = SecurityEvent(
                node_id=node.node_id,
                timestamp=request_time,
                endpoint=random.choice(["/api/users", "/api/data", "/api/profile", "/api/dashboard", "/api/settings"]),
                trust_score=random.uniform(92, 100),
                verdict="ALLOW",
                anomalies=json.dumps([]),
                latency_ms=random.uniform(1.0, 2.5),
                admin_label=0
            )
            db.add(event)
            requests_generated += 1
            node.request_count += 1
        
        if requests_generated % 2000 == 0: 
            print(f"   Progress: {requests_generated}/{benign_count} Benign logs generated...")
            db.commit()

    print("\nRECURRING ATTACK TRAFFIC (Burst Patterns & Scenario Simulations)...")
    attacks_generated = 0
    while attacks_generated < attack_count:
        node = random.choice(attacker_nodes)
        attack_scenario = random.choice(["Credential Stuffing", "Geo-Jump ATO", "LR-DDoS", "Scraping"])
        
        if attack_scenario == "LR-DDoS":
            burst_start = datetime.now(timezone.utc) - timedelta(minutes=random.randint(0, 1000))
            for b in range(100):
                if attacks_generated >= attack_count: break
                event = SecurityEvent(
                    node_id=node.node_id,
                    timestamp=burst_start + timedelta(milliseconds=b * 50),
                    endpoint="/api/resources/search",
                    trust_score=random.uniform(5, 15),
                    verdict="BLOCK",
                    anomalies=json.dumps(["LR-DDoS Spike Detected", "Velocity Anomaly"]),
                    latency_ms=random.uniform(5.0, 15.0),
                    admin_label=1
                )
                db.add(event)
                attacks_generated += 1
        
        elif attack_scenario == "Credential Stuffing":
            burst_start = datetime.now(timezone.utc) - timedelta(minutes=random.randint(0, 500))
            for b in range(30):
                if attacks_generated >= attack_count: break
                event = SecurityEvent(
                    node_id=node.node_id,
                    timestamp=burst_start + timedelta(seconds=b),
                    endpoint="/api/login",
                    trust_score=random.uniform(5, 20),
                    verdict="BLOCK",
                    anomalies=json.dumps(["Credential Stuffing", "Brute Force Detection"]),
                    latency_ms=random.uniform(4.0, 8.0),
                    admin_label=1
                )
                db.add(event)
                attacks_generated += 1

        elif attack_scenario == "Geo-Jump ATO":
            event = SecurityEvent(
                node_id=node.node_id,
                timestamp=datetime.now(timezone.utc) - timedelta(minutes=random.randint(0, 200)),
                endpoint="/api/profile/update",
                trust_score=random.uniform(25, 38),
                verdict="CHALLENGE",
                anomalies=json.dumps(["Geo-Jump Discovery", "Suspicious Location Access"]),
                latency_ms=random.uniform(5.0, 10.0),
                admin_label=1
            )
            db.add(event)
            attacks_generated += 1
            
        elif attack_scenario == "Scraping":
            scrape_start = datetime.now(timezone.utc) - timedelta(minutes=random.randint(0, 1000))
            for s in range(50):
                if attacks_generated >= attack_count: break
                event = SecurityEvent(
                    node_id=node.node_id,
                    timestamp=scrape_start + timedelta(seconds=s * 2),
                    endpoint=f"/api/content/{s}",
                    trust_score=random.uniform(20, 45),
                    verdict="CHALLENGE",
                    anomalies=json.dumps(["AI Anomaly Detected", "Endpoint Diversity Spike"]),
                    latency_ms=random.uniform(3.0, 7.0),
                    admin_label=1
                )
                db.add(event)
                attacks_generated += 1

        if attacks_generated % 500 == 0: 
            db.commit()

    db.commit()
    db.close()
    print("\nREALISTIC DATASET RECONSTRUCTION COMPLETE.")
    print(f"   Total Requests: {total_requests}")
    print(f"   Total Users: {total_nodes_target}")
    print("   Scenarios: DDoS (Burst), Brute Force (High Velocity), Scraping (Diversity), Geo-Jump.")

if __name__ == "__main__":
    seed_realistic_dataset()
