"""
🧩 Phase 1 & 2: UnifiedEventCollector Middleware
----------------------------------------------------------
ASGI Middleware that implements Layer 1 (Raw Intelligence Collector) 
and Layer 2 (Behavioural Context Engine).
"""

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from datetime import datetime, timezone
import time
import json
import hashlib
from trust_engine import RuleEngine, SecurityVerdict
from database_models import SessionLocal, SecurityEvent, NetworkNode
from helpers import resolve_geo_location

class UnifiedEventCollector(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.engine = RuleEngine()

    async def dispatch(self, request: Request, call_next):
        start_time = time.time()
        
        # --- LAYER 1: Raw Intelligence Collector ---
        # NOTE: For research demo purposes, allow UI to simulate IP/UA
        ip = request.headers.get("X-Simulated-IP", request.client.host)
        ua = request.headers.get("X-Simulated-UA", request.headers.get("user-agent", "Unknown"))
        endpoint = request.url.path
        method = request.method
        
        # Exclude dashboard/admin
        if endpoint.startswith("/dashboard") or endpoint.startswith("/admin") or endpoint in ["/", "/login"]:
            return await call_next(request)
            
        current_loc = request.headers.get("X-Simulated-Location", resolve_geo_location(ip))
        device_fingerprint_raw = f"{ua}_{request.headers.get('accept-language', '')}"
        hashed_fingerprint = hashlib.sha256(device_fingerprint_raw.encode()).hexdigest()

        # --- LAYER 2: Behavioural Context Engine ---
        db = SessionLocal()
        node = db.query(NetworkNode).filter(NetworkNode.ip_address == ip).first()
        
        geo_jump = False
        device_instability = False
        velocity_anomaly = False

        if not node:
            node = NetworkNode(
                ip_address=ip,
                hashed_device_fingerprint=hashed_fingerprint,
                last_knowledge_location=current_loc,
                last_device_fingerprint=hashed_fingerprint,
                request_count=0
            )
            db.add(node)
            db.commit() # Save node immediately to get node_id
        else:
            # Check Anomaly Indicators as per Layer 2 spec
            if node.last_knowledge_location != "Unknown" and node.last_knowledge_location != current_loc:
                geo_jump = True
                node.last_knowledge_location = current_loc
                
            if node.last_device_fingerprint != hashed_fingerprint:
                device_instability = True
                node.last_device_fingerprint = hashed_fingerprint
                
            # Naive velocity check for research simulation
            if node.request_count > 3: 
                velocity_anomaly = True

        # AI features expect normalization
        node.request_count += 1
        node.last_seen = datetime.now(timezone.utc)
        
        # Prepare context for Layer 3 Math
        node_data = {
            'geo_jump': geo_jump,
            'velocity_anomaly': velocity_anomaly,
            'device_instability': device_instability,
            'normalized_request_rate': node.request_count / 100.0,
            'diversity_index': 2.0, # Placeholder
            'session_age_minutes': 15.0, # Placeholder
            'auth_failure_percentage': 0.0, # Placeholder
            'captcha_bonus': node.captcha_bonus
        }

        # --- LAYER 3: Decision Kernel ---
        analysis = self.engine.analyze_node(node_data)
        
        node.risk_score = analysis['trust_score'] # Update Exponential Moving Average roughly
        
        # Return 403 Forbidden if T < 15, or 401 if CHALLENGE (T < 40)
        if analysis["verdict"] in [SecurityVerdict.BLOCK, "CHALLENGE"]:
            verdict_str = analysis["verdict"]
            db.commit()
            
            # --- LAYER 4: Persistence for Block/Challenge ---
            latency = (time.time() - start_time) * 1000
            try:
                event = SecurityEvent(
                    node_id=node.node_id,
                    endpoint=endpoint,
                    trust_score=analysis["trust_score"],
                    anomalies=json.dumps(analysis["flags"]),
                    verdict=verdict_str,
                    latency_ms=latency
                )
                db.add(event)
                db.commit()
            except: pass
            
            db.close()
            
            status_c = 403 if verdict_str == SecurityVerdict.BLOCK else 401
            msg = "HTTP 403: Forbidden by Sentinel Security Kernel" if status_c == 403 else "HTTP 401: Suspicious Activity Detected. Human Verification Required."
            
            return Response(
                content=json.dumps({
                    "error": msg,
                    "trust_score": analysis["trust_score"],
                    "reasons": analysis["flags"],
                    "action_required": "captcha" if status_c == 401 else "none"
                }),
                status_code=status_c,
                media_type="application/json"
            )

        # Allow Request to proceed to Application Routing
        response = await call_next(request)
        
        # --- LAYER 4: Persistence for Allow ---
        comp_latency = (time.time() - start_time) * 1000
        try:
            event = SecurityEvent(
                node_id=node.node_id,
                endpoint=endpoint,
                trust_score=analysis["trust_score"],
                anomalies=json.dumps(analysis["flags"]),
                verdict="ALLOW",
                latency_ms=comp_latency
            )
            db.add(event)
            db.commit()
        except: pass
        finally: db.close()

        return response
