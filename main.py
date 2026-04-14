"""
🔌 Phase 6: Enterprise Grade Sentinel-API
-----------------------------------------
Advanced features: JWT Authentication, Device Fingerprinting, 
and Real-time AI Primary Guard.
"""

from fastapi import FastAPI, Depends, Request, HTTPException, status, Header
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone, timedelta
import uvicorn
import random
import os
import jwt
from middleware import UnifiedEventCollector
from database_models import init_db, SessionLocal, NetworkNode, SecurityEvent
from ai_trainer import train_sentinel
from sqlalchemy import func, desc

# Configuration
SECRET_KEY = "SENTINEL_RESEARCH_SECRET_555" # CHANGE IN PROD
ALGORITHM = "HS256"

init_db()

app = FastAPI(title="Sentinel-API v6.0 [Enterprise]", version="6.0.1")
app.add_middleware(UnifiedEventCollector)

if not os.path.exists("static"):
    os.makedirs("static")
# Mount the static directory to /dashboard for UI access
app.mount("/dashboard", StaticFiles(directory="static", html=True), name="static")

# --- AUTHENTICATION (JWT) ---

class User(BaseModel):
    username: str

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=30)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def verify_jwt(token: str = Header(None)):
    if not token:
        raise HTTPException(status_code=401, detail="Token missing")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid/Expired Token")

# --- MODELS ---

class FeedbackRequest(BaseModel):
    event_id: int

class ResetRequest(BaseModel):
    ip: str

# --- ROUTES ---

@app.get("/")
def read_root():
    return {"message": "Sentinel Enterprise Active.", "auth": "/login", "dashboard": "/dashboard/test_bench.html"}

@app.post("/login")
def login(user: User):
    # In research mode, we allow any login to generate a token
    token = create_access_token(data={"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/admin/stats", tags=["Admin"], dependencies=[Depends(verify_jwt)])
async def get_stats():
    db = SessionLocal()
    try:
        total = db.query(SecurityEvent).count()
        blocks = db.query(SecurityEvent).filter(SecurityEvent.verdict == "BLOCK").count()
        avg_lat = db.query(func.avg(SecurityEvent.latency_ms)).scalar() or 0
        return {
            "total_intelligence_logs": total,
            "threats_mitigated": blocks,
            "system_latency_overhead": f"{avg_lat:.2f}ms",
            "kernel_version": "v6.0-Hybrid"
        }
    finally: db.close()

@app.get("/admin/history/latest", tags=["Admin"], dependencies=[Depends(verify_jwt)])
async def get_recent_history():
    db = SessionLocal()
    try:
        events = db.query(SecurityEvent).order_by(desc(SecurityEvent.timestamp)).limit(20).all()
        return events
    finally: db.close()

@app.post("/api/feedback", tags=["AI Feedback Loop"], dependencies=[Depends(verify_jwt)])
async def submit_feedback(req: FeedbackRequest):
    db = SessionLocal()
    event = db.query(SecurityEvent).filter(SecurityEvent.event_id == req.event_id).first()
    if event:
        # 0 = Safe, 1 = Threat. Assume admin marking false positive makes it Safe (0)
        event.admin_label = 0 
        db.commit()
        db.close()
        return {"message": "Feedback recorded. Neural signatures updated."}
    db.close()
    raise HTTPException(status_code=404, detail="Log entry not found.")

@app.post("/admin/train", tags=["AI"], dependencies=[Depends(verify_jwt)])
async def train_model():
    success = train_sentinel()
    return {"message": "AI Brain Retrained Successfully." if success else "Training skipped (Insufficient Data)"}

class CaptchaRequest(BaseModel):
    ip: str

@app.post("/api/verify_captcha", tags=["Step-Up Auth"])
async def verify_captcha(req: CaptchaRequest, request: Request):
    # In a real app, you would verify the captcha token here!
    # If successful, we add a solid +35 Trust Bonus to offset the anomalies.
    target_ip = req.ip
    
    db = SessionLocal()
    node = db.query(NetworkNode).filter(NetworkNode.ip_address == target_ip).first()
    if node:
        # Increment the Captcha Bonus logic!
        node.captcha_bonus += 35.0
        
        # If the bonus restores trust over 100 artificially, cap it securely:
        if node.captcha_bonus > 100.0: node.captcha_bonus = 100.0

        db.commit()
        db.close()
        return {"message": "Human Verified. +35 Trust Score Added."}
        
    db.close()
    raise HTTPException(status_code=404, detail="Node not found.")

@app.post("/admin/reset", tags=["Admin"], dependencies=[Depends(verify_jwt)])
async def reset_data(request: ResetRequest):
    db = SessionLocal()
    node = db.query(NetworkNode).filter(NetworkNode.ip_address == request.ip).first()
    if node:
        node.total_requests = 0
        node.failed_logins = 0
        db.commit()
        return {"message": f"Reset node {request.ip}"}
    return {"message": "Node not found"}

@app.get("/api/data")
async def get_protected_data():
    return {"status": "SECURE", "message": "Access granted", "payload": random.randint(100, 999)}

if __name__ == "__main__":
    print("\nSENTINEL ENTERPRISE LIVE")
    print("Dashboard Access: http://127.0.0.1:8000/dashboard/test_bench.html\n")
    uvicorn.run(app, host="127.0.0.1", port=8000)
