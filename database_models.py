"""
Persistence Layer (Phase 1)
-----------------------------------------------
Conforms to the Sentinel architecture from the research paper.
"""

from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, JSON, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime, timezone

Base = declarative_base()

class NetworkNode(Base):
    """
    Unique client representation.
    Combination key concept implemented via UniqueConstraint or querying logic.
    """
    __tablename__ = 'network_nodes'
    
    node_id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(50), index=True)
    hashed_device_fingerprint = Column(String(255))
    
    request_count = Column(Integer, default=0)
    avg_requests_per_minute = Column(Float, default=0.0)
    last_knowledge_location = Column(String(100), default='Unknown')
    last_device_fingerprint = Column(String(255))
    risk_score = Column(Float, default=100.0) # EMA of T
    captcha_bonus = Column(Float, default=0.0)
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class SecurityEvent(Base):
    """
    Permanent immutable log for each request.
    """
    __tablename__ = 'security_events'
    
    event_id = Column(Integer, primary_key=True, autoincrement=True)
    node_id = Column(Integer, ForeignKey('network_nodes.node_id'), index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    endpoint = Column(String(255))
    trust_score = Column(Float)
    anomalies = Column(JSON) # JSON array of flags/reasons
    verdict = Column(String(20)) # ALLOW, BLOCK (or CHALLENGE)
    latency_ms = Column(Float)
    admin_label = Column(Integer, nullable=True) # Used for feedback loop; 0 = Safe, 1 = Threat

# Setup Database connection
DB_URL = "sqlite:///./trust_api.db"
engine = create_engine(DB_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    from sqlalchemy import text
    with engine.connect() as conn:
        try:
            # Recreate tables to match new schema specifically for research simulations
            conn.execute(text("DROP TABLE IF EXISTS security_events;"))
            conn.execute(text("DROP TABLE IF EXISTS network_nodes;"))
        except:
            pass
    Base.metadata.create_all(bind=engine)
