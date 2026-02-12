"""
Honeypot API backend for Render.
Uses Redis for session state. Set REDIS_HOST, REDIS_PORT (or REDIS_URL via redis_client).
"""
from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests
import os
import logging
import json
import time
from typing import List, Dict, Optional

from session_store import get_session, save_session
from agent.agent import agent_step
from redis_client import redis_client

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

API_KEY = os.getenv("API_KEY", "dev_key")
CALLBACK_URL = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"

app = FastAPI(title="Agentic Honeypot API", version="1.0")

# ----------------------------
# CORS Configuration
# ----------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://honey-chat-watch.lovable.app",
        "http://localhost:5173",
        "http://localhost:3000",
        "*"  # Allow all origins for development (remove in production)
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------
# Request/Response models (per spec)
# ----------------------------
class Message(BaseModel):
    sender: str
    text: str
    timestamp: int

class HoneypotRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: Optional[List[dict]] = None
    metadata: Optional[Dict] = None

# ----------------------------
# Helper Functions
# ----------------------------
def get_threat_level(confidence: float) -> str:
    """Convert confidence score to threat level"""
    if confidence >= 67:
        return 'High'
    elif confidence >= 34:
        return 'Medium'
    else:
        return 'Low'

def extract_confidence_from_session(session: dict) -> int:
    """Extract confidence score from session agent_state"""
    agent_state = session.get('agent_state', {})
    return int(agent_state.get('confidence', 0))

def get_all_session_keys():
    """Get all session keys from Redis"""
    try:
        keys = redis_client.keys("session:*")
        return [key.decode('utf-8') if isinstance(key, bytes) else key for key in keys]
    except Exception as e:
        logger.error(f"Error getting session keys: {e}")
        return []

# ----------------------------
# Health check (for Render health checks)
# ----------------------------
@app.get("/")
def health():
    return {"status": "healthy", "service": "Agentic Honeypot API", "version": "1.0"}

# ----------------------------
# Honeypot API (6.1 First Message / 6.2 Follow-Up)
# ----------------------------
@app.post("/api/honeypot")
def honeypot(
    body: HoneypotRequest,
    x_api_key: Optional[str] = Header(None, alias="x-api-key"),
):
    # 1. API Authentication
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

    session_id = body.sessionId
    incoming_text = body.message.text

    # 2. Load or create session (Redis)
    session = get_session(session_id)

    # 3. Run agent step
    agent_output = agent_step(session, incoming_text)

    # 4. Persist updated session
    save_session(session_id, session)

    # 5. Mandatory final result callback (once per session, race-safe)
    if agent_output["should_finalize"] and not session.get("finalized", False):
        session["finalized"] = True
        save_session(session_id, session)

        intelligence = session.get("intelligence", {})
        payload = {
            "sessionId": session_id,
            "scamDetected": session.get("scam_detected", True),
            "totalMessagesExchanged": len(session.get("messages", [])),
            "extractedIntelligence": {
                "bankAccounts": intelligence.get("bankAccounts", []),
                "upiIds": intelligence.get("upiIds", []),
                "phishingLinks": intelligence.get("phishingLinks", []),
                "phoneNumbers": intelligence.get("phoneNumbers", []),
                "suspiciousKeywords": intelligence.get("suspiciousKeywords", []),
            },
            "agentNotes": agent_output["agent_notes"],
        }

        try:
            requests.post(CALLBACK_URL, json=payload, timeout=5)
            logger.info("Final result callback sent for session %s", session_id)
        except Exception as e:
            logger.error("Callback failed: %s", e)

    # 6. Agent output (per spec) - Added confidence for frontend
    confidence = extract_confidence_from_session(session)
    
    return {
        "status": "success",
        "reply": agent_output["reply"],
        "confidence": confidence,
        "should_finalize": agent_output["should_finalize"]
    }

# ----------------------------
# New Endpoint: Get All Sessions
# ----------------------------
@app.get("/api/sessions")
def get_sessions(x_api_key: Optional[str] = Header(None, alias="x-api-key")):
    """Return list of all sessions from Redis"""
    # API Authentication
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    
    try:
        session_keys = get_all_session_keys()
        sessions = []
        
        for key in session_keys:
            session_id = key.replace('session:', '')
            session = get_session(session_id)
            
            if session:
                messages = session.get('conversation_history', [])
                confidence = extract_confidence_from_session(session)
                threat_level = get_threat_level(confidence)
                
                # Get timestamp from first message or current time
                timestamp = messages[0]['timestamp'] if messages else int(time.time())
                
                # Get first message preview
                first_message = ''
                for msg in messages:
                    if msg.get('sender') == 'user':
                        first_message = msg.get('text', '')[:100]  # First 100 chars
                        break
                
                sessions.append({
                    'id': session_id,
                    'timestamp': timestamp,
                    'messageCount': len(messages),
                    'confidence': confidence,
                    'threatLevel': threat_level,
                    'firstMessage': first_message,
                    'intelligence': session.get('intelligence', {}),
                    'finalized': session.get('finalized', False)
                })
        
        # Sort by timestamp (newest first)
        sessions.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return {"sessions": sessions, "total": len(sessions)}
    
    except Exception as e:
        logger.error(f"Error fetching sessions: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ----------------------------
# New Endpoint: Get Specific Session Details
# ----------------------------
@app.get("/api/sessions/{session_id}")
def get_session_detail(
    session_id: str,
    x_api_key: Optional[str] = Header(None, alias="x-api-key")
):
    """Return full conversation and intelligence for a specific session"""
    # API Authentication
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    
    try:
        session = get_session(session_id)
        
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        
        messages = session.get('conversation_history', [])
        confidence = extract_confidence_from_session(session)
        intelligence = session.get('intelligence', {})
        agent_state = session.get('agent_state', {})
        
        return {
            'id': session_id,
            'messages': messages,
            'intelligence': {
                'tactics': intelligence.get('tactics', []),
                'tools': intelligence.get('tools', []),
                'objectives': intelligence.get('objectives', []),
                'bankAccounts': intelligence.get('bankAccounts', []),
                'upiIds': intelligence.get('upiIds', []),
                'phishingLinks': intelligence.get('phishingLinks', []),
                'phoneNumbers': intelligence.get('phoneNumbers', []),
                'suspiciousKeywords': intelligence.get('suspiciousKeywords', [])
            },
            'confidence': confidence,
            'threatLevel': get_threat_level(confidence),
            'finalized': session.get('finalized', False),
            'metadata': {
                'scamDetected': session.get('scam_detected', False),
                'totalMessages': len(messages),
                'agentNotes': agent_state.get('notes', '')
            }
        }
    
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching session {session_id}: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ----------------------------
# New Endpoint: Get Analytics/Metrics
# ----------------------------
@app.get("/api/metrics")
def get_metrics(x_api_key: Optional[str] = Header(None, alias="x-api-key")):
    """Return dashboard analytics"""
    # API Authentication
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")
    
    try:
        session_keys = get_all_session_keys()
        total_sessions = len(session_keys)
        
        if total_sessions == 0:
            return {
                'totalSessions': 0,
                'activeSessions': 0,
                'avgConfidence': 0,
                'threatsDetected': 0,
                'threatDistribution': {'Low': 0, 'Medium': 0, 'High': 0},
                'attackPatterns': {}
            }
        
        # Calculate metrics
        confidences = []
        threat_levels = {'Low': 0, 'Medium': 0, 'High': 0}
        attack_patterns = {}
        active_sessions = 0
        
        for key in session_keys:
            session_id = key.replace('session:', '')
            session = get_session(session_id)
            
            if session:
                # Check if session is active (not finalized)
                if not session.get('finalized', False):
                    active_sessions += 1
                
                # Get confidence
                confidence = extract_confidence_from_session(session)
                confidences.append(confidence)
                
                # Threat distribution
                threat = get_threat_level(confidence)
                threat_levels[threat] += 1
                
                # Attack patterns from intelligence
                intelligence = session.get('intelligence', {})
                tactics = intelligence.get('tactics', [])
                
                # Count each tactic
                for tactic in tactics:
                    if tactic:
                        attack_patterns[tactic] = attack_patterns.get(tactic, 0) + 1
        
        # Calculate average confidence
        avg_confidence = sum(confidences) / len(confidences) if confidences else 0
        
        # Count threats (Medium + High)
        threats_detected = threat_levels['High'] + threat_levels['Medium']
        
        # Get top 5 attack patterns
        top_patterns = dict(sorted(attack_patterns.items(), key=lambda x: x[1], reverse=True)[:5])
        
        return {
            'totalSessions': total_sessions,
            'activeSessions': active_sessions,
            'avgConfidence': round(avg_confidence),
            'threatsDetected': threats_detected,
            'threatDistribution': threat_levels,
            'attackPatterns': top_patterns
        }
    
    except Exception as e:
        logger.error(f"Error calculating metrics: {e}")
        raise HTTPException(status_code=500, detail=str(e))

# ----------------------------
# Run with: uvicorn main:app --host 0.0.0.0 --port 8000
# On Render, set PORT in env and use: uvicorn main:app --host 0.0.0.0 --port $PORT
# ----------------------------
if __name__ == "__main__":
    import uvicorn
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port)
