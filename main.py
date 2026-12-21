import logging
import urllib.parse
import re
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any

# Import database and security checkers
import database
from utils.ssl_verifier import verify_ssl_and_headers
from utils.whois_auditor import audit_domain_whois
from utils.dns_intel import audit_dns_intel
from utils.dna_fingerprinter import audit_website_dna
from utils.behavior_score import audit_behavior_risk
from utils.download_scanner import scan_download_security
from utils.qr_decoder import decode_qr_code
from utils.privacy_analyzer import audit_privacy_score

# Import ML classification models and Explainable AI
from models.intent_classifier import intent_predictor
from models.nlp_scam_detector import nlp_detector
from models.explainable_ai import generate_shap_explanations

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("SentinelHub")

app = FastAPI(
    title="Sentinel AI - Cyber Trust Assistant API",
    description="Full-scale production API for browser website safety analysis, NLP scam detection, and threat intelligence.",
    version="2.0.0"
)

# CORS Policy configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------
# Request/Response Schemas
# ---------------------------------------------------------

class AnalyzeRequest(BaseModel):
    url: str
    dom_telemetry: Optional[Dict[str, Any]] = None
    behavior_telemetry: Optional[Dict[str, Any]] = None
    privacy_telemetry: Optional[Dict[str, Any]] = None
    dna_telemetry: Optional[Dict[str, Any]] = None
    text_content: Optional[str] = ""

class DownloadRequest(BaseModel):
    filename: str
    download_url: str
    mime_type: str
    file_size: int

class QRRequest(BaseModel):
    image_src: str

class ChatRequest(BaseModel):
    message: str
    history: Optional[List[Dict[str, str]]] = []

# ---------------------------------------------------------
# Endpoints
# ---------------------------------------------------------

@app.post("/api/analyze")
async def analyze_website(request: AnalyzeRequest):
    url_str = request.url.strip()
    if not url_str:
        raise HTTPException(status_code=400, detail="URL cannot be empty")
        
    logger.info(f"Full-Scale Website Scan Request: {url_str}")
    
    try:
        parsed = urllib.parse.urlparse(url_str)
        domain = parsed.hostname or parsed.path.split('/')[0] or "unknown"
        scheme = parsed.scheme
        
        # 1. Threat Intelligence Query (IOCs)
        intel = database.query_threat_intel(domain)
        if intel.get("flagged", False):
            # Immediate score drop to 0
            category_scores = {
                "url_safety": 0, "ssl_security": 0, "domain_reputation": 0,
                "website_behavior": 0, "content_safety": 0, "privacy_score": 0,
                "brand_authenticity": 0
            }
            factors = [{
                "status": "danger",
                "name": "Threat Intelligence Blocklist (IOC)",
                "desc": f"Domain matches known threat feed records. Flagged as {intel['threat_type']} by {intel['source']}."
            }]
            xai = generate_shap_explanations(category_scores, factors)
            
            database.save_scan(url_str, domain, 0, "Dangerous", category_scores)
            
            return {
                "url": url_str, "domain": domain, "trust_score": 0, "risk_level": "Dangerous",
                "factors": factors, "category_scores": category_scores, "xai_breakdown": xai,
                "details": {"threat_intel_flag": True}
            }

        # 2. SSL & Security Headers check
        ssl_res = verify_ssl_and_headers(domain, url_str, request.dom_telemetry)
        
        # 3. DNS Intelligence Audit
        dns_res = audit_dns_intel(domain)
        
        # 4. WHOIS Registration lookup
        whois_res = audit_domain_whois(domain)
        
        # 5. Digital DNA Fingerprint check
        dna_res = audit_website_dna(domain, request.dna_telemetry)
        
        # 6. Behavioral Scoring
        behavior_score, behavior_factors = audit_behavior_risk(request.behavior_telemetry)
        
        # 7. Privacy Scoring
        privacy_score, privacy_factors = audit_privacy_score(request.privacy_telemetry)
        
        # 8. NLP Scam Language Check
        nlp_category, nlp_conf = nlp_detector.predict_scam_language(request.text_content)
        
        # 9. ML Attack Intent Prediction
        # Compile features for ML classifier
        is_ip_flag = 1.0 if re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", domain) else 0.0
        keyword_count = sum(1 for kw in ["login", "verify", "secure", "bank", "account", "signin", "update"] if kw in url_str.lower())
        url_feats = {
            "url": url_str,
            "domain": domain,
            "is_ip": is_ip_flag,
            "subdomain_count": len(domain.split('.')),
            "hyphen_count": domain.count('-'),
            "at_symbol_count": url_str.count('@'),
            "sensitive_keyword_count": keyword_count
        }
        intent_category, intent_conf = intent_predictor.predict_intent(url_feats, request.behavior_telemetry)

        # 10. Aggregated Score Partitioning
        # Start at 100, calculate deductions
        score = 100
        factors = []
        
        # SSL Deductions
        ssl_sec_score = 100
        if not ssl_res["https_enabled"]:
            ssl_sec_score -= 50
            factors.append({
                "status": "danger",
                "name": "Insecure Connection (HTTP)",
                "desc": "Site does not encrypt connection traffic. Intercepted data is vulnerable to sniffing."
            })
        elif not ssl_res["valid"]:
            ssl_sec_score -= 40
            factors.append({
                "status": "danger",
                "name": "Invalid SSL Certificate",
                "desc": f"SSL Handshake failed: {ssl_res['error'] or 'Expired or mismatch certificate'}"
            })
        else:
            factors.append({
                "status": "safe",
                "name": "Verified SSL Certificate",
                "desc": f"SSL connection is valid. Issued by: {ssl_res['issuer']}. Expires in {ssl_res['days_left']} days."
            })
            
        # Headers deductions
        sec_header_deduct = sum(1 for h, present in ssl_res["headers"].items() if not present) * 10
        ssl_sec_score = max(0, ssl_sec_score - sec_header_deduct)
        if sec_header_deduct > 0:
            missing_headers = [h.upper() for h, present in ssl_res["headers"].items() if not present]
            factors.append({
                "status": "warning",
                "name": f"Missing Security Headers ({', '.join(missing_headers)})",
                "desc": "The server does not publish headers protecting against Clickjacking (X-Frame) or MIME sniffing."
            })
            
        # Domain reputation scoring
        dom_rep_score = 100
        if whois_res["age_days"] != -1:
            if whois_res["is_young"]:
                dom_rep_score -= 40
                factors.append({
                    "status": "warning",
                    "name": "Newly Registered Domain",
                    "desc": f"Domain was registered recently ({whois_res['age_days']} days ago). High risk of temporary campaign scams."
                })
            else:
                factors.append({
                    "status": "safe",
                    "name": "Established Domain Age",
                    "desc": f"Domain registration age is established ({whois_res['age_days']} days old). Registered via {whois_res['registrar']}."
                })
        else:
            dom_rep_score -= 20
            factors.append({
                "status": "warning",
                "name": "Missing Registry WHOIS info",
                "desc": "Unable to verify domain registration age. High risk of temporary scam setup."
            })
            
        if not dns_res.get("has_mail_service", True):
            dom_rep_score -= 20
            factors.append({
                "status": "warning",
                "name": "No Domain Mail Service (MX)",
                "desc": "DNS lookup failed to locate mail exchange records. Legitimate websites usually support emails."
            })
            
        # Website DNA Scoring
        brand_auth_score = 100
        if not dna_res["match"]:
            brand_auth_score -= 40
            factors.append({
                "status": "danger",
                "name": "DNA Layout Mismatch",
                "desc": "The visual layout structure changed significantly from previous scans. Possible phishing replacement or hijacked state."
            })
            
        # Brand Impersonation (Title matches brand keyword, but domain doesn't)
        if request.dom_telemetry and request.dom_telemetry.get("detectedBrandImpersonation", False):
            brand_auth_score -= 40
            factors.append({
                "status": "danger",
                "name": "Brand Impersonation Alert",
                "desc": "Title indicates brand name spoofing, but host domain name does not match official resources."
            })
            
        # Behavioral score deductions
        factors.extend(behavior_factors)
        web_behave_score = 100 - behavior_score
        
        # Privacy score
        factors.extend(privacy_factors)
        
        # Content score (Scam NLP)
        content_safety_score = 100
        if nlp_category != "Safe Text":
            content_safety_score -= 30
            factors.append({
                "status": "danger" if nlp_category in ["Fear", "Urgency"] else "warning",
                "name": f"NLP Scam Language Detected ({nlp_category})",
                "desc": f"Natural Language Processing flagged psychological triggers mimicking urgency, fear, or false rewards (Confidence: {nlp_conf:.1%})."
            })
            
        # Intent scoring
        if intent_category != "Safe":
            factors.append({
                "status": "danger",
                "name": f"AI Threat Intent Flagged ({intent_category})",
                "desc": f"Softmax ML model classified website features as matching {intent_category} profile patterns (Confidence: {intent_conf:.1%})."
            })

        # Calculate final aggregated score (equal weights across 7 categories)
        # Partition scores
        url_safety = 100
        if is_ip_flag: url_safety -= 40
        if keyword_count > 0: url_safety -= 20
        if len(url_str) > 75: url_safety -= 15
        
        category_scores = {
            "url_safety": max(0, url_safety),
            "ssl_security": max(0, ssl_sec_score),
            "domain_reputation": max(0, dom_rep_score),
            "website_behavior": max(0, web_behave_score),
            "content_safety": max(0, content_safety_score),
            "privacy_score": max(0, privacy_score),
            "brand_authenticity": max(0, brand_auth_score)
        }
        
        # Aggregated final score
        score = int(sum(category_scores.values()) / 7.0)
        
        if score >= 80:
            risk_level = "Safe"
        elif score >= 50:
            risk_level = "Suspicious"
        else:
            risk_level = "Dangerous"
            
        # Save scan to SQLite History
        database.save_scan(url_str, domain, score, risk_level, category_scores)
        
        # Generate Explainable AI breakdown (SHAP weights)
        xai_breakdown = generate_shap_explanations(category_scores, factors)
        
        return {
            "url": url_str,
            "domain": domain,
            "trust_score": score,
            "risk_level": risk_level,
            "factors": factors,
            "category_scores": category_scores,
            "xai_breakdown": xai_breakdown,
            "details": {
                "ssl_verified": ssl_res.get("valid", False),
                "ssl_issuer": ssl_res.get("issuer", "Unknown"),
                "domain_age_days": whois_res.get("age_days", -1),
                "resolved_ips": dns_res.get("ips", []),
                "mx_servers": dns_res.get("mx_records", []),
                "dna_hash": dna_res.get("dna_hash", "Unknown"),
                "ml_intent": intent_category,
                "nlp_scam_trigger": nlp_category
            }
        }
        
    except Exception as e:
        logger.error(f"Full analyze flow error: {e}")
        raise HTTPException(status_code=500, detail=f"Web audit failed: {str(e)}")

@app.get("/api/history")
async def get_history():
    try:
        return database.get_scan_history(15)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/scan-download")
async def scan_download(request: DownloadRequest):
    try:
        res = scan_download_security(
            request.filename, 
            request.download_url, 
            request.mime_type, 
            request.file_size
        )
        return res
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/scan-qr")
async def scan_qr_code(request: QRRequest):
    try:
        res = decode_qr_code(request.image_src)
        return res
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/chat")
async def chat_assistant(request: ChatRequest):
    """
    Simulates a local conversational AI Security Assistant chatbot.
    """
    user_msg = request.message.lower().strip()
    
    reply = "I am Sentinel AI Security Assistant. I can help you stay safe online. Ask me about phishing, website safety scores, or how to audit SSL certificate setups!"
    
    if "phishing" in user_msg:
        reply = (
            "Phishing is a social engineering attack where malicious actors duplicate legitimate portals "
            "(e.g., banks, shopping sites) to trick you into entering credentials or credit cards. "
            "Sentinel AI detects phishing by comparing layouts (Digital DNA) and classifying URL patterns."
        )
    elif "risky" in user_msg or "dangerous" in user_msg or "why" in user_msg:
        reply = (
            "Websites are flagged as risky if they lack secure protocols (HTTP), have newly registered WHOIS profiles, "
            "use hidden iframes, contain obfuscated JavaScript blocks, or display psychological NLP triggers like urgency."
        )
    elif "stay safe" in user_msg or "prevent" in user_msg:
        reply = (
            "To stay safe online:\n"
            "1. Always check that the URL matches the official brand site.\n"
            "2. Ensure the site uses HTTPS and has a valid SSL certificate.\n"
            "3. Pin the Sentinel AI extension to check Trust Scores in real-time before entering details."
        )
    elif "dna" in user_msg or "digital dna" in user_msg:
        reply = (
            "Website Digital DNA is Sentinel AI's fingerprinting technology. It hashes the structural layout of a page (forms, scripts, divs). "
            "If a website's layout changes dramatically, it warns you of potential structural hijacks."
        )
        
    return {"reply": reply}

@app.get("/api/health")
async def health():
    return {"status": "healthy", "platform": "Sentinel AI"}

if __name__ == "__main__":
    import uvicorn
    import re
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
