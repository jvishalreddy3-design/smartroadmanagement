import os
import asyncio
import base64
import certifi
import hashlib
import json
import tempfile
import re
import secrets
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Dict, Any, Literal
import httpx

from fastapi import FastAPI, Depends, HTTPException, status, UploadFile, File, Form, BackgroundTasks, Request, Header
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
import jwt
from passlib.context import CryptContext
from motor.motor_asyncio import AsyncIOMotorClient
from bson import ObjectId
from bson.errors import InvalidId
from pymongo.errors import DuplicateKeyError
from dotenv import load_dotenv

# PyJWT exposes its exception base class here; keep the existing name so the
# rest of the module's error handling stays unchanged.
JWTError = jwt.PyJWTError

# Optional imports for PDF generation
try:
    from fpdf import FPDF
    import qrcode
except ImportError:
    print("Please install fpdf and qrcode: pip install fpdf qrcode Pillow httpx")

load_dotenv()

# --- Configuration & Secrets ---
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
# Works whether Render uses the repository root or the backend folder as its root directory.
FRONTEND_INDEX_CANDIDATES = [
    PROJECT_ROOT / "frontend" / "index.html",
    BASE_DIR / "frontend" / "index.html",
    BASE_DIR / "static" / "index.html",
]
FRONTEND_INDEX = next((p for p in FRONTEND_INDEX_CANDIDATES if p.exists()), FRONTEND_INDEX_CANDIDATES[0])

DEFAULT_SECRET_KEY = "your-super-secret-key-change-this-in-production"
SECRET_KEY = os.getenv("SECRET_KEY", "").strip() or DEFAULT_SECRET_KEY
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip('"').strip("'").strip()
# Groq retired llama-3.3-70b-versatile on 2026-08-16 and the old vision model on 2025-04-14.
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b").strip()
GROQ_VISION_MODEL = os.getenv("GROQ_VISION_MODEL", "qwen/qwen3.8-27b").strip()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
DB_NAME = os.getenv("DB_NAME", "smartcity_roads").strip() or "smartcity_roads"
ENVIRONMENT = os.getenv("ENVIRONMENT", "production").strip().lower()

# One-time secret for creating the first administrator. While the users
# collection has no admin, registration is locked unless this token is sent in
# the X-Admin-Setup-Token header. Remove it from the environment after the first
# administrator has been created. Never expose it in the frontend or in logs.
ADMIN_SETUP_TOKEN = os.getenv("ADMIN_SETUP_TOKEN", "").strip()
ADMIN_SETUP_HEADER = "X-Admin-Setup-Token"
ADMIN_SLOT_INDEX_NAME = "uniq_admin_slot"

# Browsers are never given the setup token. Instead, a successful token check
# mints a short-lived, single-use ticket. The ticket travels only in an
# HttpOnly cookie; the OAuth state merely says that a setup attempt is in
# progress, and the unique admin_slot index still decides the race.
ADMIN_SETUP_COOKIE = "smartroad_admin_setup"
ADMIN_SETUP_COOKIE_PATH = "/auth/google"
ADMIN_SETUP_TICKET_TTL_SECONDS = 600
ADMIN_SETUP_TICKET_COLLECTION = "admin_setup_tickets"

# --- Allowed values (used to validate API input) ---
ALLOWED_CATEGORIES = {
    "Pothole", "Streetlight", "Garbage", "Water Leakage",
    "Drainage", "Traffic Signal", "Road Damage", "Other",
}
ALLOWED_PRIORITIES = {"Low", "Medium", "High", "Urgent"}
ALLOWED_STATUSES = {"Pending", "Verified", "Assigned", "In Progress", "Resolved"}
ALLOWED_RELEVANCE = {"Relevant", "Unclear", "Unrelated"}
ALLOWED_SEVERITY = {"Low", "Medium", "High", "Urgent"}

# Refuse to start in production with a missing or placeholder key. Otherwise
# anyone could forge login tokens and OAuth state with a publicly known secret.
INSECURE_SECRET_KEYS = {
    DEFAULT_SECRET_KEY,
    "replace-with-a-long-random-string",
    "changeme",
    "change-me",
}
if ENVIRONMENT == "production" and SECRET_KEY in INSECURE_SECRET_KEYS:
    raise RuntimeError(
        "SECRET_KEY is missing or still set to an insecure placeholder. "
        "Set a strong, unique SECRET_KEY in the production environment."
    )
if ENVIRONMENT == "production" and len(SECRET_KEY) < 32:
    print("[STARTUP] WARNING: SECRET_KEY is shorter than 32 characters.")

# --- Google OAuth Configuration ---
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "").strip().rstrip("/")
FRONTEND_URL = os.getenv("FRONTEND_URL", "").strip().rstrip("/")

MONGODB_URL = os.getenv("MONGODB_URI", os.getenv("MONGODB_URL", "mongodb://localhost:27017"))
if MONGODB_URL and MONGODB_URL.startswith('"') and MONGODB_URL.endswith('"'):
    MONGODB_URL = MONGODB_URL[1:-1]
MONGODB_URL = MONGODB_URL.strip()

# --- Upload limits ---
try:
    MAX_UPLOAD_MB = max(1, int(os.getenv("MAX_UPLOAD_MB", "10")))
except ValueError:
    MAX_UPLOAD_MB = 10
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

# --- CORS ---
# Never combine allow_origins=["*"] with allow_credentials=True: browsers reject that.
DEFAULT_CORS_ORIGINS = [
    "https://smartroadmanagement.onrender.com",
    "https://smartroadmanagement-1.onrender.com",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]
_cors_raw = os.getenv("CORS_ORIGINS", "")
CORS_ORIGINS = [o.strip().rstrip("/") for o in _cors_raw.split(",") if o.strip()] or DEFAULT_CORS_ORIGINS
ALLOW_ALL_ORIGINS = "*" in CORS_ORIGINS

# SWAPPED BCRYPT FOR ARGON2 TO FIX VERCEL DEPLOYMENT, NOW ADDING BCRYPT BACK FOR LEGACY SUPPORT
pwd_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

app = FastAPI(title="SmartRoad Professional API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if ALLOW_ALL_ORIGINS else CORS_ORIGINS,
    allow_credentials=not ALLOW_ALL_ORIGINS,
    allow_origin_regex=None if ALLOW_ALL_ORIGINS else r"https?://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database Connection safely targets a single database
_mongo_kwargs: Dict[str, Any] = {"serverSelectionTimeoutMS": 8000}
if MONGODB_URL.startswith("mongodb+srv") or "tls=true" in MONGODB_URL.lower():
    _mongo_kwargs["tlsCAFile"] = certifi.where()
client = AsyncIOMotorClient(MONGODB_URL, **_mongo_kwargs)
db = client[DB_NAME]
users_collection = db.users
complaints_collection = db.complaints
notifications_collection = db.notifications
admin_setup_tickets_collection = db[ADMIN_SETUP_TICKET_COLLECTION]
db_connected = False

class UserCreate(BaseModel):
    username: str
    password: str

class UserResponse(BaseModel):
    id: str
    username: str
    display_name: Optional[str] = None   # Real name from Google OAuth; None for manual accounts
    role: str
    civic_score: Optional[int] = 0

class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

class TimelineEvent(BaseModel):
    status: str
    timestamp: datetime
    remark: Optional[str] = None

class ComplaintResponse(BaseModel):
    id: str
    user_id: Optional[str] = "Unknown"
    username: Optional[str] = "Unknown"
    description: Optional[str] = "No description"
    location: Optional[str] = "Unknown location"
    lat: Optional[float] = None
    lng: Optional[float] = None
    category: Optional[str] = "Other"
    priority: Optional[str] = "Medium"
    status: Optional[str] = "Pending"
    department: Optional[str] = None
    expected_resolution_date: Optional[datetime] = None
    admin_remark: Optional[str] = None
    created_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    image_base64: Optional[str] = None
    after_image_base64: Optional[str] = None
    upvotes: int = 0
    timeline: List[TimelineEvent] = []
    rating: Optional[int] = None
    ai_analysis: Optional[Dict[str, Any]] = None

class ChatMessage(BaseModel):
    role: str
    content: str

class ChatRequest(BaseModel):
    messages: List[ChatMessage]
    language: Literal["en", "hi", "te"] = "en"

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response

def verify_password(plain_password, hashed_password):
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception:
        return False

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def resolve_frontend_url(request: Request) -> str:
    """Return the public frontend URL, falling back to this backend's origin."""
    if FRONTEND_URL:
        return FRONTEND_URL
    return str(request.base_url).rstrip("/")

def resolve_google_redirect_uri(request: Request) -> str:
    """Return the OAuth callback URL, falling back to this backend's origin."""
    if GOOGLE_REDIRECT_URI:
        return GOOGLE_REDIRECT_URI
    base = str(request.base_url).rstrip("/")
    # Render terminates TLS at its proxy; make sure Google gets an https URL.
    if ENVIRONMENT == "production" and base.startswith("http://"):
        base = "https://" + base[len("http://"):]
    return f"{base}/auth/google/callback"

def redirect_to_frontend(request: Request, fragment: str) -> RedirectResponse:
    return RedirectResponse(f"{resolve_frontend_url(request)}/#{fragment}", status_code=307)

def safe_username_candidate(email: str) -> str:
    base = (email.split("@")[0] or "user").strip().lower()
    base = re.sub(r"[^a-z0-9._-]+", "", base)[:40] or "user"
    return base


def build_google_auth_url(request: Request, state: str) -> str:
    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": resolve_google_redirect_uri(request),
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "select_account",       # always show account picker
        "state": state,
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)

def sanitize_ai_analysis(raw: Any) -> Optional[Dict[str, Any]]:
    """Keep only known, safe AI fields so stored analysis cannot inject HTML."""
    if not isinstance(raw, dict):
        return None

    def clean_text(value: Any, limit: int) -> str:
        if not isinstance(value, str):
            return ""
        # Strip markup; the frontend also escapes these values before rendering.
        return re.sub(r"<[^>]*>", "", value).strip()[:limit]

    def pick(value: Any, allowed: set) -> Optional[str]:
        return value if isinstance(value, str) and value in allowed else None

    return {
        "issue_type": clean_text(raw.get("issue_type"), 120),
        "relevance": pick(raw.get("relevance"), ALLOWED_RELEVANCE) or "Unclear",
        "severity": pick(raw.get("severity"), ALLOWED_SEVERITY) or "Medium",
        "reason": clean_text(raw.get("reason"), 500),
        "suggested_category": pick(raw.get("suggested_category"), ALLOWED_CATEGORIES) or "Other",
        "suggested_priority": pick(raw.get("suggested_priority"), ALLOWED_PRIORITIES) or "Medium",
    }

async def read_upload_as_base64(upload: Optional[UploadFile], field_name: str = "image") -> Optional[str]:
    if upload is None:
        return None
    contents = await upload.read()
    if not contents:
        raise HTTPException(status_code=400, detail=f"{field_name} file is empty.")
    if len(contents) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"{field_name} must be smaller than {MAX_UPLOAD_MB} MB.")
    content_type = (upload.content_type or "").lower()
    if content_type and not content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail=f"{field_name} must be an image file.")
    return base64.b64encode(contents).decode("utf-8")

def parse_object_id(value: str) -> ObjectId:
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        raise HTTPException(status_code=400, detail="Invalid report ID.")

def fix_id(document):
    if not document: return document
    if "_id" in document:
        document["id"] = str(document["_id"])
        del document["_id"]
    if "created_at" not in document or not document["created_at"]:
        document["created_at"] = datetime.now(timezone.utc)
    return document

async def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None: raise credentials_exception
        token_data = TokenData(username=username)
    except JWTError: raise credentials_exception
        
    user = await users_collection.find_one({"username": {"$regex": f"^{re.escape(token_data.username)}$", "$options": "i"}})
    if user is None: raise credentials_exception
    return user

async def get_current_admin(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Not enough privileges")
    return current_user

# --- First-administrator setup ------------------------------------------------
_admin_slot_index_ready = False
_admin_slot_index_lock = asyncio.Lock()


async def ensure_admin_slot_index() -> bool:
    """Create the unique partial index that makes the admin slot atomic.

    Only documents with admin_slot == 1 participate, so ordinary citizen
    accounts are unaffected. The index survives deleteMany({}) and therefore
    keeps the admin slot unique across a database reset.
    """
    global _admin_slot_index_ready
    if _admin_slot_index_ready:
        return True
    async with _admin_slot_index_lock:
        if _admin_slot_index_ready:
            return True
        try:
            await users_collection.create_index(
                [("admin_slot", 1)],
                name=ADMIN_SLOT_INDEX_NAME,
                unique=True,
                partialFilterExpression={"admin_slot": 1},
            )
            _admin_slot_index_ready = True
        except Exception as exc:
            print(f"[ADMIN_SETUP] Could not create admin slot index: {type(exc).__name__}")
            return False
    return True


def setup_token_matches(provided: Optional[str]) -> bool:
    """Constant-time comparison of the one-time admin setup token."""
    if not ADMIN_SETUP_TOKEN or not provided:
        return False
    try:
        return secrets.compare_digest(
            provided.encode("utf-8"), ADMIN_SETUP_TOKEN.encode("utf-8")
        )
    except Exception:
        return False


def is_admin_slot_duplicate(exc: DuplicateKeyError) -> bool:
    details = getattr(exc, "details", None) or {}
    if "admin_slot" in (details.get("keyPattern") or {}):
        return True
    if "admin_slot" in (details.get("keyValue") or {}):
        return True
    return "admin_slot" in str(exc)


async def admin_exists() -> bool:
    return await users_collection.count_documents({"role": "admin"}) > 0


def hash_admin_setup_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8")).hexdigest()


async def ensure_admin_setup_ticket_index() -> None:
    """Create the TTL index for one-time Google setup tickets (best effort)."""
    try:
        await admin_setup_tickets_collection.create_index(
            "expires_at",
            expireAfterSeconds=0,
            name="ttl_admin_setup_ticket",
        )
    except Exception as exc:
        print(f"[ADMIN_SETUP] Could not create setup-ticket TTL index: {type(exc).__name__}")


def google_email_is_verified(user_info: dict) -> bool:
    """Require Google's explicit verified-email claim for admin setup."""
    return (
        user_info.get("verified_email") is True
        or user_info.get("email_verified") is True
    )


async def claim_admin_slot_for_existing_user(user: dict) -> dict:
    """Atomically promote an existing verified Google account to admin.

    Only called after a valid, single-use setup ticket has been consumed. The
    unique partial index still guarantees that at most one document can hold
    admin_slot=1, even if several callbacks race.
    """
    if user.get("role") == "admin":
        return user
    if not await ensure_admin_slot_index():
        return user
    try:
        result = await users_collection.update_one(
            {"_id": user["_id"], "role": {"$ne": "admin"}},
            {"$set": {"role": "admin", "admin_slot": 1}},
        )
    except DuplicateKeyError as exc:
        if not is_admin_slot_duplicate(exc):
            raise
        return user
    if result.modified_count:
        refreshed = await users_collection.find_one({"_id": user["_id"]})
        return refreshed or user
    return user


async def create_user_record(fields: Dict[str, Any], *, allow_admin_claim: bool = False) -> dict:
    """Insert a new user and return the stored document.

    Ordinary callers pass allow_admin_claim=False and always become citizens.
    When allow_admin_claim is true the caller has already proved possession of
    ADMIN_SETUP_TOKEN. The unique partial index on admin_slot decides the race:
    exactly one insert can store admin_slot=1; every other insert becomes a
    citizen.
    """
    if not allow_admin_claim:
        document = dict(fields, role="citizen")
        result = await users_collection.insert_one(document)
        return await users_collection.find_one({"_id": result.inserted_id})

    if not await ensure_admin_slot_index():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Administrator setup is temporarily unavailable. Please try again.",
        )

    try:
        result = await users_collection.insert_one(dict(fields, role="admin", admin_slot=1))
        return await users_collection.find_one({"_id": result.inserted_id})
    except DuplicateKeyError as exc:
        if not is_admin_slot_duplicate(exc):
            raise
        # Another request won the single admin slot. This request becomes a
        # normal citizen account instead.
        document = dict(fields, role="citizen")
        result = await users_collection.insert_one(document)
        return await users_collection.find_one({"_id": result.inserted_id})

def cleanup_file(path: str):
    try:
        if os.path.exists(path): os.remove(path)
    except: pass

@app.on_event("startup")
async def startup_event():
    global db_connected
    try:
        await client.admin.command("ping")
        db_connected = True
    except Exception as exc:
        db_connected = False
        print(f"[STARTUP] MongoDB ping failed: {type(exc).__name__}")

    print(f"\n{'='*50}")
    print(f"[STARTUP] Environment: {ENVIRONMENT}")
    print(f"[STARTUP] Database name: {DB_NAME} ({'connected' if db_connected else 'unavailable'})")
    print(f"[STARTUP] Groq AI Integration: {'Active' if GROQ_API_KEY else 'Missing API Key'}")
    print(f"[STARTUP] Google OAuth: {'Configured' if (GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET) else 'Not configured'}")
    if SECRET_KEY == DEFAULT_SECRET_KEY:
        print("[STARTUP] WARNING: SECRET_KEY is using the insecure default. Set SECRET_KEY in production.")
    if db_connected:
        index_ok = await ensure_admin_slot_index()
        print(f"[STARTUP] Admin slot index: {'ready' if index_ok else 'unavailable'}")
        try:
            has_admin = await admin_exists()
        except Exception as exc:
            has_admin = None
            print(f"[STARTUP] Could not check administrator status: {type(exc).__name__}")
        if has_admin is True:
            print("[STARTUP] Administrator: exists. Public registration is open.")
            if ADMIN_SETUP_TOKEN:
                print("[STARTUP] NOTE: ADMIN_SETUP_TOKEN is still set. Remove it now that an administrator exists.")
        elif has_admin is False:
            print("[STARTUP] Administrator: none. Registration is locked until ADMIN_SETUP_TOKEN is used.")
        if ADMIN_SETUP_TOKEN and len(ADMIN_SETUP_TOKEN) < 24:
            print("[STARTUP] WARNING: ADMIN_SETUP_TOKEN is shorter than 24 characters.")
    print(f"{'='*50}\n")

@app.get("/", include_in_schema=False)
async def root(request: Request):
    """Send visitors to the real frontend instead of showing raw API JSON."""
    frontend = resolve_frontend_url(request)
    backend_origin = str(request.base_url).rstrip("/")
    if FRONTEND_URL and frontend != backend_origin:
        return RedirectResponse(frontend, status_code=307)
    if FRONTEND_INDEX.exists():
        return FileResponse(FRONTEND_INDEX, media_type="text/html")
    return JSONResponse({
        "message": "SmartRoad API is running",
        "frontend": frontend,
        "docs": "/docs",
        "health": "/health",
    })

@app.get("/index.html", include_in_schema=False)
@app.get("/app", include_in_schema=False)
async def serve_frontend():
    if FRONTEND_INDEX.exists():
        return FileResponse(FRONTEND_INDEX, media_type="text/html")
    raise HTTPException(status_code=404, detail="Frontend index.html not found in this deployment.")

@app.get("/api", include_in_schema=False)
async def api_status():
    return {"message": "SmartRoad API is running", "docs": "/docs", "health": "/health"}

@app.get("/health")
@app.get("/api/health")
async def health():
    """Lightweight health check for Render and uptime monitors."""
    global db_connected
    db_error = None
    try:
        await client.admin.command("ping")
        db_connected = True
    except Exception as exc:
        db_connected = False
        db_error = type(exc).__name__

    payload = {
        "status": "ok" if db_connected else "degraded",
        "service": "smartroad-api",
        "environment": ENVIRONMENT,
        "database": {
            "name": DB_NAME,
            "connected": db_connected,
        },
        "ai_configured": bool(GROQ_API_KEY),
        "google_oauth_configured": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET),
        "frontend_configured": bool(FRONTEND_URL),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    if db_error:
        payload["database"]["error"] = db_error

    # Expose only the coarse setup state. This lets the operator confirm that
    # the race-safe first-admin code is live before clearing the database.
    admin_state = None
    index_ready = False
    if db_connected:
        try:
            admin_state = await admin_exists()
        except Exception:
            admin_state = None
        try:
            index_ready = await ensure_admin_slot_index()
        except Exception:
            index_ready = False
    payload["admin_setup"] = {
        "admin_exists": admin_state,
        "registration": (
            "open" if admin_state is True
            else "locked_until_first_admin" if admin_state is False
            else "unknown"
        ),
        # True once the unique partial admin-slot index is in place. Operators
        # can confirm this over HTTP before clearing the database.
        "index_ready": bool(index_ready),
        # Whether a setup token is configured, never the token itself. A reset
        # must not proceed while this is false, or no one could create the
        # first administrator afterwards.
        "token_configured": bool(ADMIN_SETUP_TOKEN),
    }
    return payload

@app.post("/api/chat")
async def ai_chat(req: ChatRequest):
    if not GROQ_API_KEY:
        raise HTTPException(status_code=503, detail="AI Service is currently unavailable (API key missing).")
    
    current_date = datetime.now().strftime("%B %d, %Y")
    language_instructions = {
        "en": "Respond only in English.",
        "hi": "हिंदी में ही उत्तर दें। जब तक उपयोगकर्ता विशेष रूप से भाषा बदलने के लिए न कहे, अंग्रेज़ी में उत्तर न दें।",
        "te": "తెలుగులో మాత్రమే సమాధానం ఇవ్వండి. వినియోగదారు ప్రత్యేకంగా భాష మార్చమని అడిగితే తప్ప ఇంగ్లీష్‌లో సమాధానం ఇవ్వవద్దు.",
    }
    system_prompt = {
        "role": "system",
        "content": (
            f"You are the official SmartRoad Customer Care Assistant. Today's date is {current_date}. "
            "Be polite, friendly, and brief. Your job is to help users understand how to use the SmartRoad civic reporting platform. "
            "Features include: Register/Login, Submitting reports with GPS and photos, Tracking report status on the dashboard, "
            "Viewing the Public City Map, Upvoting issues, and Downloading PDF receipts. "
            "NEVER invent features, departments, or approval decisions. NEVER reveal personal data or backend technical details. "
            f"Language requirement: {language_instructions[req.language]}"
        )
    }
    
    messages = [system_prompt] + [{"role": m.role, "content": m.content} for m in req.messages[-10:]]

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {GROQ_API_KEY}"},
                json={"model": GROQ_MODEL, "messages": messages, "temperature": 0.5, "max_completion_tokens": 300},
                timeout=20.0
            )
            resp.raise_for_status()
            data = resp.json()
            return {"reply": data["choices"][0]["message"]["content"]}
    except httpx.HTTPStatusError as e:
        try: err_msg = e.response.json().get("error", {}).get("message", e.response.text)
        except: err_msg = e.response.text
        
        if e.response.status_code == 401:
            raise HTTPException(status_code=500, detail="Invalid Groq API Key. Please verify your key in the .env file.")
        elif e.response.status_code == 429:
            raise HTTPException(status_code=500, detail="Groq API rate limit exceeded. Please wait a moment.")
        else:
            raise HTTPException(status_code=500, detail=f"Groq Error: {err_msg}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Connection Error: {str(e)}")

@app.post("/api/analyze-image")
async def analyze_image(file: UploadFile = File(...), current_user: dict = Depends(get_current_user)):
    if not GROQ_API_KEY:
        raise HTTPException(status_code=503, detail="AI vision is disabled.")
    
    try:
        contents = await file.read()
        if not contents:
            raise HTTPException(status_code=400, detail="Image file is empty.")
        if len(contents) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail=f"Image must be smaller than {MAX_UPLOAD_MB} MB.")
        mime_type = (file.content_type or "image/jpeg").lower()
        if not mime_type.startswith("image/"):
            raise HTTPException(status_code=400, detail="Please upload a valid image file.")
        base64_image = base64.b64encode(contents).decode('utf-8')
        
        prompt = (
            "Analyze this user-uploaded photo for a civic road/infrastructure reporting app. "
            "Respond ONLY with a valid JSON object matching this exact structure: "
            "{\"issue_type\": \"Brief description of issue\", "
            "\"relevance\": \"Relevant\" or \"Unclear\" or \"Unrelated\", "
            "\"severity\": \"Low\" or \"Medium\" or \"High\" or \"Urgent\", "
            "\"reason\": \"One short sentence explaining why\", "
            "\"suggested_category\": \"Pothole\", \"Streetlight\", \"Garbage\", \"Water Leakage\", \"Drainage\", \"Traffic Signal\", \"Road Damage\", or \"Other\", "
            "\"suggested_priority\": \"Low\", \"Medium\", \"High\", or \"Urgent\"}"
        )

        payload = {
            "model": GROQ_VISION_MODEL,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {"type": "image_url", "image_url": {"url": f"data:{mime_type};base64,{base64_image}"}}
                    ]
                }
            ],
            "response_format": {"type": "json_object"},
            "max_completion_tokens": 300
        }
        
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {GROQ_API_KEY}"},
                json=payload,
                timeout=20.0
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            
            if content.startswith("```json"): content = content[7:-3]
            elif content.startswith("```"): content = content[3:-3]
                
            return json.loads(content.strip())
            
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail="AI Analysis failed to process the image.")

@app.post("/register", response_model=UserResponse)
async def register_user(
    user: UserCreate,
    x_admin_setup_token: Optional[str] = Header(default=None, alias=ADMIN_SETUP_HEADER),
):
    normalized_username = user.username.strip().lower()
    if len(normalized_username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters long.")
    if len(user.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters long.")
    if await users_collection.find_one({"username": {"$regex": f"^{re.escape(normalized_username)}$", "$options": "i"}}):
        raise HTTPException(status_code=400, detail="Username already registered")

    # While no administrator exists, registration is closed unless the caller
    # proves possession of the one-time setup token. Once an administrator
    # exists, the token is ignored and every new account is a citizen.
    allow_admin_claim = False
    if not await admin_exists():
        if not ADMIN_SETUP_TOKEN:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Initial administrator setup is not configured. "
                    "Set ADMIN_SETUP_TOKEN in the backend environment."
                ),
            )
        if not setup_token_matches(x_admin_setup_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Initial administrator setup is locked. "
                    "A valid setup token is required to create the first administrator."
                ),
            )
        allow_admin_claim = True

    try:
        created = await create_user_record(
            {
                "username": user.username.strip(),
                "hashed_password": get_password_hash(user.password),
                "civic_score": 0,
            },
            allow_admin_claim=allow_admin_claim,
        )
    except DuplicateKeyError as exc:
        if is_admin_slot_duplicate(exc):
            raise HTTPException(status_code=409, detail="Registration conflict. Please try again.")
        raise HTTPException(status_code=400, detail="Username already registered")
    return fix_id(created)

@app.post("/token", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    clean_username = form_data.username.strip()
    
    user = await users_collection.find_one({
        "username": {"$regex": f"^{re.escape(clean_username)}$", "$options": "i"}
    })
    
    if not user:
        raise HTTPException(status_code=401, detail="Account not found. Please register first.")

    # Google-created accounts have no real password. Never allow the old
    # (predictable) email-as-password fallback to be used.
    if user.get("oauth_provider") == "google" and not user.get("password_login_enabled"):
        raise HTTPException(
            status_code=401,
            detail="This account uses Google Sign-In. Please continue with Google."
        )

    if not verify_password(form_data.password, user.get("hashed_password", "")):
        raise HTTPException(status_code=401, detail="Incorrect password.")
    
    token = create_access_token({"sub": user["username"], "role": user["role"]}, timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    return {"access_token": token, "token_type": "bearer"}

@app.get("/users/me", response_model=UserResponse)
async def get_me(current_user: dict = Depends(get_current_user)):
    return fix_id(current_user)

@app.post("/complaints/", response_model=ComplaintResponse)
async def create_complaint(
    description: str = Form(...),
    location: str = Form(...),
    category: str = Form(...),
    priority: str = Form(...),
    lat: Optional[float] = Form(None),
    lng: Optional[float] = Form(None),
    image: UploadFile = File(None),
    ai_analysis: Optional[str] = Form(None),
    current_user: dict = Depends(get_current_user)
):
    if lat is not None and not (-90 <= lat <= 90):
        raise HTTPException(status_code=400, detail="Latitude must be between -90 and 90.")
    if lng is not None and not (-180 <= lng <= 180):
        raise HTTPException(status_code=400, detail="Longitude must be between -180 and 180.")
    if priority not in ALLOWED_PRIORITIES:
        raise HTTPException(status_code=400, detail="Invalid priority value.")
    if category not in ALLOWED_CATEGORIES:
        raise HTTPException(status_code=400, detail="Invalid category value.")

    image_base64 = await read_upload_as_base64(image, "image")
        
    parsed_ai = None
    if ai_analysis:
        try:
            parsed_ai = sanitize_ai_analysis(json.loads(ai_analysis))
        except (ValueError, TypeError):
            parsed_ai = None

    now = datetime.now(timezone.utc)
    doc = {
        "user_id": str(current_user["_id"]),
        "username": current_user["username"],
        "description": description,
        "location": location,
        "lat": lat, "lng": lng,
        "category": category,
        "priority": priority,
        "status": "Pending",
        "created_at": now,
        "image_base64": image_base64,
        "upvotes": 0,
        "timeline": [{"status": "Pending", "timestamp": now, "remark": "Report submitted."}],
        "ai_analysis": parsed_ai
    }
    
    result = await complaints_collection.insert_one(doc)
    await users_collection.update_one({"_id": current_user["_id"]}, {"$inc": {"civic_score": 10}})
    
    return fix_id(await complaints_collection.find_one({"_id": result.inserted_id}))

@app.get("/complaints/public", response_model=List[ComplaintResponse])
async def get_public_complaints(
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    category: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
):
    query = {}
    if status: query["status"] = {"$in": status.split(",")} if "," in status else status
    if priority: query["priority"] = {"$in": priority.split(",")} if "," in priority else priority
    if category: query["category"] = category
    if start_date or end_date:
        date_query = {}
        if start_date:
            try: date_query["$gte"] = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            except: pass
        if end_date:
            try: date_query["$lte"] = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            except: pass
        if date_query: query["created_at"] = date_query
    
    limit = min(limit, 200)
    cursor = complaints_collection.find(query, {"image_base64": 0}).sort("created_at", -1).skip(skip).limit(limit)
    return [fix_id(c) for c in await cursor.to_list(length=limit)]

@app.get("/complaints/", response_model=List[ComplaintResponse])
async def read_all_complaints(
    current_user: dict = Depends(get_current_admin),
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    category: Optional[str] = None,
    department: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
):
    query = {}
    if status: query["status"] = status
    if priority: query["priority"] = priority
    if category: query["category"] = category
    if department:
        if department == "exists": query["department"] = {"$exists": True, "$nin": [None, ""]}
        elif department == "null": query["department"] = {"$in": [None, ""]}
        else: query["department"] = department
    if start_date or end_date:
        date_query = {}
        if start_date:
            try: date_query["$gte"] = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            except: pass
        if end_date:
            try: date_query["$lte"] = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            except: pass
        if date_query: query["created_at"] = date_query
    
    limit = min(limit, 200)
    cursor = complaints_collection.find(query).sort("created_at", -1).skip(skip).limit(limit)
    return [fix_id(c) for c in await cursor.to_list(length=limit)]

@app.get("/my-complaints/", response_model=List[ComplaintResponse])
async def read_my_complaints(
    current_user: dict = Depends(get_current_user),
    skip: int = 0,
    limit: int = 50,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    category: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
):
    query = {"user_id": str(current_user["_id"])}
    if status: query["status"] = status
    if priority: query["priority"] = priority
    if category: query["category"] = category
    if start_date or end_date:
        date_query = {}
        if start_date:
            try: date_query["$gte"] = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            except: pass
        if end_date:
            try: date_query["$lte"] = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            except: pass
        if date_query: query["created_at"] = date_query
    
    limit = min(limit, 200)
    cursor = complaints_collection.find(query).sort("created_at", -1).skip(skip).limit(limit)
    return [fix_id(c) for c in await cursor.to_list(length=limit)]

@app.put("/complaints/{id}/status", response_model=ComplaintResponse)
async def update_status(
    id: str, 
    status: str = Form(...),
    priority: str = Form(None),
    department: str = Form(None),
    eta: str = Form(None),
    admin_remark: str = Form(None),
    after_image: UploadFile = File(None),
    current_user: dict = Depends(get_current_admin)
):
    oid = parse_object_id(id)
    if status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid status value.")
    if priority and priority not in ALLOWED_PRIORITIES:
        raise HTTPException(status_code=400, detail="Invalid priority value.")

    try:
        complaint = await complaints_collection.find_one({"_id": oid})
        if not complaint:
            raise HTTPException(status_code=404, detail="Complaint not found")
            
        now = datetime.now(timezone.utc)
        update_data = {"status": status}
        changes = []
        
        if complaint.get("status") != status: changes.append(f"Status changed to {status}")
        if priority: 
            update_data["priority"] = priority
            if complaint.get("priority") != priority: changes.append(f"Priority changed to {priority}")
        if department: 
            update_data["department"] = department
            if complaint.get("department") != department: changes.append(f"Department assigned to {department}")
        if eta: 
            try:
                parsed_eta = datetime.fromisoformat(eta.replace('Z', '+00:00'))
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid ETA date.")
            update_data["expected_resolution_date"] = parsed_eta
            existing_eta = complaint.get("expected_resolution_date")
            if not hasattr(existing_eta, "date") or existing_eta.date() != parsed_eta.date():
                changes.append(f"ETA updated to {parsed_eta.date()}")
        if status == "Resolved" and not complaint.get("resolved_at"): 
            update_data["resolved_at"] = now
            changes.append("Report resolved")
        if after_image and after_image.filename:
            update_data["after_image_base64"] = await read_upload_as_base64(after_image, "after_image")
            changes.append("After-repair image uploaded")
            
        audit_trail = " | ".join(changes) if changes else "Report updated"
        final_remark = f"{audit_trail}. Official Note: {admin_remark}" if admin_remark else audit_trail
            
        timeline = complaint.get("timeline") or []
        if not isinstance(timeline, list):
            timeline = []
        timeline.append({"status": status, "timestamp": now, "remark": final_remark})
        update_data["timeline"] = timeline
        
        await complaints_collection.update_one({"_id": oid}, {"$set": update_data})
        
        if complaint.get("status") != status and complaint.get("user_id"):
            await notifications_collection.insert_one({
                "user_id": complaint["user_id"],
                "title": f"Report Status: {status}",
                "message": f"Your report ({complaint.get('category', 'Issue')}) is now {status}. {admin_remark or ''}",
                "status": status,
                "is_read": False,
                "created_at": now
            })
        
        return fix_id(await complaints_collection.find_one({"_id": oid}))
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to update report")

@app.post("/complaints/{id}/upvote")
async def upvote_complaint(id: str, current_user: dict = Depends(get_current_user)):
    oid = parse_object_id(id)
    result = await complaints_collection.update_one({"_id": oid}, {"$inc": {"upvotes": 1}})
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Complaint not found")
    return {"status": "success"}

@app.get("/notifications/")
async def get_notifications(current_user: dict = Depends(get_current_user)):
    cursor = notifications_collection.find({"user_id": str(current_user["_id"])}).sort("created_at", -1).limit(20)
    return [fix_id(n) for n in await cursor.to_list(length=20)]

@app.put("/notifications/{id}/read")
async def mark_notification_read(id: str, current_user: dict = Depends(get_current_user)):
    oid = parse_object_id(id)
    result = await notifications_collection.update_one(
        {"_id": oid, "user_id": str(current_user["_id"])},
        {"$set": {"is_read": True}}
    )
    if result.matched_count == 0:
        raise HTTPException(status_code=404, detail="Notification not found")
    return {"status": "success"}

@app.get("/complaints/{id}/pdf")
async def download_pdf(id: str, bg_tasks: BackgroundTasks):
    oid = parse_object_id(id)
    try:
        complaint = await complaints_collection.find_one({"_id": oid})
    except Exception:
        raise HTTPException(status_code=500, detail="Failed to load the report.")
    if not complaint:
        raise HTTPException(status_code=404, detail="Complaint not found")

    path_qr = None
    path_pdf = None
    try:
        pdf = FPDF()
        pdf.add_page()
        # fpdf2 only bundles the core Helvetica font (no Arial file).
        pdf.set_font("Helvetica", 'B', 20)
        pdf.set_text_color(37, 99, 235)
        pdf.cell(0, 15, "SmartRoad Official Report", ln=True, align='C')
        pdf.ln(10)

        created_at = complaint.get("created_at")
        created_label = created_at.strftime('%Y-%m-%d %H:%M') if isinstance(created_at, datetime) else str(created_at or "N/A")

        pdf.set_text_color(0, 0, 0)
        details = [
            ("Complaint ID:", str(complaint.get("_id"))),
            ("Reporter:", complaint.get("username") or "Unknown"),
            ("Category:", complaint.get("category") or "N/A"),
            ("Priority:", complaint.get("priority") or "N/A"),
            ("Status:", complaint.get("status") or "Unknown"),
            ("Department:", complaint.get("department") or "Not Assigned"),
            ("Location:", complaint.get("location") or "N/A"),
            ("Coordinates:", f"{complaint.get('lat')}, {complaint.get('lng')}" if complaint.get('lat') is not None and complaint.get('lng') is not None else "N/A"),
            ("Report Date:", created_label),
        ]

        for k, v in details:
            pdf.set_font("Helvetica", 'B', 11)
            pdf.cell(40, 8, k)
            pdf.set_font("Helvetica", size=11)
            pdf.cell(0, 8, str(v), ln=True)

        pdf.ln(5)
        pdf.set_font("Helvetica", 'B', 11)
        pdf.cell(0, 8, "Description:", ln=True)
        pdf.set_font("Helvetica", size=11)
        pdf.multi_cell(0, 8, complaint.get("description") or "No description provided.")

        qr = qrcode.QRCode(version=1, box_size=4, border=2)
        qr.add_data(f"SmartRoad ID: {str(complaint['_id'])}")
        qr.make(fit=True)
        fd_qr, path_qr = tempfile.mkstemp(suffix=".png")
        os.close(fd_qr)
        qr.make_image(fill_color="black", back_color="white").save(path_qr)

        pdf.ln(10)
        pdf.image(path_qr, w=30)
        pdf.set_font("Helvetica", 'I', 8)
        pdf.cell(0, 5, "Scan to verify report authenticity.", ln=True)

        fd_pdf, path_pdf = tempfile.mkstemp(suffix=".pdf")
        os.close(fd_pdf)
        pdf.output(path_pdf)

        bg_tasks.add_task(cleanup_file, path_qr)
        bg_tasks.add_task(cleanup_file, path_pdf)

        return FileResponse(path_pdf, filename=f"SmartRoad_{id}.pdf", media_type="application/pdf")
    except HTTPException:
        if path_qr: cleanup_file(path_qr)
        if path_pdf: cleanup_file(path_pdf)
        raise
    except Exception:
        if path_qr: cleanup_file(path_qr)
        if path_pdf: cleanup_file(path_pdf)
        raise HTTPException(status_code=500, detail="Failed to generate the PDF report.")

# ---------------------------------------------------------------------------
# Google OAuth Endpoints
# ---------------------------------------------------------------------------

OAUTH_STATE_PURPOSE = "google_oauth"


def create_oauth_state(
    *,
    admin_setup: bool = False,
    browser_nonce: Optional[str] = None,
) -> str:
    """Create a short-lived signed value so we can verify the callback later.

    This prevents an attacker from tricking a logged-in browser into completing
    a login flow that the attacker started (login CSRF). ``admin_setup`` only
    marks the attempt; the actual authorization is the single-use HttpOnly
    setup ticket checked inside the callback. ``browser_nonce`` is echoed back
    to the frontend so it can bind the callback to the browser that started it.
    """
    payload = {
        "purpose": OAUTH_STATE_PURPOSE,
        "nonce": secrets.token_urlsafe(16),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=10),
    }
    if admin_setup:
        payload["admin_setup"] = True
    if browser_nonce:
        payload["browser_nonce"] = str(browser_nonce)[:200]
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def decode_oauth_state(state: Optional[str]) -> Optional[dict]:
    if not state:
        return None
    try:
        payload = jwt.decode(state, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        return None
    if payload.get("purpose") != OAUTH_STATE_PURPOSE:
        return None
    return payload


def verify_oauth_state(state: Optional[str]) -> bool:
    return decode_oauth_state(state) is not None


def frontend_error_redirect(
    request: Request,
    reason: str,
    *,
    clear_admin_setup_cookie: bool = False,
) -> RedirectResponse:
    response = redirect_to_frontend(request, f"google_error={urllib.parse.quote(reason)}")
    if clear_admin_setup_cookie:
        response.delete_cookie(ADMIN_SETUP_COOKIE, path=ADMIN_SETUP_COOKIE_PATH)
    return response


def admin_setup_cookie_secure(request: Request) -> bool:
    return (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
        or ENVIRONMENT == "production"
    )


def set_admin_setup_cookie(response, request: Request, ticket: str) -> None:
    response.set_cookie(
        key=ADMIN_SETUP_COOKIE,
        value=ticket,
        max_age=ADMIN_SETUP_TICKET_TTL_SECONDS,
        path=ADMIN_SETUP_COOKIE_PATH,
        httponly=True,
        secure=admin_setup_cookie_secure(request),
        samesite="lax",
    )


async def issue_admin_setup_ticket() -> str:
    await ensure_admin_setup_ticket_index()
    ticket = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    await admin_setup_tickets_collection.insert_one(
        {
            "_id": hash_admin_setup_ticket(ticket),
            "created_at": now,
            "expires_at": now + timedelta(seconds=ADMIN_SETUP_TICKET_TTL_SECONDS),
        }
    )
    return ticket


async def google_admin_setup_checks(provided_token: Optional[str]) -> Optional[str]:
    """Return an error reason, or None when the setup token gate passes."""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return "google_not_configured"
    if not ADMIN_SETUP_TOKEN:
        return "admin_setup_disabled"
    if await admin_exists():
        return "admin_setup_closed"
    if not setup_token_matches(provided_token):
        return "admin_setup_invalid"
    if not await ensure_admin_slot_index():
        return "admin_setup_unavailable"
    return None


@app.post("/auth/google/setup")
async def google_admin_setup(
    request: Request,
    x_admin_setup_token: Optional[str] = Header(default=None, alias=ADMIN_SETUP_HEADER),
):
    """API variant of the one-time Google first-administrator setup.

    The setup token is accepted only in the X-Admin-Setup-Token header, never in
    a URL or the frontend. It is exchanged for a short-lived, single-use ticket
    stored as an HttpOnly cookie. The browser flow uses /auth/google/setup/start
    instead, because a cross-site fetch cannot reliably store that cookie.
    """
    error = await google_admin_setup_checks(x_admin_setup_token)
    if error:
        status_code = {
            "google_not_configured": 503,
            "admin_setup_disabled": 503,
            "admin_setup_closed": 409,
            "admin_setup_invalid": 403,
            "admin_setup_unavailable": 503,
        }.get(error, 400)
        detail = {
            "google_not_configured": "Google OAuth is not configured. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET.",
            "admin_setup_disabled": (
                "Initial administrator setup is not configured. "
                "Set ADMIN_SETUP_TOKEN in the backend environment."
            ),
            "admin_setup_closed": "An administrator already exists. Use Google sign-in to log in.",
            "admin_setup_invalid": "Invalid administrator setup token.",
            "admin_setup_unavailable": "Administrator setup is temporarily unavailable. Please try again.",
        }.get(error, "Administrator setup failed.")
        raise HTTPException(status_code=status_code, detail=detail)

    ticket = await issue_admin_setup_ticket()
    state = create_oauth_state(admin_setup=True)
    auth_url = build_google_auth_url(request, state)
    response = JSONResponse(
        {
            "url": auth_url,
            "state": state,
            "expires_in": ADMIN_SETUP_TICKET_TTL_SECONDS,
        }
    )
    response.headers["Cache-Control"] = "no-store"
    set_admin_setup_cookie(response, request, ticket)
    return response


@app.post("/auth/google/setup/start")
async def google_admin_setup_start(
    request: Request,
    token: str = Form(default=""),
    browser_nonce: str = Form(default=""),
):
    """Browser entry point: top-level form POST, then redirect to Google.

    A top-level navigation lets the backend set a first-party HttpOnly cookie
    even when the frontend and API are separate sites. The setup token travels
    in the POST body, never in a URL. The browser_nonce is signed into the OAuth
    state and echoed back so the frontend can reject callbacks that do not
    belong to the browser that started the flow.
    """
    error = await google_admin_setup_checks(token)
    if error:
        return redirect_to_frontend(request, f"google_error={urllib.parse.quote(error)}")
    if not browser_nonce or len(browser_nonce) > 200:
        return redirect_to_frontend(
            request,
            f"google_error={urllib.parse.quote('admin_setup_invalid')}",
        )

    ticket = await issue_admin_setup_ticket()
    state = create_oauth_state(admin_setup=True, browser_nonce=browser_nonce)
    auth_url = build_google_auth_url(request, state)
    response = RedirectResponse(auth_url, status_code=303)
    response.headers["Cache-Control"] = "no-store"
    set_admin_setup_cookie(response, request, ticket)
    return response


@app.get("/auth/google/url")
async def google_login_url(request: Request):
    """Step 1 – Return the Google OAuth URL to the frontend."""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise HTTPException(
            status_code=503,
            detail="Google OAuth is not configured. Add GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET to your .env file."
        )
    state = create_oauth_state()
    return {"url": build_google_auth_url(request, state), "state": state}


@app.get("/auth/google/callback")
async def google_callback(request: Request, code: str = None, error: str = None, state: str = None):
    """Step 2 – Google redirects here with ?code=… after the user consents."""

    # Handle user-cancelled or denied login
    if error:
        return frontend_error_redirect(request, error)
    if not code:
        return frontend_error_redirect(request, "access_denied")

    # Reject callbacks that were not started by our own OAuth call.
    state_payload = decode_oauth_state(state)
    if state_payload is None:
        return frontend_error_redirect(request, "invalid_state")
    is_admin_setup = bool(state_payload.get("admin_setup"))
    setup_browser_nonce = state_payload.get("browser_nonce") if is_admin_setup else None

    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return frontend_error_redirect(request, "server_misconfigured")

    # A setup-marked state is only useful together with the single-use,
    # HttpOnly ticket minted by /auth/google/setup. Consume it before doing any
    # account work so a leaked state cannot be replayed.
    if is_admin_setup:
        setup_ticket = request.cookies.get(ADMIN_SETUP_COOKIE)
        if not setup_ticket:
            return frontend_error_redirect(request, "admin_setup_expired")
        consumed = await admin_setup_tickets_collection.delete_one(
            {
                "_id": hash_admin_setup_ticket(setup_ticket),
                "expires_at": {"$gt": datetime.now(timezone.utc)},
            }
        )
        if consumed.deleted_count != 1:
            return frontend_error_redirect(request, "admin_setup_expired")

    # --- Exchange authorisation code for tokens ---
    try:
        async with httpx.AsyncClient() as client:
            token_resp = await client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "code": code,
                    "client_id": GOOGLE_CLIENT_ID,
                    "client_secret": GOOGLE_CLIENT_SECRET,
                    "redirect_uri": resolve_google_redirect_uri(request),
                    "grant_type": "authorization_code",
                }
            )
            token_resp.raise_for_status()
            token_data = token_resp.json()
            access_token = token_data.get("access_token")

            # --- Fetch user profile ---
            user_info_resp = await client.get(
                "https://www.googleapis.com/oauth2/v2/userinfo",
                headers={"Authorization": f"Bearer {access_token}"}
            )
            user_info_resp.raise_for_status()
            user_info = user_info_resp.json()

    except Exception:
        return frontend_error_redirect(request, "token_exchange_failed")

    email = (user_info.get("email") or "").strip().lower()
    if not email:
        return frontend_error_redirect(request, "no_email_returned")

    # Google provides the user's real full name — use it as the display name
    google_display_name = (user_info.get("name") or "").strip()

    # Admin setup requires Google's explicit verified-email claim. Never rely
    # on the email alone, and never let an unverified address claim the slot.
    if is_admin_setup and not google_email_is_verified(user_info):
        return frontend_error_redirect(
            request,
            "email_not_verified",
            clear_admin_setup_cookie=True,
        )

    # --- Find an existing account (by verified Google email first) ---
    user = await users_collection.find_one({
        "email": {"$regex": f"^{re.escape(email)}$", "$options": "i"}
    })
    if not user:
        username = safe_username_candidate(email)
        user = await users_collection.find_one({
            "username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}
        })

    if user:
        # Never let a Google login take over a password account that happens to
        # share the same username/email. That would be an account takeover.
        if user.get("oauth_provider") != "google":
            return frontend_error_redirect(request, "account_exists_use_password")

        # If we matched by username but the stored Google email is different,
        # refuse instead of silently logging into somebody else's account.
        stored_email = (user.get("email") or "").strip().lower()
        if stored_email and stored_email != email:
            return frontend_error_redirect(request, "account_exists_use_password")

        updates = {}
        if google_display_name:
            updates["display_name"] = google_display_name
        if not user.get("email"):
            updates["email"] = email
        if updates:
            await users_collection.update_one({"_id": user["_id"]}, {"$set": updates})
            user.update(updates)

        # A verified Google account authenticated with a valid setup ticket may
        # claim the still-empty admin slot. The unique index decides any race,
        # so a concurrent winner leaves this account as a citizen.
        if is_admin_setup and not await admin_exists():
            user = await claim_admin_slot_for_existing_user(user)
    else:
        # --- Create a brand-new Google account ---
        # Without a setup ticket, public Google account creation stays locked
        # while no administrator exists. With a valid setup ticket, the first
        # successful callback claims the admin slot; everyone else is a
        # citizen, including a setup attempt that loses a race.
        if is_admin_setup:
            allow_admin_claim = not await admin_exists()
        else:
            if not await admin_exists():
                return frontend_error_redirect(request, "admin_setup_required")
            allow_admin_claim = False

        base_username = safe_username_candidate(email)
        username = base_username
        suffix = 1
        while await users_collection.find_one({
            "username": {"$regex": f"^{re.escape(username)}$", "$options": "i"}
        }):
            suffix += 1
            username = f"{base_username}{suffix}"

        user = await create_user_record(
            {
                "username": username,
                "display_name": google_display_name,   # Real name shown in the UI
                "email": email,
                # Random, unusable password hash. Google users must sign in with Google.
                "hashed_password": get_password_hash(secrets.token_urlsafe(32)),
                "password_login_enabled": False,
                "civic_score": 0,
                "oauth_provider": "google"
            },
            allow_admin_claim=allow_admin_claim,
        )

    # --- Generate App JWT Token ---
    app_token = create_access_token(
        {"sub": user["username"], "role": user["role"]},
        timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    # Redirect back with the token AND the state. The frontend compares this
    # state with the value it stored in sessionStorage before leaving for
    # Google, which binds the callback to this browser (login-CSRF defense).
    fragment = urllib.parse.urlencode({
        "google_token": app_token,
        # For setup flows, the frontend only knows the browser nonce; the full
        # signed state never needs to be compared in the browser. Normal logins
        # keep using the full signed state.
        "oauth_state": setup_browser_nonce or state or "",
    })
    response = redirect_to_frontend(request, fragment)
    if is_admin_setup:
        response.delete_cookie(ADMIN_SETUP_COOKIE, path=ADMIN_SETUP_COOKIE_PATH)
    return response