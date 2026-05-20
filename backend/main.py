import os
import time
import joblib
import logging
import requests
import urllib3
from typing import Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, validator

# Desactivar advertencias de certificados (para que el log esté limpio)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from feature_extractor import extract_features, features_to_vector

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "rf_model.pkl")
MODEL_VERSION = "2.1.0"

app = FastAPI(
    title="PhishGuard API",
    description="API avanzada para detección de phishing y adware con soporte para listas blancas.",
    version=MODEL_VERSION
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

model = None

@app.on_event("startup")
def load_model():
    global model
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        logger.info(f"Modelo cargado desde {MODEL_PATH}")
    else:
        logger.warning("Modelo no encontrado. Usando heurística avanzada.")


# ── Esquemas de Datos ─────────────────────────────────────────────────────────
class PredictRequest(BaseModel):
    url: str
    is_popup: bool = False  # <--- NUEVO: Detecta si la pestaña se abrió sola

    @validator("url")
    def validate_url(cls, v):
        v = v.strip()
        if not v:
            raise ValueError("La URL no puede estar vacía.")
        return v


class FeatureDetail(BaseModel):
    name: str
    value: float
    is_suspicious: bool
    description: str


class RedirectHop(BaseModel):
    step: int
    url: str
    domain: str
    status_code: int


class PredictResponse(BaseModel):
    url: str
    final_url: str
    label: str
    score: int
    confidence: float
    risk_factors: list[FeatureDetail]
    redirect_chain: list[RedirectHop]
    redirect_count: int
    analysis_time_ms: float
    model_version: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_version: str
    message: str


# ── Resolución de Redirecciones ───────────────────────────────────────────────
def resolve_redirect_chain(url: str, max_hops: int = 10, timeout: float = 5.0) -> tuple[str, list[RedirectHop]]:
    chain: list[RedirectHop] = []
    current_url = url
    step = 0
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}

    try:
        session = requests.Session()
        while step < max_hops:
            try:
                resp = session.get(current_url, allow_redirects=False, timeout=timeout, headers=headers, verify=False)
            except Exception:
                break

            domain = urlparse(current_url).hostname or current_url
            chain.append(RedirectHop(step=step, url=current_url, domain=domain, status_code=resp.status_code))

            if resp.status_code in (301, 302, 303, 307, 308):
                next_url = resp.headers.get("Location", "")
                if not next_url: break
                if next_url.startswith("/"):
                    parsed = urlparse(current_url)
                    next_url = f"{parsed.scheme}://{parsed.netloc}{next_url}"
                current_url = next_url
                step += 1
            else:
                break
    except Exception as e:
        logger.warning(f"Error en cadena: {e}")

    return current_url, chain


# ── Funciones de Scoring ──────────────────────────────────────────────────────
def score_to_label(score: int) -> str:
    if score <= 30: return "SAFE"
    elif score <= 55: return "SUSPICIOUS"
    return "DANGEROUS"

def probability_to_score(phishing_prob: float) -> int:
    return int(round(phishing_prob * 100))

def heuristic_score(features: dict) -> tuple[int, float]:
    score = 0
    if features.get("ip_in_url", 0): score += 45
    if features.get("has_at_symbol", 0): score += 35
    if not features.get("is_https", 1): score += 15
    if features.get("sensitive_keyword_count", 0) >= 3: score += 28
    return min(score, 100), 0.85

def get_risk_factors(features: dict) -> list[FeatureDetail]:
    # (Mantenemos tu lógica de factores de riesgo aquí)
    factors = []
    if features.get("sensitive_keyword_count", 0) > 0:
        factors.append(FeatureDetail(name="Palabras clave sensibles", value=float(features["sensitive_keyword_count"]), is_suspicious=True, description="Uso de términos como login/verify."))
    return factors


# ── Endpoint Principal ────────────────────────────────────────────────────────
@app.post("/predict", response_model=PredictResponse)
def predict(request: PredictRequest):
    start_time = time.time()

    # 1. LISTAS DE CONTROL
    TRUSTED_DOMAINS = [
        "google.com", "accounts.google.com", "microsoft.com", "login.live.com",
        "github.com", "chatgpt.com", "openai.com", "llamaindex.ai", "google.com.gt"
    ]
    AD_SERVERS = ["6opo.com", "itponytaa.com", "ak.itponytaa.com", "app-game.store"]
    HOSTS_WITH_ADS = ["legiongamesgod.com", "pocketoption.com"]
    
    # 2. RESOLVER REDIRECCIONES
    final_url, redirect_chain = resolve_redirect_chain(request.url)
    final_url_lower = final_url.lower()
    hostname = urlparse(final_url).hostname or ""

    # 3. LÓGICA DE DECISIÓN
    score = 0
    label = "SAFE"
    confidence = 1.0
    risk_factors = []
    is_analyzed = False

    # CASO A: LISTA BLANCA (Prioridad Máxima - Para Google Login, etc.)
    if any(hostname == d or hostname.endswith("." + d) for d in TRUSTED_DOMAINS):
        score = 5
        label = "SAFE"
        risk_factors = [FeatureDetail(name="Dominio Confiable", value=0, is_suspicious=False, description="Sitio verificado en lista blanca.")]
        is_analyzed = True

    # CASO B: LISTA NEGRA (Adware puro)
    elif any(ad in final_url_lower for ad in AD_SERVERS):
        score = 98
        label = "DANGEROUS"
        risk_factors = [FeatureDetail(name="Filtro Anti-Adware", value=1, is_suspicious=True, description="Servidor de publicidad maliciosa detectado.")]
        is_analyzed = True

    # CASO C: POP-UPS EN SITIOS CONOCIDOS (LegionGames, etc.)
    elif request.is_popup and any(host in final_url_lower for host in HOSTS_WITH_ADS):
        score = 95
        label = "DANGEROUS"
        risk_factors = [FeatureDetail(name="Pop-up Bloqueado", value=1, is_suspicious=True, description="Se bloqueó un pop-up automático de este sitio.")]
        is_analyzed = True

    # 4. SI NO ES NINGUNO DE LOS ANTERIORES, USAR IA
    if not is_analyzed:
        try:
            features = extract_features(final_url)
            if model:
                proba = model.predict_proba([features_to_vector(features)])[0]
                score = probability_to_score(proba[1] if len(proba) > 1 else proba[0])
                confidence = float(max(proba))
            else:
                score, confidence = heuristic_score(features)
            
            # Penalización por redirecciones (Suave si es normal, fuerte si es pop-up)
            if len(redirect_chain) >= 3:
                penalty = 40 if request.is_popup else 15
                score = min(99, score + penalty)

            label = score_to_label(score)
            risk_factors = get_risk_factors(features)
        except Exception as e:
            logger.error(f"Error analizando {final_url}: {e}")
            raise HTTPException(status_code=422, detail="Error en el análisis de la URL.")

    # 5. RESPUESTA FINAL
    elapsed_ms = round((time.time() - start_time) * 1000, 2)
    logger.info(f"[{label}] score={score} | popup={request.is_popup} | {final_url[:50]}")

    return PredictResponse(
        url=request.url,
        final_url=final_url,
        label=label,
        score=score,
        confidence=confidence,
        risk_factors=risk_factors,
        redirect_chain=redirect_chain,
        redirect_count=len(redirect_chain),
        analysis_time_ms=elapsed_ms,
        model_version=MODEL_VERSION
    )

@app.get("/health", response_model=HealthResponse)
def health_check():
    return HealthResponse(
        status="ok" if model else "degraded",
        model_loaded=model is not None,
        model_version=MODEL_VERSION,
        message="Servidor operacional."
    )