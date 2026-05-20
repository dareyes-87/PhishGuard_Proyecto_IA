"""
feature_extractor.py
Módulo de extracción de características para el Agente de Detección de Phishing.
Recibe una URL y devuelve un vector de características numéricas.
"""

import re
import math
import socket
from urllib.parse import urlparse
from datetime import datetime

# Servicios acortadores conocidos
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "s.id", "rb.gy", "cutt.ly"
}

# Palabras clave sensibles asociadas a phishing
SENSITIVE_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "account",
    "secure", "security", "update", "confirm", "banking", "password",
    "credential", "wallet", "paypal", "amazon", "google", "apple",
    "microsoft", "banco", "credencial", "contrasena", "seguro",
    "zoneid", "click", "register", "promo", "bonus", "casino", "bet",
    "tracker", "ad", "redirect"
]


def calculate_entropy(text: str) -> float:
    """Calcula la entropía de Shannon de una cadena de texto."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    length = len(text)
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def is_ip_address(hostname: str) -> bool:
    """Verifica si el hostname es una dirección IP (IPv4 o IPv6)."""
    try:
        socket.inet_aton(hostname)
        return True
    except (socket.error, OSError):
        pass
    # IPv6
    if re.match(r'^\[?[0-9a-fA-F:]+\]?$', hostname):
        return True
    return False


def get_domain_age_days(domain: str) -> int:
    """
    Intenta obtener la antigüedad del dominio vía WHOIS.
    Devuelve -1 si no se puede determinar (API no disponible, timeout, etc.)
    En producción se usaría python-whois o una API externa.
    """
    try:
        import whois  # pip install python-whois
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            delta = datetime.now() - creation_date
            return delta.days
    except Exception:
        pass
    return -1  # No disponible


def extract_features(url: str) -> dict:
    """
    Extrae todas las características relevantes de una URL.

    Args:
        url: La URL completa a analizar.

    Returns:
        dict con todas las características extraídas y sus valores.
    """
    features = {}

    # --- Preprocesamiento básico ---
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    full_url = url

    # 1. Longitud total de la URL
    features["url_length"] = len(full_url)

    # 2. Longitud del dominio
    features["domain_length"] = len(hostname)

    # 3. Número de subdominios (puntos en el hostname - 1)
    domain_parts = hostname.split(".")
    features["subdomain_count"] = max(0, len(domain_parts) - 2)

    # 4. Presencia de '@' en la URL
    features["has_at_symbol"] = int("@" in full_url)

    # 5. Doble slash fuera del protocolo
    url_without_protocol = re.sub(r'^https?://', '', full_url)
    features["has_double_slash"] = int("//" in url_without_protocol)

    # 6. IP como hostname (en lugar de dominio)
    features["ip_in_url"] = int(is_ip_address(hostname))

    # 7. Protocolo HTTPS (1 = seguro, 0 = HTTP)
    features["is_https"] = int(parsed.scheme == "https")

    # 8. Guiones en el dominio principal
    main_domain = domain_parts[-2] if len(domain_parts) >= 2 else hostname
    features["hyphen_in_domain"] = int("-" in main_domain)

    # 9. Acortador de URL
    features["is_url_shortener"] = int(
        hostname in URL_SHORTENERS or
        any(s in hostname for s in URL_SHORTENERS)
    )

    # 10. Palabras clave sensibles en la URL
    url_lower = full_url.lower()
    features["sensitive_keyword_count"] = sum(
        1 for kw in SENSITIVE_KEYWORDS if kw in url_lower
    )

    # 11. Entropía de Shannon del dominio
    features["domain_entropy"] = calculate_entropy(hostname)

    # 12. Profundidad del path (número de '/')
    features["path_depth"] = path.count("/")

    # 13. Longitud del path
    features["path_length"] = len(path)

    # 14. Tiene extensión sospechosa en el path (.exe, .zip, .js, etc.)
    suspicious_extensions = {".exe", ".zip", ".jar", ".bat", ".cmd", ".ps1", ".vbs"}
    features["has_suspicious_extension"] = int(
        any(path.lower().endswith(ext) for ext in suspicious_extensions)
    )

    # 15. Antigüedad del dominio (requiere WHOIS — puede ser lento)
    # Descomentado en producción: features["domain_age_days"] = get_domain_age_days(hostname)
    features["domain_age_days"] = -1  # Placeholder para MVP

    return features


def features_to_vector(features: dict) -> list:
    """
    Convierte el diccionario de características en un vector numérico
    ordenado para alimentar al modelo ML.
    """
    feature_order = [
        "url_length", "domain_length", "subdomain_count", "has_at_symbol",
        "has_double_slash", "ip_in_url", "is_https", "hyphen_in_domain",
        "is_url_shortener", "sensitive_keyword_count", "domain_entropy",
        "path_depth", "path_length", "has_suspicious_extension", "domain_age_days"
    ]
    return [features.get(k, 0) for k in feature_order]


if __name__ == "__main__":
    # Prueba rápida del extractor
    test_urls = [
        "https://www.google.com",
        "http://banco-login-verificar.com/@secure/verify",
        "http://192.168.1.1/login",
        "https://bit.ly/3xABCD",
        "http://paypa1.com/update-account-now",
    ]

    print(f"{'URL':<50} {'Score aprox':>12}")
    print("-" * 65)
    for url in test_urls:
        feats = extract_features(url)
        vector = features_to_vector(feats)
        print(f"{url[:50]:<50}")
        for k, v in feats.items():
            print(f"  {k}: {v}")
        print()
