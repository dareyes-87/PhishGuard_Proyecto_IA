"""
model_trainer.py
Script de entrenamiento del modelo de Machine Learning para detección de phishing.

Uso:
    python model_trainer.py --dataset phishing_dataset.csv --output models/rf_model.pkl

El dataset debe tener columnas: 'url' (string) y 'label' (0=legítimo, 1=phishing)
Dataset recomendado: https://www.kaggle.com/datasets/shashwatwork/web-page-phishing-detection-dataset
"""

import os
import argparse
import logging
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, f1_score, recall_score, precision_score
)
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from feature_extractor import extract_features, features_to_vector

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

FEATURE_NAMES = [
    "url_length", "domain_length", "subdomain_count", "has_at_symbol",
    "has_double_slash", "ip_in_url", "is_https", "hyphen_in_domain",
    "is_url_shortener", "sensitive_keyword_count", "domain_entropy",
    "path_depth", "path_length", "has_suspicious_extension", "domain_age_days"
]


def load_and_extract_features(dataset_path: str, max_rows: int = None) -> tuple:
    """
    Carga el dataset y extrae características de cada URL.

    Args:
        dataset_path: Ruta al archivo CSV con columnas 'url' y 'label'.
        max_rows: Límite de filas para pruebas rápidas.

    Returns:
        Tuple (X: np.ndarray, y: np.ndarray, feature_names: list)
    """
    logger.info(f"Cargando dataset desde: {dataset_path}")
    df = pd.read_csv(dataset_path)

    if max_rows:
        df = df.sample(min(max_rows, len(df)), random_state=42)

    # Validar columnas requeridas
    required_cols = {"url", "label"}
    if not required_cols.issubset(df.columns):
        raise ValueError(f"El dataset debe tener columnas: {required_cols}. Encontradas: {set(df.columns)}")

    logger.info(f"Dataset cargado: {len(df)} URLs | Distribución: {df['label'].value_counts().to_dict()}")

    X_list = []
    errors = 0

    for idx, row in df.iterrows():
        try:
            features = extract_features(row["url"])
            vector = features_to_vector(features)
            X_list.append(vector)
        except Exception as e:
            logger.debug(f"Error en URL {idx}: {e}")
            X_list.append([0] * len(FEATURE_NAMES))
            errors += 1

    if errors > 0:
        logger.warning(f"{errors} URLs no pudieron procesarse y se llenaron con ceros.")

    X = np.array(X_list)
    y = df["label"].values

    logger.info(f"Extracción completada: {X.shape[0]} muestras x {X.shape[1]} características")
    return X, y, FEATURE_NAMES


def train_and_evaluate(X: np.ndarray, y: np.ndarray, output_path: str):
    """
    Entrena el modelo Random Forest, evalúa con múltiples métricas
    y serializa el modelo entrenado.
    """
    logger.info("Dividiendo datos en entrenamiento (80%) y prueba (20%)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # ── Modelo 1: Random Forest (candidato principal) ──────────────────────
    logger.info("Entrenando Random Forest...")
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        min_samples_leaf=2,
        max_features="sqrt",
        class_weight="balanced",  # Para manejar posibles desbalances
        n_jobs=-1,
        random_state=42
    )
    rf_model.fit(X_train, y_train)

    # ── Validación cruzada ─────────────────────────────────────────────────
    logger.info("Ejecutando validación cruzada de 5 pliegues...")
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(rf_model, X, y, cv=cv, scoring="f1")
    logger.info(f"F1-Score CV 5-fold: {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")

    # ── Evaluación en conjunto de prueba ───────────────────────────────────
    y_pred = rf_model.predict(X_test)
    y_proba = rf_model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print("\n" + "=" * 60)
    print("RESULTADOS DEL MODELO — Random Forest")
    print("=" * 60)
    print(f"  Accuracy  : {accuracy:.4f} ({accuracy*100:.2f}%)")
    print(f"  Recall    : {recall:.4f}  (meta: > 0.95)")
    print(f"  Precision : {precision:.4f} (meta: > 0.90)")
    print(f"  F1-Score  : {f1:.4f}  (meta: > 0.92)")
    print(f"  CV F1     : {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
    print("\nMatriz de Confusión:")
    cm = confusion_matrix(y_test, y_pred)
    print(f"  Verdaderos Negativos (TN): {cm[0][0]}")
    print(f"  Falsos Positivos (FP):     {cm[0][1]}")
    print(f"  Falsos Negativos (FN):     {cm[1][0]}  ← Crítico (phishing no detectado)")
    print(f"  Verdaderos Positivos (TP): {cm[1][1]}")
    print("\nReporte Detallado:")
    print(classification_report(y_test, y_pred, target_names=["Legítimo", "Phishing"]))

    # ── Importancia de características ─────────────────────────────────────
    print("Importancia de Características (Top 10):")
    importances = pd.Series(rf_model.feature_importances_, index=FEATURE_NAMES)
    for feat, imp in importances.nlargest(10).items():
        bar = "█" * int(imp * 40)
        print(f"  {feat:<30} {bar} {imp:.4f}")

    # ── Verificar si cumple métricas mínimas ───────────────────────────────
    targets_met = recall >= 0.95 and precision >= 0.90 and f1 >= 0.92
    if targets_met:
        logger.info("✓ El modelo cumple todos los objetivos de rendimiento.")
    else:
        logger.warning("⚠ El modelo NO cumple todos los objetivos. Considera ajustar hiperparámetros.")

    # ── Serializar modelo ──────────────────────────────────────────────────
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    joblib.dump(rf_model, output_path)
    logger.info(f"Modelo guardado en: {output_path}")

    return rf_model


def main():
    parser = argparse.ArgumentParser(description="Entrenador del Modelo de Detección de Phishing")
    parser.add_argument("--dataset", type=str, required=True, help="Ruta al CSV de entrenamiento")
    parser.add_argument("--output", type=str, default="models/rf_model.pkl", help="Ruta de salida del modelo")
    parser.add_argument("--max-rows", type=int, default=None, help="Límite de filas (pruebas rápidas)")
    args = parser.parse_args()

    # Cargar datos y extraer características
    X, y, feature_names = load_and_extract_features(args.dataset, args.max_rows)

    # Entrenar y evaluar
    model = train_and_evaluate(X, y, args.output)

    print("\n" + "=" * 60)
    print("Entrenamiento completado exitosamente.")
    print(f"Modelo disponible en: {args.output}")
    print("Próximo paso: uvicorn main:app --reload")
    print("=" * 60)


if __name__ == "__main__":
    main()
