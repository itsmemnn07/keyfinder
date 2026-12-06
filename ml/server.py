"""Local HTTP inference server wrapping KeyFinder's trained ExtraTrees pipeline.

Accepts ONLY the 23 sanitized metadata features (never raw secrets or target/label_reason).
Bind address defaults to loopback (127.0.0.1:8787). Optional bearer auth via KEYFINDER_ML_TOKEN.
"""
import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

import joblib
import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ML_DIR))
import keyfinder_features as kff  # noqa: E402

MODEL_PATH = ML_DIR / "keyfinder_risk_classifier.joblib"
META_PATH = ML_DIR / "model_metadata.json"
EXPECTED_FEATURE_SCHEMA_VERSION = 1
MAX_BODY_BYTES = 32768


def load_artifacts():
    model = joblib.load(MODEL_PATH)
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    enc = model.named_steps["prep"].named_transformers_["cat"].named_steps["onehot"]
    known_cats = dict(
        zip(
            kff.CATEGORICAL_FEATURES + kff.JWT_FLAG_FEATURES,
            [set(map(str, c)) for c in enc.categories_],
        )
    )
    return model, meta, known_cats


MODEL, META, KNOWN_CATS = load_artifacts()
MODEL_VERSION = str(META.get("model_version", "0.1.0-prototype"))
REQUIRED = [f for f in kff.FEATURES if f not in kff.OPTIONAL_FEATURES]


def predict_single(record: dict) -> dict:
    if not isinstance(record, dict):
        raise ValueError("features must be a JSON object")

    forbidden = [c for c in kff.FORBIDDEN_INPUT_COLUMNS if c in record]
    if forbidden:
        raise ValueError(f"Forbidden input columns: {forbidden}")

    absent = [c for c in REQUIRED if c not in record]
    if absent:
        raise ValueError(f"Missing required fields: {absent}")

    frame = pd.DataFrame([record]).copy()
    is_jwt = frame["secret_type"].astype(str).str.upper().eq("JWT")
    for c in kff.OPTIONAL_FEATURES:
        if c not in frame.columns or frame[c].isna().all():
            frame[c] = np.where(is_jwt, "unknown", "N/A")

    cleaned, _ = kff.clean_features(frame[kff.FEATURES], on_invalid="raise")

    warnings_list = []
    for c in KNOWN_CATS:
        val = cleaned.iloc[0][c]
        if pd.notna(val) and str(val) not in KNOWN_CATS[c]:
            warnings_list.append(f"unseen category in '{c}': {val!r}")
    for c in cleaned.columns[cleaned.iloc[0].isna()]:
        warnings_list.append(f"'{c}' missing -> imputed")

    proba = MODEL.predict_proba(cleaned)[0]
    classes = list(MODEL.classes_)
    probs = {k: round(float(proba[classes.index(k)]), 4) for k in kff.CLASS_ORDER}
    predicted_label = classes[int(np.argmax(proba))]

    return {
        "status": "success",
        "modelVersion": MODEL_VERSION,
        "featureSchemaVersion": EXPECTED_FEATURE_SCHEMA_VERSION,
        "schema_version": kff.SCHEMA_VERSION,
        "predictedRiskLabel": predicted_label,
        "probabilities": probs,
        "warnings": warnings_list,
    }


class InferenceHandler(BaseHTTPRequestHandler):
    auth_token = os.environ.get("KEYFINDER_ML_TOKEN", "")

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # Suppress default request logging to avoid noisy output
        return

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {
                "status": "ok",
                "modelVersion": MODEL_VERSION,
                "featureSchemaVersion": EXPECTED_FEATURE_SCHEMA_VERSION,
                "schema_version": kff.SCHEMA_VERSION,
            })
            return
        self._send_json(404, {"status": "error", "errorMessage": "Not found"})

    def do_POST(self):
        if self.path != "/predict":
            self._send_json(404, {"status": "error", "errorMessage": "Not found"})
            return

        if self.auth_token:
            expected = f"Bearer {self.auth_token}"
            if self.headers.get("Authorization", "") != expected:
                self._send_json(401, {"status": "error", "errorMessage": "Unauthorized"})
                return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"status": "error", "errorMessage": "Invalid Content-Length"})
            return

        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"status": "error", "errorMessage": "Payload size out of bounds"})
            return

        try:
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"status": "error", "errorMessage": "Invalid JSON body"})
            return

        if body.get("featureSchemaVersion") != EXPECTED_FEATURE_SCHEMA_VERSION:
            self._send_json(400, {
                "status": "error",
                "errorMessage": f"Unsupported featureSchemaVersion: {body.get('featureSchemaVersion')}",
            })
            return

        try:
            result = predict_single(body.get("features"))
            self._send_json(200, result)
        except ValueError as exc:
            self._send_json(422, {"status": "error", "errorMessage": str(exc)})
        except Exception:
            self._send_json(500, {"status": "error", "errorMessage": "Internal inference failure"})


def main():
    parser = argparse.ArgumentParser(description="KeyFinder local ML inference service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), InferenceHandler)
    print(f"KeyFinder ML inference listening on http://{args.host}:{args.port} (model {MODEL_VERSION})")
    server.serve_forever()


if __name__ == "__main__":
    main()
