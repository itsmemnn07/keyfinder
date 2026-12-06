"""Shared schema + stateless cleaning for the KeyFinder risk classifier (schema v1).

Nothing here is fitted from data. Fitted state (imputers, encoders, scalers, estimator) lives in the saved sklearn Pipeline.
Semantics that are preserved on purpose:
  * "N/A"     -> the feature does not apply (kept as the literal category "N/A")
  * "unknown" -> the feature applies but its value is not known (kept as the literal category "unknown")
  * missing   -> nothing recorded (np.nan; imputed later inside the pipeline)
"""
import math
import numpy as np
import pandas as pd

SCHEMA_VERSION = "keyfinder_ml_feature_schema_v1"
TARGET = "risk_label"
METADATA_COLUMNS = ["label_reason"]
FORBIDDEN_INPUT_COLUMNS = [TARGET] + METADATA_COLUMNS          # must never reach the model
CLASS_ORDER = ["Critical", "High", "Medium", "Low", "Info"]     # high -> low severity

FEATURES = [  # CSV column order
    "pattern_name", "secret_type", "provider", "detection_method", "entropy", "secret_length",
    "exposure_surface", "script_origin", "is_dynamically_injected", "environment", "protocol",
    "has_test_prefix", "has_placeholder_indicator", "is_public_identifier", "has_repeated_pattern",
    "jwt_algorithm", "jwt_expired", "jwt_has_sensitive_claims", "detection_confidence",
    "entropy_category", "in_comment", "is_minified", "occurrence_count",
]
NUMERIC_FEATURES = ["entropy", "secret_length", "occurrence_count"]
CATEGORICAL_FEATURES = ["pattern_name", "secret_type", "provider", "detection_method", "exposure_surface",
                        "script_origin", "environment", "protocol", "jwt_algorithm", "detection_confidence",
                        "entropy_category"]
BOOLEAN_FEATURES = ["is_dynamically_injected", "has_test_prefix", "has_placeholder_indicator",
                    "is_public_identifier", "has_repeated_pattern", "in_comment", "is_minified"]
JWT_FLAG_FEATURES = ["jwt_expired", "jwt_has_sensitive_claims"]   # tri-state: True / False / N/A (+ unknown)
OPTIONAL_FEATURES = ["jwt_algorithm", "jwt_expired", "jwt_has_sensitive_claims"]  # may be omitted at inference

NUMERIC_BOUNDS = {"entropy": (0.0, 8.0), "secret_length": (1, None), "occurrence_count": (1, None)}
LOWERCASE_COLUMNS = ["detection_method", "exposure_surface", "script_origin", "environment", "protocol",
                     "detection_confidence", "entropy_category"]
UPPERCASE_COLUMNS = ["secret_type", "jwt_algorithm"]

_MISSING_TOKENS = {"", "nan", "none", "null", "<na>"}
_TRUE, _FALSE = {"true", "t", "yes", "y", "1"}, {"false", "f", "no", "n", "0"}


def _is_missing(v):
    if v is None or v is pd.NA:
        return True
    if isinstance(v, float) and math.isnan(v):
        return True
    return isinstance(v, str) and v.strip().lower() in _MISSING_TOKENS


def _norm_text(v, case=None):
    """Collapse whitespace, optionally force case, canonicalise the N/A and unknown sentinels."""
    if _is_missing(v):
        return np.nan
    s = " ".join(str(v).split())
    if case == "lower":
        s = s.lower()
    elif case == "upper":
        s = s.upper()
    if s.lower() == "unknown":
        return "unknown"
    if s.lower() == "n/a":
        return "N/A"
    return s


def _bool_token(v):
    if isinstance(v, (bool, np.bool_)):
        return "true" if v else "false"
    if isinstance(v, (int, float, np.integer, np.floating)) and v in (0, 1):
        return str(int(v))
    return str(v).strip().lower()


def _parse_bool(v):
    """-> 1.0 / 0.0 ; np.nan for missing or 'unknown' ; ValueError for anything else."""
    if _is_missing(v):
        return np.nan
    t = _bool_token(v)
    if t in _TRUE:
        return 1.0
    if t in _FALSE:
        return 0.0
    if t == "unknown":
        return np.nan
    raise ValueError(f"not a boolean: {v!r}")


def _parse_jwt_flag(v):
    """-> 'True' / 'False' / 'N/A' / 'unknown' ; np.nan if missing ; ValueError otherwise."""
    if _is_missing(v):
        return np.nan
    t = _bool_token(v)
    if t in _TRUE:
        return "True"
    if t in _FALSE:
        return "False"
    if t == "n/a":
        return "N/A"
    if t == "unknown":
        return "unknown"
    raise ValueError(f"not a valid JWT flag (True/False/N/A/unknown): {v!r}")


def clean_features(df, on_invalid="raise"):
    """Stateless, row-wise cleaning of the 23 feature columns.

    Returns (cleaned_df[FEATURES], issues). on_invalid='raise' raises ValueError on invalid values,
    on_invalid='nan' replaces them with NaN and records them in `issues`.
    """
    forbidden = [c for c in FORBIDDEN_INPUT_COLUMNS if c in df.columns]
    if forbidden:
        raise ValueError(f"Forbidden columns present (target/label metadata must not be model input): {forbidden}")
    absent = [c for c in FEATURES if c not in df.columns]
    if absent:
        raise ValueError(f"Missing required feature columns: {absent}")
    issues, out = [], {}
    extra = [c for c in df.columns if c not in FEATURES]
    if extra:
        issues.append(f"ignored extra columns: {extra}")

    def _apply(col, fn, dtype=object):
        vals = []
        for v in df[col].astype(object):
            try:
                vals.append(fn(v))
            except ValueError as exc:
                if on_invalid == "raise":
                    raise ValueError(f"{col}: {exc}") from None
                issues.append(f"{col}: {exc}")
                vals.append(np.nan)
        return pd.Series(vals, index=df.index, dtype=dtype)

    for c in FEATURES:
        if c in NUMERIC_FEATURES:
            lo, hi = NUMERIC_BOUNDS[c]
            def _num(v, c=c, lo=lo, hi=hi):
                if _is_missing(v):
                    return np.nan
                try:
                    x = float(v)
                except (TypeError, ValueError):
                    raise ValueError(f"non-numeric value {v!r}")
                if not math.isfinite(x):
                    raise ValueError(f"non-finite value {v!r}")
                if (lo is not None and x < lo) or (hi is not None and x > hi):
                    raise ValueError(f"value {x} outside valid range [{lo}, {hi}]")
                return x
            out[c] = _apply(c, _num, dtype="float64")
        elif c in BOOLEAN_FEATURES:
            out[c] = _apply(c, _parse_bool, dtype="float64")
        elif c in JWT_FLAG_FEATURES:
            out[c] = _apply(c, _parse_jwt_flag)
        else:
            case = "lower" if c in LOWERCASE_COLUMNS else ("upper" if c in UPPERCASE_COLUMNS else None)
            out[c] = _apply(c, lambda v, case=case: _norm_text(v, case))
    return pd.DataFrame(out, index=df.index)[FEATURES], issues
