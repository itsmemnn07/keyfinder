# KeyFinder ML Integration & Feature Schema v1

This document describes the end-to-end integration between the KeyFinder browser extension and the scikit-learn risk classification pipeline (`ml/keyfinder_risk_classifier.joblib`).

> **Dataset Provenance Notice:** The prototype dataset `keyfinder_ml_feature_schema_v1_1000_rows.csv` used to train `model_version: 0.1.0-prototype` is a synthetic schema fixture approximating KeyFinder's heuristic scoring rules. Its labels (`risk_label`) are **not** independently reviewed ground truth. Do not treat `heuristic_risk_label` or prototype metrics (`0.895` accuracy / `0.8865` macro-F1) as validated real-world accuracy.

---

## 1. Feature Schema v1 (`featureSchemaVersion: 1` / `keyfinder_ml_feature_schema_v1`)

Implemented in [js/ml-features.js](../js/ml-features.js) (`KeyFinderMLFeatures.buildFeatures`) and mirrored by [ml/keyfinder_features.py](../ml/keyfinder_features.py).

| # | Field | Type | Provenance | Source / Derivation |
|---|---|---|---|---|
| 1 | `pattern_name` | categorical | direct | `finding.patternName` (exact pattern name, or `Keyword: ...`, `Sensitive Cookie`, etc.) |
| 2 | `secret_type` | categorical | derived | `mapSecretType()` → `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `API_KEY`, `ACCESS_TOKEN`, `JWT`, `PRIVATE_KEY`, `PUBLIC_IDENTIFIER`, `GENERIC_SECRET` |
| 3 | `provider` | categorical | direct | `finding.provider` (vendor or scanner source label) |
| 4 | `detection_method` | categorical | direct | Explicit call-site tag: `regex`, `keyword`, `DOM`, `storage`, `URL`, `runtime`, or `unknown` |
| 5 | `entropy` | numeric | derived | Shannon entropy computed on `originalMatch` before truncation/formatting (`[0, 8]` or `null`) |
| 6 | `secret_length` | numeric | direct | `originalMatch.length` before truncation or prefix formatting (`>= 1` or `null`) |
| 7 | `exposure_surface` | categorical | direct | `context.surface` / `finding.type` (`inline-script`, `external-script`, `fetch-response`, etc.) |
| 8 | `script_origin` | categorical | derived / `unknown` | `deriveScriptOrigin(url, pageUrl, surface)` → `same-page`, `same-origin-external`, or `unknown` |
| 9 | `is_dynamically_injected` | boolean | direct | `true` for `MutationObserver`-discovered nodes; `false` for initial page/interceptor scans |
| 10 | `environment` | categorical | derived | `ContextEngine.classifyEnvironment()` → `production`, `dev-staging`, `docs-example`, `localhost`, or `unknown` |
| 11 | `protocol` | categorical | direct / `unknown` | Normalized URL scheme: `https:`, `http:`, or `unknown` |
| 12 | `has_test_prefix` | boolean | derived | `placeholderSignals.includes("test-prefix")` (`sk_test_`, `pk_test_`, `rk_test_`) |
| 13 | `has_placeholder_indicator` | boolean | derived | `placeholderSignals` includes `placeholder-word` or `example-key` |
| 14 | `is_public_identifier` | boolean | derived | `placeholderSignals.includes("public-by-design")` or `secret_type === "PUBLIC_IDENTIFIER"` |
| 15 | `has_repeated_pattern` | boolean | derived | `placeholderSignals.includes("repeated-pattern")` |
| 16 | `jwt_algorithm` | categorical | derived / `N/A` / `unknown` | `jwtMeta.alg` for valid JWTs; `N/A` for non-JWT; `unknown` for unparseable/missing `alg` |
| 17 | `jwt_expired` | tri-state | derived / `N/A` / `unknown` | `True` / `False` when `jwtMeta.hasExp`; `N/A` for non-JWT; `unknown` when invalid JWT or missing `exp` |
| 18 | `jwt_has_sensitive_claims` | tri-state | derived / `N/A` / `unknown` | `True` / `False` from `jwtMeta.sensitiveClaims`; `N/A` for non-JWT; `unknown` for invalid JWT |
| 19 | `detection_confidence` | categorical | derived | Final confidence from `RiskEngine.evaluateFinding()` (`low`, `medium`, `high`) |
| 20 | `entropy_category` | categorical | derived | `< 3` → `low`, `3 to < 4` → `medium`, `>= 4` → `high`, unavailable → `unknown` |
| 21 | `in_comment` | boolean | derived | `context.inComment` (`true` for comment blocks / `html-comment`) |
| 22 | `is_minified` | boolean | derived | `context.isMinified` (`true` when source line length > 500) |
| 23 | `occurrence_count` | numeric | direct | Authoritative persisted count in `background.js` (starts at `1`, incremented on dedupe) |

---

## 2. Missing & Inapplicable Value Semantics

* `"N/A"`: Feature does not apply to the finding (e.g., JWT fields on non-JWTs).
* `"unknown"`: Feature applies, but cannot be reliably determined (e.g., cross-origin/unconfirmed `script_origin`, missing/unparseable `protocol`, unparseable JWT, or JWT lacking `exp`).
* `null`: Numeric or boolean value unavailable; never coerced silently to `false` or `0`.

---

## 3. Provenance & Persistence Architecture

1. **Scanner Provenance (`js/content.js`):**
   * Initial scans pass `isDynamicallyInjected: false`; `MutationObserver` callbacks pass `isDynamicallyInjected: true` to scripts, hidden inputs, and `data-*` attributes (including newly added container descendants).
   * Every `report()` call captures the unformatted `originalMatch` so `entropy` and `secret_length` reflect the true candidate value rather than `"key=value"` wrappers or 200-char display truncations.
   * Existing `shouldSuppressFinding()` behavior is unchanged; note that suppressed low-entropy generic/keyword rows do not enter storage or ML exports.
2. **Storage & Deduplication (`js/utils.js`, `js/background.js`):**
   * Legacy v2 findings without `mlFeatures` remain readable without synthetic backfill.
   * Incoming `mlFeatures` are validated via `KeyFinderMLFeatures.validateFeaturesEnvelope()`. Malformed feature payloads never discard the finding; instead `featureValidationError` is recorded.
   * On duplicate detection `(domain, url, patternName, match)`, `background.js` keeps first-seen context features and increments both `occurrenceCount` and `mlFeatures.occurrence_count` atomically inside `enqueue()`.

---

## 4. Safe Feature-Only Export

Use **↓ ML Data** in [results.html](../results.html) (`KeyFinderMLFeatures.serializeForMlExport()`). The allowlist serializer outputs **only**:
* `id`, `domain`, `featureSchemaVersion`, `schema_version`
* `mlFeatures` (exact 23 metadata fields)
* `heuristic_risk_label` (explicitly named so it is never mistaken for human ground truth)
* `reviewed_risk_label` (`null` unless explicitly reviewed)
* `triage_status` and optional `mlPrediction`

Raw matched secrets, raw JWTs, query tokens, cookies, headers, and unredacted snippets are excluded.

---

## 5. Inference Modes, Local Model Service & Fallback

### Modes (`js/ml-inference.js` + `background.js`)
* **`shadow` (default):** Sends only the 23 validated `mlFeatures` to the configured inference endpoint and records `finding.mlPrediction`, while **keeping displayed risk strictly heuristic**. If no endpoint is configured, marks `mlPrediction.status = "unavailable"` (`no_model_configured`) with zero network egress.
* **`disabled`:** Skips ML inference completely.
* **`ml_primary`:** Can only be enabled when `mlEndpointUrl` is configured. Overrides displayed `severity` / `riskLevel` only when `status === "success"`, `modelVersion` is non-empty, and `featureSchemaVersion` matches. Heuristic fields are retained in `heuristicRiskLevel` / `heuristicRiskScore` for audit and rollback. Any timeout, HTTP error, invalid label, NaN/out-of-range probability, probability sum drift (`1.0 ± 0.02`), or schema mismatch automatically falls back to heuristic risk.

### Running the Trained `.joblib` Model Locally (Option A)

Because `ml/keyfinder_risk_classifier.joblib` is a Python `scikit-learn 1.9.1` pipeline, run the included local HTTP server in a Python environment matching `ml/requirements.txt`:

```bash
pip install -r ml/requirements.txt
python ml/server.py --host 127.0.0.1 --port 8787
```

Then open the KeyFinder Dashboard (`results.html`), enter `http://127.0.0.1:8787/predict` in `ml_inference.cfg`, keep mode on `shadow` (or switch after validation), and click **Save ML Config** / **Run on Stored**.

> **Privacy note:** No network calls occur unless you explicitly configure an inference endpoint URL. Never point `mlEndpointUrl` at an untrusted third-party server or enable `ml_primary` in production until the model is retrained and validated on independently reviewed real-world findings.

---

## 6. Running Tests

* **Browser test suites:** Open [eval/step0-tests.html](../eval/step0-tests.html), [eval/step1-tests.html](../eval/step1-tests.html), [eval/ml-tests.html](../eval/ml-tests.html), and [eval/benchmark.html](../eval/benchmark.html) in Chrome or Firefox.
* **Node CLI test runner (when Node.js is installed):**
  ```bash
  node eval/ml-tests.js
  ```
