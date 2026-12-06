(function (root) {
  "use strict";

  const MODES = {
    DISABLED: "disabled",
    SHADOW: "shadow",
    ML_PRIMARY: "ml_primary",
  };

  const DEFAULT_MODE = MODES.SHADOW;
  const DEFAULT_TIMEOUT_MS = 2500;
  const PROB_SUM_TOLERANCE = 0.02;
  const VALID_LABELS = ["Critical", "High", "Medium", "Low", "Info"];

  const FeaturesApi = typeof KeyFinderMLFeatures !== "undefined" ? KeyFinderMLFeatures : null;

  /**
   * Normalize ML mode to one of disabled | shadow | ml_primary.
   * @param {string} mode
   * @returns {string}
   */
  function normalizeMode(mode) {
    if (mode === MODES.DISABLED || mode === MODES.SHADOW || mode === MODES.ML_PRIMARY) {
      return mode;
    }
    return DEFAULT_MODE;
  }

  /**
   * Map Title Case ML label back to lowercase extension severity/riskLevel.
   * @param {string} label
   * @returns {string|null}
   */
  function labelToSeverity(label) {
    if (!VALID_LABELS.includes(label)) return null;
    return label.toLowerCase();
  }

  /**
   * Validate a raw prediction response object strictly.
   * Rejects invalid labels, NaN/out-of-range probabilities, sum drift,
   * missing modelVersion, or schema version mismatch.
   * @param {object} resp
   * @param {number} [expectedSchemaVersion=1]
   * @returns {{ valid: boolean, errorCode: string|null, errorMessage: string|null, normalized: object|null }}
   */
  function validatePredictionResponse(resp, expectedSchemaVersion = 1) {
    if (!resp || typeof resp !== "object" || Array.isArray(resp)) {
      return { valid: false, errorCode: "invalid_response", errorMessage: "Prediction response must be an object.", normalized: null };
    }

    if (resp.status && resp.status !== "success") {
      return {
        valid: false,
        errorCode: resp.status === "unavailable" ? "unavailable" : "model_error",
        errorMessage: resp.errorMessage || "Model returned non-success status.",
        normalized: null,
      };
    }

    const modelVersion = typeof resp.modelVersion === "string" ? resp.modelVersion.trim() : "";
    if (!modelVersion) {
      return { valid: false, errorCode: "missing_model_version", errorMessage: "modelVersion must be a non-empty string.", normalized: null };
    }

    if (resp.featureSchemaVersion !== expectedSchemaVersion) {
      return {
        valid: false,
        errorCode: "schema_mismatch",
        errorMessage: `Expected featureSchemaVersion ${expectedSchemaVersion}, got ${resp.featureSchemaVersion}.`,
        normalized: null,
      };
    }

    const label = resp.predictedRiskLabel;
    if (!VALID_LABELS.includes(label)) {
      return { valid: false, errorCode: "invalid_label", errorMessage: `Invalid predictedRiskLabel: ${label}`, normalized: null };
    }

    const probs = resp.probabilities;
    if (!probs || typeof probs !== "object" || Array.isArray(probs)) {
      return { valid: false, errorCode: "invalid_probabilities", errorMessage: "Missing probabilities object.", normalized: null };
    }

    const cleanProbs = {};
    let sum = 0;
    for (const cls of VALID_LABELS) {
      const p = probs[cls];
      if (typeof p !== "number" || !Number.isFinite(p) || p < 0 || p > 1) {
        return {
          valid: false,
          errorCode: "invalid_probability_value",
          errorMessage: `Probability for ${cls} must be finite in [0, 1].`,
          normalized: null,
        };
      }
      cleanProbs[cls] = Number(p.toFixed(6));
      sum += p;
    }

    if (Math.abs(sum - 1) > PROB_SUM_TOLERANCE) {
      return {
        valid: false,
        errorCode: "probability_sum_out_of_range",
        errorMessage: `Probability sum ${sum.toFixed(4)} outside 1.0 ± ${PROB_SUM_TOLERANCE}.`,
        normalized: null,
      };
    }

    return {
      valid: true,
      errorCode: null,
      errorMessage: null,
      normalized: {
        status: "success",
        modelVersion,
        featureSchemaVersion: resp.featureSchemaVersion,
        predictedRiskLabel: label,
        probabilities: cleanProbs,
        warnings: Array.isArray(resp.warnings) ? resp.warnings.map(String).slice(0, 20) : [],
      },
    };
  }

  function makeFallbackPrediction({ status = "unavailable", errorCode = "unavailable", errorMessage = "", mode = DEFAULT_MODE, featureSchemaVersion = 1 }) {
    return {
      status,
      errorCode,
      errorMessage,
      modelVersion: null,
      featureSchemaVersion,
      predictedRiskLabel: null,
      probabilities: null,
      predictedAt: Date.now(),
      mode,
    };
  }

  /**
   * Run ML inference on a normalized 23-field feature object only.
   * Never touches raw secrets, DOM, or page content. Never throws.
   * @param {object} features
   * @param {object} [options]
   * @returns {Promise<object>}
   */
  async function predict(features, options = {}) {
    const mode = normalizeMode(options.mode);
    const expectedSchemaVersion = options.expectedSchemaVersion || 1;
    const timeoutMs = typeof options.timeoutMs === "number" && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_TIMEOUT_MS;

    if (mode === MODES.DISABLED) {
      return makeFallbackPrediction({
        status: "unavailable",
        errorCode: "disabled",
        errorMessage: "ML inference is disabled.",
        mode,
        featureSchemaVersion: expectedSchemaVersion,
      });
    }

    // Validate & strip to exact 23 allowlisted features before any adapter call
    let cleanFeatures = features;
    if (FeaturesApi) {
      const check = FeaturesApi.validateFeaturesEnvelope({
        featureSchemaVersion: expectedSchemaVersion,
        features,
      });
      if (!check.valid) {
        return makeFallbackPrediction({
          status: "error",
          errorCode: "invalid_features",
          errorMessage: check.errors.join("; "),
          mode,
          featureSchemaVersion: expectedSchemaVersion,
        });
      }
      cleanFeatures = check.normalized;
    }

    const payload = {
      featureSchemaVersion: expectedSchemaVersion,
      schema_version: FeaturesApi ? FeaturesApi.PYTHON_SCHEMA_VERSION : "keyfinder_ml_feature_schema_v1",
      features: cleanFeatures,
    };

    try {
      let rawResponse = null;

      if (typeof options.mockPredictor === "function") {
        rawResponse = await Promise.race([
          Promise.resolve(options.mockPredictor(payload)),
          new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), timeoutMs)),
        ]);
      } else if (options.endpointUrl && typeof options.endpointUrl === "string") {
        const endpoint = options.endpointUrl.trim();
        let parsedUrl;
        try {
          parsedUrl = new URL(endpoint);
        } catch {
          return makeFallbackPrediction({
            status: "error",
            errorCode: "invalid_endpoint",
            errorMessage: "Configured endpointUrl is invalid.",
            mode,
            featureSchemaVersion: expectedSchemaVersion,
          });
        }

        const isLoopbackHttp =
          parsedUrl.protocol === "http:" &&
          (parsedUrl.hostname === "127.0.0.1" || parsedUrl.hostname === "localhost" || parsedUrl.hostname === "[::1]");
        if (parsedUrl.protocol !== "https:" && !isLoopbackHttp) {
          return makeFallbackPrediction({
            status: "error",
            errorCode: "insecure_endpoint",
            errorMessage: "Inference endpoint must use HTTPS (or loopback HTTP for local testing).",
            mode,
            featureSchemaVersion: expectedSchemaVersion,
          });
        }

        const fetchFn = options.fetchImpl || (typeof fetch === "function" ? fetch : null);
        if (!fetchFn) {
          return makeFallbackPrediction({
            status: "unavailable",
            errorCode: "fetch_unavailable",
            errorMessage: "fetch is not available in this context.",
            mode,
            featureSchemaVersion: expectedSchemaVersion,
          });
        }

        const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
        const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
        try {
          const headers = { "Content-Type": "application/json" };
          if (options.authToken) {
            headers["Authorization"] = `Bearer ${options.authToken}`;
          }
          const resp = await fetchFn(parsedUrl.href, {
            method: "POST",
            headers,
            body: JSON.stringify(payload),
            signal: controller ? controller.signal : undefined,
          });
          if (!resp.ok) {
            return makeFallbackPrediction({
              status: "error",
              errorCode: `http_${resp.status}`,
              errorMessage: `Inference service returned HTTP ${resp.status}.`,
              mode,
              featureSchemaVersion: expectedSchemaVersion,
            });
          }
          rawResponse = await resp.json();
        } finally {
          if (timer) clearTimeout(timer);
        }
      } else {
        return makeFallbackPrediction({
          status: "unavailable",
          errorCode: "no_model_configured",
          errorMessage: "No inference endpoint or local model adapter configured.",
          mode,
          featureSchemaVersion: expectedSchemaVersion,
        });
      }

      const validated = validatePredictionResponse(rawResponse, expectedSchemaVersion);
      if (!validated.valid) {
        return makeFallbackPrediction({
          status: validated.errorCode === "unavailable" ? "unavailable" : "error",
          errorCode: validated.errorCode,
          errorMessage: validated.errorMessage,
          mode,
          featureSchemaVersion: expectedSchemaVersion,
        });
      }

      return {
        ...validated.normalized,
        predictedAt: Date.now(),
        mode,
      };
    } catch (err) {
      const isTimeout = err && (err.name === "AbortError" || err.message === "timeout");
      return makeFallbackPrediction({
        status: "error",
        errorCode: isTimeout ? "timeout" : "inference_failed",
        errorMessage: isTimeout ? `Inference timed out after ${timeoutMs}ms.` : String((err && err.message) || err || "Unknown error"),
        mode,
        featureSchemaVersion: expectedSchemaVersion,
      });
    }
  }

  /**
   * Apply ML prediction onto a finding strictly according to mode and schema compatibility.
   * Preserves heuristicRiskLevel / heuristicRiskScore for audit and rollback.
   * Shadow mode never alters displayed risk. Any invalid/failed prediction falls back to heuristic.
   * @param {object} finding
   * @param {object} prediction
   * @param {string} [mode="shadow"]
   * @returns {object}
   */
  function applyPrediction(finding, prediction, mode = DEFAULT_MODE) {
    const resolvedMode = normalizeMode(mode);
    const baseHeuristicLevel = finding.heuristicRiskLevel || finding.riskLevel || finding.severity || "medium";
    const baseHeuristicScore = typeof finding.heuristicRiskScore === "number"
      ? finding.heuristicRiskScore
      : (typeof finding.riskScore === "number" ? finding.riskScore : null);

    const updated = {
      ...finding,
      heuristicRiskLevel: baseHeuristicLevel,
      heuristicRiskScore: baseHeuristicScore,
      mlPrediction: prediction || null,
    };

    const canPromoteMl =
      resolvedMode === MODES.ML_PRIMARY &&
      prediction &&
      prediction.status === "success" &&
      typeof prediction.modelVersion === "string" &&
      prediction.modelVersion.length > 0 &&
      prediction.featureSchemaVersion === finding.featureSchemaVersion &&
      VALID_LABELS.includes(prediction.predictedRiskLabel);

    if (canPromoteMl) {
      const mlSev = labelToSeverity(prediction.predictedRiskLabel);
      updated.severity = mlSev;
      updated.riskLevel = mlSev;
      updated.riskSource = "ml_primary";
    } else {
      updated.severity = baseHeuristicLevel;
      updated.riskLevel = baseHeuristicLevel;
      updated.riskScore = baseHeuristicScore;
      updated.riskSource = "heuristic";
    }

    return updated;
  }

  const api = {
    MODES,
    DEFAULT_MODE,
    DEFAULT_TIMEOUT_MS,
    PROB_SUM_TOLERANCE,
    VALID_LABELS,
    normalizeMode,
    labelToSeverity,
    validatePredictionResponse,
    predict,
    applyPrediction,
  };

  root.KeyFinderMLInference = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
