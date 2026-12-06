(function (root) {
  "use strict";

  const FEATURE_SCHEMA_VERSION = 1;
  const PYTHON_SCHEMA_VERSION = "keyfinder_ml_feature_schema_v1";

  const FEATURE_COLUMNS = [
    "pattern_name",
    "secret_type",
    "provider",
    "detection_method",
    "entropy",
    "secret_length",
    "exposure_surface",
    "script_origin",
    "is_dynamically_injected",
    "environment",
    "protocol",
    "has_test_prefix",
    "has_placeholder_indicator",
    "is_public_identifier",
    "has_repeated_pattern",
    "jwt_algorithm",
    "jwt_expired",
    "jwt_has_sensitive_claims",
    "detection_confidence",
    "entropy_category",
    "in_comment",
    "is_minified",
    "occurrence_count",
  ];

  const NUMERIC_COLUMNS = new Set(["entropy", "secret_length", "occurrence_count"]);
  const BOOLEAN_COLUMNS = new Set([
    "is_dynamically_injected",
    "has_test_prefix",
    "has_placeholder_indicator",
    "is_public_identifier",
    "has_repeated_pattern",
    "in_comment",
    "is_minified",
  ]);
  const JWT_TRI_STATE_COLUMNS = new Set(["jwt_expired", "jwt_has_sensitive_claims"]);
  const VALID_DETECTION_METHODS = new Set(["regex", "keyword", "DOM", "storage", "URL", "runtime", "unknown"]);
  const VALID_CONFIDENCE = new Set(["low", "medium", "high"]);
  const VALID_RISK_LABELS = ["Critical", "High", "Medium", "Low", "Info"];

  const PUBLIC_PATTERNS = new Set([
    "Stripe Publishable Key",
    "Sentry DSN",
    "Mapbox Public Token",
    "Google OAuth Client ID",
    "Firebase Database URL",
    "AWS Cognito Pool ID",
    "Twilio Account SID",
    "New Relic Browser Key",
  ]);

  const API_KEY_PATTERNS = new Set([
    "AWS AppSync GraphQL Key",
    "Google API Key",
    "Google OAuth Client Secret",
    "Stripe Secret Key",
    "Stripe Restricted Key",
    "Stripe Webhook Secret",
    "Twilio API Key",
    "SendGrid API Key",
    "Mailchimp API Key",
    "Mailgun API Key",
    "New Relic API Key",
    "Linear API Key",
    "OpenAI API Key",
    "OpenAI API Key (Project)",
    "Anthropic API Key",
    "Mapbox Secret Token",
    "Datadog API Key",
    "Algolia API Key",
    "Firebase Cloud Messaging Key",
    "Grafana API Key",
  ]);

  const ACCESS_TOKEN_PATTERNS = new Set([
    "AWS MWS Auth Token",
    "AWS Session Token",
    "Google OAuth Access Token",
    "Azure SAS Token",
    "GitHub Personal Access Token",
    "GitHub OAuth Access Token",
    "GitHub User-to-Server Token",
    "GitHub Server-to-Server Token",
    "GitHub Refresh Token",
    "GitHub Fine-grained PAT",
    "GitLab Personal Access Token",
    "GitLab Pipeline Token",
    "GitLab Runner Token",
    "PayPal Braintree Access Token",
    "Square Access Token",
    "Square OAuth Secret",
    "Slack Bot Token",
    "Slack User Token",
    "Slack App Token",
    "Discord Bot Token",
    "Telegram Bot Token",
    "NPM Access Token",
    "Docker Hub Token",
    "Vault Token",
    "Terraform Cloud Token",
    "Shopify Access Token",
    "Shopify Custom App Token",
    "Shopify Private App Token",
    "Shopify Shared Secret",
    "Sentry Auth Token",
    "PlanetScale Token",
    "PlanetScale Password",
    "Notion Integration Token",
    "Notion Secret",
    "HuggingFace Token",
    "Replicate API Token",
    "Twitter Bearer Token",
    "Facebook Access Token",
    "Instagram Access Token",
    "Cloudflare API Token",
    "DigitalOcean Token",
    "DigitalOcean Spaces Key",
    "Doppler Token",
    "Pulumi Access Token",
    "Grafana Service Account Token",
    "Vercel Access Token",
    "Authorization Bearer Token",
    "Generic Token",
  ]);

  /**
   * Map pattern/provider/context metadata into the schema's secret_type taxonomy.
   * Matches the 8 categories observed in the trained ML pipeline:
   * AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, JWT, PRIVATE_KEY,
   * PUBLIC_IDENTIFIER, API_KEY, ACCESS_TOKEN, GENERIC_SECRET.
   * @param {object} input
   * @returns {string}
   */
  function mapSecretType({ patternName = "", provider = "", placeholderSignals = [] } = {}) {
    const name = String(patternName || "").trim();
    const prov = String(provider || "").trim();
    const signals = Array.isArray(placeholderSignals) ? placeholderSignals : [];

    if (name === "AWS Access Key ID") return "AWS_ACCESS_KEY_ID";
    if (name === "AWS Secret Access Key") return "AWS_SECRET_ACCESS_KEY";
    if (name === "JSON Web Token" || prov === "JWT") return "JWT";
    if (prov === "Crypto" || /private key/i.test(name)) return "PRIVATE_KEY";
    if (PUBLIC_PATTERNS.has(name) || signals.includes("public-by-design")) {
      return "PUBLIC_IDENTIFIER";
    }
    if (
      prov === "Keyword Match" ||
      prov === "DOM Scan" ||
      prov === "Storage Scan" ||
      prov === "Cookie Scan" ||
      prov === "URL Scan" ||
      prov === "Runtime Scan" ||
      prov === "JS Global Scan" ||
      prov === "Generic" ||
      name.startsWith("Keyword:")
    ) {
      return "GENERIC_SECRET";
    }
    if (API_KEY_PATTERNS.has(name)) return "API_KEY";
    if (ACCESS_TOKEN_PATTERNS.has(name)) return "ACCESS_TOKEN";

    if (/api[-_ ]?key/i.test(name)) return "API_KEY";
    if (/(?:access[-_ ]?token|bearer|oauth|pat\b)/i.test(name)) return "ACCESS_TOKEN";

    return "GENERIC_SECRET";
  }

  /**
   * Bin numeric Shannon entropy into low (<3), medium [3,4), high (>=4), or unknown.
   * @param {number|null|undefined} entropy
   * @returns {string}
   */
  function categorizeEntropy(entropy) {
    if (typeof entropy !== "number" || !Number.isFinite(entropy) || entropy < 0) {
      return "unknown";
    }
    if (entropy < 3) return "low";
    if (entropy < 4) return "medium";
    return "high";
  }

  /**
   * Conservatively derive script_origin from sourceUrl, pageUrl, and exposure surface.
   * Reports "same-page", "same-origin-external", or "unknown" (never guesses first/third-party).
   * @param {string} sourceUrl
   * @param {string} pageUrl
   * @param {string} [surface]
   * @returns {string}
   */
  function deriveScriptOrigin(sourceUrl, pageUrl, surface) {
    let pageParsed;
    try {
      pageParsed = new URL(pageUrl);
    } catch {
      return "unknown";
    }

    const inPageSurfaces = new Set([
      "inline-script",
      "html-comment",
      "meta-tag",
      "hidden-input",
      "data-attribute",
      "web-storage",
      "cookie",
      "window-global",
    ]);

    if (!sourceUrl) {
      return inPageSurfaces.has(surface) ? "same-page" : "unknown";
    }

    let srcParsed;
    try {
      srcParsed = new URL(sourceUrl, pageParsed.href);
    } catch {
      return "unknown";
    }

    if (srcParsed.origin !== pageParsed.origin) {
      return "unknown";
    }

    const samePathAndQuery =
      srcParsed.pathname === pageParsed.pathname &&
      srcParsed.search === pageParsed.search;

    if (
      samePathAndQuery &&
      surface !== "external-script" &&
      surface !== "script-src"
    ) {
      return "same-page";
    }

    return "same-origin-external";
  }

  /**
   * Normalize protocol string from URL/context.
   * @param {string} rawProtocol
   * @returns {string}
   */
  function normalizeProtocol(rawProtocol) {
    const p = String(rawProtocol || "").trim().toLowerCase();
    if (p === "https:" || p === "http:") return p;
    return "unknown";
  }

  /**
   * Normalize detection confidence to low | medium | high | unknown.
   * @param {string} raw
   * @returns {string}
   */
  function normalizeConfidence(raw) {
    const c = String(raw || "").trim().toLowerCase();
    return VALID_CONFIDENCE.has(c) ? c : "unknown";
  }

  /**
   * Convert lowercase heuristic riskLevel/severity to Title Case risk_label.
   * @param {string} level
   * @returns {string|null}
   */
  function toRiskLabel(level) {
    const s = String(level || "").trim().toLowerCase();
    const map = {
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      info: "Info",
    };
    return map[s] || null;
  }

  /**
   * Build the versioned 23-field ML feature envelope from finding + context metadata.
   * Never includes raw matched secrets, JWTs, URLs with tokens, or source snippets.
   * @param {object} params
   * @returns {{ featureSchemaVersion: number, features: object }}
   */
  function buildFeatures({
    finding = {},
    context = null,
    entropy = null,
    originalMatch = null,
    detectionMethod = "unknown",
    scriptOrigin = null,
    isDynamicallyInjected = null,
    occurrenceCount = 1,
  } = {}) {
    const ctx = context || {};
    const signals = Array.isArray(ctx.placeholderSignals) ? ctx.placeholderSignals : [];

    const patternName = String(finding.patternName || finding.type || "unknown").trim() || "unknown";
    const provider = String(finding.provider || "unknown").trim() || "unknown";
    const secretType = mapSecretType({ patternName, provider, placeholderSignals: signals });

    const method = VALID_DETECTION_METHODS.has(detectionMethod) ? detectionMethod : "unknown";

    const numericEntropy =
      typeof entropy === "number" && Number.isFinite(entropy)
        ? Math.max(0, Math.min(8, Number(entropy.toFixed(4))))
        : null;

    const rawCandidate = originalMatch != null ? String(originalMatch) : null;
    const secretLength =
      rawCandidate !== null && rawCandidate.length >= 1
        ? rawCandidate.length
        : null;

    const exposureSurface = String(ctx.surface || finding.type || "unknown").trim() || "unknown";
    const resolvedScriptOrigin = scriptOrigin
      ? String(scriptOrigin)
      : deriveScriptOrigin(finding.url, finding.pageUrl, exposureSurface);

    const environment = String(ctx.environment || "unknown").trim() || "unknown";
    const protocol = normalizeProtocol(ctx.protocol);

    const hasTestPrefix = context ? signals.includes("test-prefix") : null;
    const hasPlaceholderIndicator = context
      ? (signals.includes("placeholder-word") || signals.includes("example-key"))
      : null;
    const isPublicIdentifier = context
      ? (signals.includes("public-by-design") || secretType === "PUBLIC_IDENTIFIER")
      : null;
    const hasRepeatedPattern = context ? signals.includes("repeated-pattern") : null;

    // JWT tri-state semantics: N/A for non-JWT, unknown if unparseable or missing exp claim
    let jwtAlgorithm = "N/A";
    let jwtExpired = "N/A";
    let jwtHasSensitiveClaims = "N/A";

    const isJwt = secretType === "JWT" || Boolean(ctx.jwtMeta);
    if (isJwt) {
      const jm = ctx.jwtMeta;
      if (!jm || !jm.validStructure) {
        jwtAlgorithm = "unknown";
        jwtExpired = "unknown";
        jwtHasSensitiveClaims = "unknown";
      } else {
        jwtAlgorithm = jm.alg ? String(jm.alg).trim() : "unknown";
        jwtExpired = jm.hasExp ? (jm.expired ? "True" : "False") : "unknown";
        jwtHasSensitiveClaims = Array.isArray(jm.sensitiveClaims)
          ? (jm.sensitiveClaims.length > 0 ? "True" : "False")
          : "unknown";
      }
    }

    const detectionConfidence = normalizeConfidence(finding.confidence);
    const entropyCategory = categorizeEntropy(numericEntropy);
    const inComment = typeof ctx.inComment === "boolean" ? ctx.inComment : null;
    const isMinified = typeof ctx.isMinified === "boolean" ? ctx.isMinified : null;

    const occ =
      typeof occurrenceCount === "number" && Number.isFinite(occurrenceCount) && occurrenceCount >= 1
        ? Math.floor(occurrenceCount)
        : 1;

    const dynInjected = typeof isDynamicallyInjected === "boolean" ? isDynamicallyInjected : null;

    const features = {
      pattern_name: patternName,
      secret_type: secretType,
      provider,
      detection_method: method,
      entropy: numericEntropy,
      secret_length: secretLength,
      exposure_surface: exposureSurface,
      script_origin: resolvedScriptOrigin,
      is_dynamically_injected: dynInjected,
      environment,
      protocol,
      has_test_prefix: hasTestPrefix,
      has_placeholder_indicator: hasPlaceholderIndicator,
      is_public_identifier: isPublicIdentifier,
      has_repeated_pattern: hasRepeatedPattern,
      jwt_algorithm: jwtAlgorithm,
      jwt_expired: jwtExpired,
      jwt_has_sensitive_claims: jwtHasSensitiveClaims,
      detection_confidence: detectionConfidence,
      entropy_category: entropyCategory,
      in_comment: inComment,
      is_minified: isMinified,
      occurrence_count: occ,
    };

    return {
      featureSchemaVersion: FEATURE_SCHEMA_VERSION,
      features,
    };
  }

  /**
   * Validate a feature envelope against schema v1 without mutating input.
   * @param {object} envelope
   * @returns {{ valid: boolean, errors: string[], normalized: object|null }}
   */
  function validateFeaturesEnvelope(envelope) {
    const errors = [];
    if (!envelope || typeof envelope !== "object") {
      return { valid: false, errors: ["Missing feature envelope."], normalized: null };
    }
    if (envelope.featureSchemaVersion !== FEATURE_SCHEMA_VERSION) {
      errors.push(`Unsupported featureSchemaVersion: ${envelope.featureSchemaVersion}`);
    }
    const raw = envelope.features;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      errors.push("Missing features object.");
      return { valid: false, errors, normalized: null };
    }

    const keys = Object.keys(raw);
    for (const k of FEATURE_COLUMNS) {
      if (!(k in raw)) {
        errors.push(`Missing feature key: ${k}`);
      }
    }
    for (const k of keys) {
      if (!FEATURE_COLUMNS.includes(k)) {
        errors.push(`Unexpected extra/disallowed feature key: ${k}`);
      }
    }

    const normalized = {};
    for (const k of FEATURE_COLUMNS) {
      const v = raw[k];
      if (NUMERIC_COLUMNS.has(k)) {
        if (v === null) {
          if (k === "occurrence_count") {
            errors.push("occurrence_count must be >= 1");
          }
          normalized[k] = null;
        } else if (typeof v !== "number" || !Number.isFinite(v)) {
          errors.push(`${k} must be finite number or null`);
        } else {
          if (k === "entropy" && (v < 0 || v > 8)) {
            errors.push("entropy outside [0, 8]");
          }
          if ((k === "secret_length" || k === "occurrence_count") && v < 1) {
            errors.push(`${k} must be >= 1`);
          }
          normalized[k] = v;
        }
      } else if (BOOLEAN_COLUMNS.has(k)) {
        if (v !== null && typeof v !== "boolean") {
          errors.push(`${k} must be boolean or null`);
        }
        normalized[k] = v;
      } else if (JWT_TRI_STATE_COLUMNS.has(k)) {
        const s = typeof v === "boolean" ? (v ? "True" : "False") : String(v == null ? "" : v);
        if (!["True", "False", "N/A", "unknown"].includes(s)) {
          errors.push(`${k} invalid tri-state value: ${v}`);
        }
        normalized[k] = s;
      } else {
        if (v === null || v === undefined || String(v).trim() === "") {
          errors.push(`${k} must be a non-empty string`);
        }
        normalized[k] = v == null ? "" : String(v);
      }
    }

    return {
      valid: errors.length === 0,
      errors,
      normalized: errors.length === 0 ? normalized : null,
    };
  }

  /**
   * Allowlist-only serializer for exporting ML training/inference records safely.
   * Never includes raw secrets, URLs with query strings, cookies, headers, or snippets.
   * Keeps heuristic_risk_label strictly separate from reviewed_risk_label.
   * @param {object} finding
   * @returns {object|null}
   */
  function serializeForMlExport(finding) {
    if (!finding || !finding.mlFeatures) return null;
    const validation = validateFeaturesEnvelope({
      featureSchemaVersion: finding.featureSchemaVersion,
      features: finding.mlFeatures,
    });
    if (!validation.valid) return null;

    const allowlistedFeatures = {};
    for (const col of FEATURE_COLUMNS) {
      allowlistedFeatures[col] = validation.normalized[col];
    }

    const heuristicSource = finding.heuristicRiskLevel || finding.riskLevel || finding.severity;
    const heuristicLabel = toRiskLabel(heuristicSource);

    let reviewedLabel = null;
    if (finding.reviewedRiskLabel && VALID_RISK_LABELS.includes(finding.reviewedRiskLabel)) {
      reviewedLabel = finding.reviewedRiskLabel;
    }

    let safePrediction = null;
    if (finding.mlPrediction && typeof finding.mlPrediction === "object") {
      safePrediction = {
        status: finding.mlPrediction.status || "unavailable",
        mode: finding.mlPrediction.mode || "shadow",
        modelVersion: finding.mlPrediction.modelVersion || null,
        featureSchemaVersion: finding.mlPrediction.featureSchemaVersion || null,
        predictedRiskLabel: finding.mlPrediction.predictedRiskLabel || null,
        probabilities: finding.mlPrediction.probabilities || null,
      };
    }

    return {
      id: finding.id || null,
      domain: finding.domain || null,
      featureSchemaVersion: finding.featureSchemaVersion,
      schema_version: PYTHON_SCHEMA_VERSION,
      mlFeatures: allowlistedFeatures,
      heuristic_risk_label: heuristicLabel,
      reviewed_risk_label: reviewedLabel,
      triage_status: finding.status || "open",
      mlPrediction: safePrediction,
    };
  }

  const api = {
    FEATURE_SCHEMA_VERSION,
    PYTHON_SCHEMA_VERSION,
    FEATURE_COLUMNS,
    VALID_RISK_LABELS,
    mapSecretType,
    categorizeEntropy,
    deriveScriptOrigin,
    toRiskLabel,
    buildFeatures,
    validateFeaturesEnvelope,
    serializeForMlExport,
  };

  root.KeyFinderMLFeatures = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
