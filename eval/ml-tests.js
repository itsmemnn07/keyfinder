(function (root) {
  "use strict";

  async function runMlTests(deps) {
    const Utils = deps.Utils;
    const Context = deps.Context;
    const Risk = deps.Risk;
    const MLFeatures = deps.MLFeatures;
    const MLInference = deps.MLInference;
    const Background = deps.Background;

    const results = [];
    function assert(condition, name, detail = "") {
      results.push({ ok: Boolean(condition), name, detail: condition ? "" : String(detail) });
    }

    // --- 1. Feature extraction tests ---
    assert(MLFeatures.FEATURE_COLUMNS.length === 23, "FEATURE_COLUMNS has exactly 23 features");

    const buildFromSample = ({
      patternName,
      provider,
      severity = "high",
      confidence = "high",
      type = "inline-script",
      pageUrl = "https://app.acme.io/dashboard",
      url = "https://app.acme.io/dashboard",
      matchText,
      originalMatch,
      detectionMethod = "regex",
      isDynamicallyInjected = false,
      contextMeta = {},
    }) => {
      const candidate = originalMatch != null ? originalMatch : matchText;
      const entropy = Utils.shannonEntropy(candidate);
      const ctx = Context.analyzeContext({
        match: candidate,
        url,
        pageUrl,
        type,
        patternName,
        provider,
        ...contextMeta,
      });
      const evaluated = Risk.evaluateFinding(
        {
          match: String(matchText).slice(0, 200),
          url,
          pageUrl,
          domain: "app.acme.io",
          type,
          patternName,
          severity,
          confidence,
          provider,
        },
        ctx,
        entropy
      );
      const env = MLFeatures.buildFeatures({
        finding: evaluated,
        context: ctx,
        entropy,
        originalMatch: candidate,
        detectionMethod,
        isDynamicallyInjected,
        occurrenceCount: 1,
      });
      return { evaluated, env, ctx };
    };

    // Regex findings (including AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, API_KEY, ACCESS_TOKEN, PRIVATE_KEY)
    const awsId = buildFromSample({
      patternName: "AWS Access Key ID",
      provider: "AWS",
      severity: "critical",
      matchText: "AKIA1234567890ABCDEF",
    });
    assert(awsId.env.featureSchemaVersion === 1, "featureSchemaVersion is 1");
    assert(awsId.env.features.secret_type === "AWS_ACCESS_KEY_ID", "AWS Access Key ID maps to AWS_ACCESS_KEY_ID");
    assert(awsId.env.features.detection_method === "regex", "Regex detection_method tagged");
    assert(awsId.env.features.script_origin === "same-page", "Inline script origin is same-page");
    assert(awsId.env.features.jwt_algorithm === "N/A" && awsId.env.features.jwt_expired === "N/A" && awsId.env.features.jwt_has_sensitive_claims === "N/A", "Non-JWT has N/A for all 3 JWT fields");

    const awsSec = buildFromSample({
      patternName: "AWS Secret Access Key",
      provider: "AWS",
      severity: "critical",
      matchText: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    });
    assert(awsSec.env.features.secret_type === "AWS_SECRET_ACCESS_KEY", "AWS Secret Access Key maps to AWS_SECRET_ACCESS_KEY");

    const rsa = buildFromSample({
      patternName: "RSA Private Key",
      provider: "Crypto",
      severity: "critical",
      matchText: "-----BEGIN RSA PRIVATE KEY-----",
    });
    assert(rsa.env.features.secret_type === "PRIVATE_KEY", "RSA Private Key maps to PRIVATE_KEY");

    // Keyword finding
    const kw = buildFromSample({
      patternName: "Keyword: api_key",
      provider: "Keyword Match",
      severity: "medium",
      confidence: "high",
      matchText: "9f8e7d6c5b4a3210fedcba9876543210",
      detectionMethod: "keyword",
    });
    assert(kw.env.features.detection_method === "keyword", "Keyword detection_method tagged");
    assert(kw.env.features.secret_type === "GENERIC_SECRET", "Keyword finding maps to GENERIC_SECRET");

    // DOM finding + dynamic mutation
    const dom = buildFromSample({
      patternName: "Hidden Form Field",
      provider: "DOM Scan",
      type: "hidden-input",
      matchText: "api_key=abcdef1234567890",
      originalMatch: "abcdef1234567890",
      detectionMethod: "DOM",
      isDynamicallyInjected: true,
    });
    assert(dom.env.features.detection_method === "DOM", "DOM detection_method tagged");
    assert(dom.env.features.is_dynamically_injected === true, "MutationObserver finding sets is_dynamically_injected=true");
    assert(dom.env.features.secret_length === 16, "Original secret length measured without field prefix");

    // Storage finding with decorated display string + long secret
    const longStorageSecret = "tok_" + "x".repeat(260);
    const stor = buildFromSample({
      patternName: "localStorage Secret",
      provider: "Storage Scan",
      type: "web-storage",
      matchText: `localStorage.auth=${longStorageSecret.slice(0, 120)}`,
      originalMatch: longStorageSecret,
      detectionMethod: "storage",
    });
    assert(stor.env.features.detection_method === "storage", "Storage detection_method tagged");
    assert(stor.env.features.secret_length === 264, "Original secret length preserved past 120/200 truncation and prefixing");

    // URL finding + external same-origin vs cross-origin unknown
    const urlSameOrigin = buildFromSample({
      patternName: "High-Entropy URL Parameter",
      provider: "URL Scan",
      type: "url-param",
      url: "https://app.acme.io/assets/app.js?token=aB3kL9pQ2xZ8mN4v",
      matchText: "token=aB3kL9pQ2xZ8mN4v",
      originalMatch: "aB3kL9pQ2xZ8mN4v",
      detectionMethod: "URL",
    });
    assert(urlSameOrigin.env.features.detection_method === "URL", "URL detection_method tagged");
    assert(urlSameOrigin.env.features.script_origin === "same-origin-external", "Different path on same origin is same-origin-external");

    const urlUnknown = buildFromSample({
      patternName: "SendGrid API Key",
      provider: "SendGrid",
      type: "fetch-response",
      url: "https://api.thirdparty.example/v1/config",
      matchText: "SG.AbCdEfGhIjKlMnOpQrStUv.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789012345678",
      detectionMethod: "regex",
    });
    assert(urlUnknown.env.features.script_origin === "unknown", "Cross-origin or unconfirmed origin maps conservatively to unknown");

    // Runtime window-global finding
    const winGlobal = buildFromSample({
      patternName: "Exposed Global Variable",
      provider: "JS Global Scan",
      type: "window-global",
      matchText: "window.API_KEY=secret_value_12345678",
      originalMatch: "secret_value_12345678",
      detectionMethod: "runtime",
    });
    assert(winGlobal.env.features.detection_method === "runtime", "Runtime detection_method tagged");
    assert(winGlobal.env.features.exposure_surface === "window-global", "window-global surface preserved");

    // Valid JWT with exp and sensitive claims
    const b64url = (obj) => {
      const json = JSON.stringify(obj);
      const b64 = typeof btoa === "function" ? btoa(json) : Buffer.from(json, "utf8").toString("base64");
      return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };
    const futureExp = Math.floor(Date.now() / 1000) + 3600;
    const validJwt = `${b64url({ alg: "RS256", typ: "JWT" })}.${b64url({ sub: "1", role: "admin", exp: futureExp })}.sig_part_12345678`;
    const jwtRes = buildFromSample({
      patternName: "JSON Web Token",
      provider: "JWT",
      type: "web-storage",
      matchText: validJwt,
    });
    assert(jwtRes.env.features.secret_type === "JWT", "JWT maps to secret_type=JWT");
    assert(jwtRes.env.features.jwt_algorithm === "RS256", "Valid JWT extracts alg");
    assert(jwtRes.env.features.jwt_expired === "False", "Unexpired JWT sets jwt_expired='False'");
    assert(jwtRes.env.features.jwt_has_sensitive_claims === "True", "JWT with role claim sets jwt_has_sensitive_claims='True'");

    // Unparseable JWT -> unknown (not False)
    const badJwtRes = buildFromSample({
      patternName: "JSON Web Token",
      provider: "JWT",
      type: "inline-script",
      matchText: "eyJhbGciOiJIUzI1NiJ9.not_valid_json_payload.sig1234567890",
    });
    assert(
      badJwtRes.env.features.jwt_algorithm === "unknown" &&
      badJwtRes.env.features.jwt_expired === "unknown" &&
      badJwtRes.env.features.jwt_has_sensitive_claims === "unknown",
      "Invalid JWT maps all 3 JWT fields to 'unknown' (not False)"
    );

    // Valid JWT missing exp claim -> jwt_expired='unknown'
    const noExpJwt = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ sub: "1" })}.sig_part_12345678`;
    const noExpRes = buildFromSample({
      patternName: "JSON Web Token",
      provider: "JWT",
      type: "cookie",
      matchText: noExpJwt,
    });
    assert(noExpRes.env.features.jwt_expired === "unknown", "JWT without exp claim sets jwt_expired='unknown'");
    assert(noExpRes.env.features.jwt_has_sensitive_claims === "False", "JWT without sensitive claims sets 'False'");

    // Placeholder, public, comment, minified flags
    const testStripe = buildFromSample({
      patternName: "Stripe Secret Key",
      provider: "Stripe",
      severity: "critical",
      matchText: "sk_test_51MockKeyForTesting123456",
      contextMeta: { inComment: true, isMinified: true },
    });
    assert(testStripe.env.features.has_test_prefix === true, "Stripe sk_test_ sets has_test_prefix=true");
    assert(testStripe.env.features.has_placeholder_indicator === true, "Mock in value sets has_placeholder_indicator=true");
    assert(testStripe.env.features.in_comment === true && testStripe.env.features.is_minified === true, "Comment and minified flags propagate");

    const sentry = buildFromSample({
      patternName: "Sentry DSN",
      provider: "Sentry",
      severity: "low",
      matchText: "https://0123456789abcdef0123456789abcdef@o123.sentry.io/456",
    });
    assert(sentry.env.features.is_public_identifier === true && sentry.env.features.secret_type === "PUBLIC_IDENTIFIER", "Sentry DSN flagged as PUBLIC_IDENTIFIER");

    // Missing source URL & invalid page URL -> unknown
    const missingUrl = MLFeatures.buildFeatures({
      finding: { patternName: "Generic Secret", provider: "Generic", type: "inline-script", confidence: "low" },
      context: { environment: "production", protocol: "", placeholderSignals: [], inComment: false, isMinified: false },
      entropy: 3.0,
      originalMatch: "1234567890abcdef",
      detectionMethod: "regex",
      isDynamicallyInjected: false,
    });
    assert(missingUrl.features.protocol === "unknown", "Empty protocol normalized to unknown");
    assert(missingUrl.features.script_origin === "unknown", "Missing pageUrl/url gives script_origin=unknown");

    // Entropy bins at boundaries
    assert(MLFeatures.categorizeEntropy(2.999) === "low", "Entropy < 3 is low");
    assert(MLFeatures.categorizeEntropy(3) === "medium", "Entropy === 3 is medium");
    assert(MLFeatures.categorizeEntropy(3.999) === "medium", "Entropy < 4 is medium");
    assert(MLFeatures.categorizeEntropy(4) === "high", "Entropy === 4 is high");
    assert(MLFeatures.categorizeEntropy(null) === "unknown", "Missing entropy is unknown");

    // Export privacy: no raw secret, no snippet, no label_reason
    const exported = MLFeatures.serializeForMlExport({
      id: "id-1",
      domain: "app.acme.io",
      match: "AKIA1234567890ABCDEF",
      url: "https://app.acme.io/?token=SUPERSECRET",
      context: { snippet: "const k = 'AKIA1234567890ABCDEF'" },
      heuristicRiskLevel: "critical",
      status: "open",
      featureSchemaVersion: awsId.env.featureSchemaVersion,
      mlFeatures: awsId.env.features,
    });
    const exportStr = JSON.stringify(exported);
    assert(Object.keys(exported.mlFeatures).length === 23, "Exported mlFeatures has exactly 23 fields");
    assert(!exportStr.includes("AKIA1234567890ABCDEF"), "Export contains no raw secret value");
    assert(!exportStr.includes("SUPERSECRET"), "Export contains no URL query token");
    assert(!exportStr.includes("snippet"), "Export contains no context snippet");
    assert(exported.heuristic_risk_label === "Critical" && exported.reviewed_risk_label === null, "Heuristic label kept distinct from reviewed_risk_label");

    // --- 2. Background & persistence tests ---
    if (Background) {
      const store = {};
      root.chrome = {
        storage: {
          local: {
            get: async (key) => (key ? { [key]: store[key] } : { ...store }),
            set: async (patch) => Object.assign(store, patch),
          },
        },
        action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
      };

      const sampleFinding = {
        ...awsId.evaluated,
        match: "AKIA1234567890ABCDEF",
        url: "https://app.acme.io/dashboard",
        pageUrl: "https://app.acme.io/dashboard",
        domain: "app.acme.io",
        timestamp: 1000,
        featureSchemaVersion: awsId.env.featureSchemaVersion,
        mlFeatures: awsId.env.features,
      };

      await Background.saveFinding(sampleFinding);
      let stored = await Background.getFindings();
      assert(stored.length === 1 && stored[0].occurrenceCount === 1 && stored[0].mlFeatures.occurrence_count === 1, "First observation count is 1 in finding and mlFeatures");

      await Background.saveFinding({ ...sampleFinding, timestamp: 2000 });
      stored = await Background.getFindings();
      assert(stored.length === 1 && stored[0].occurrenceCount === 2 && stored[0].mlFeatures.occurrence_count === 2, "Duplicate observation increments occurrenceCount and mlFeatures.occurrence_count in sync");

      // Legacy schema-v2 finding without mlFeatures
      const legacy = Utils.normalizeFinding({
        url: "https://legacy.test/a.js",
        pageUrl: "https://legacy.test/",
        match: "legacy_secret_value_1234",
        type: "inline-script",
        patternName: "Generic Secret",
        severity: "high",
        provider: "Generic",
        timestamp: 500,
      });
      assert(!("mlFeatures" in legacy), "Legacy v2 finding loads without inventing mlFeatures");

      // Invalid ML feature object preserves finding
      await Background.saveFinding({
        url: "https://bad.test/a.js",
        pageUrl: "https://bad.test/",
        match: "bad_feat_secret_12345",
        type: "inline-script",
        patternName: "Generic Secret",
        severity: "high",
        provider: "Generic",
        timestamp: 600,
        featureSchemaVersion: 99,
        mlFeatures: { bogus: 1 },
      });
      stored = await Background.getFindings();
      const badStored = stored.find((f) => f.domain === "bad.test");
      assert(Boolean(badStored) && Boolean(badStored.featureValidationError) && !badStored.mlFeatures, "Invalid ML features do not drop finding and record validation error");

      // Settings gate: cannot enable ml_primary without endpoint
      const s1 = await Background.updateSettings({ mlMode: "ml_primary", mlEndpointUrl: "" });
      assert(s1.mlMode === "shadow", "ml_primary cannot be enabled without configured endpoint");
    }

    // --- 3. Inference validation, modes & fallback tests ---
    const validFeatures = awsId.env.features;

    const validPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      mockPredictor: () => ({
        status: "success",
        modelVersion: "0.1.0-prototype",
        featureSchemaVersion: 1,
        predictedRiskLabel: "Critical",
        probabilities: { Critical: 0.9, High: 0.08, Medium: 0.02, Low: 0, Info: 0 },
      }),
    });
    assert(validPred.status === "success" && validPred.predictedRiskLabel === "Critical", "Valid mock prediction succeeds");

    const unavailPred = await MLInference.predict(validFeatures, { mode: "shadow" });
    assert(unavailPred.status === "unavailable" && unavailPred.errorCode === "no_model_configured", "Missing endpoint/model returns unavailable cleanly");

    const timeoutPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      timeoutMs: 25,
      mockPredictor: () => new Promise((resolve) => setTimeout(resolve, 200)),
    });
    assert(timeoutPred.status === "error" && timeoutPred.errorCode === "timeout", "Inference timeout returns error without throwing");

    const badLabelPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      mockPredictor: () => ({
        status: "success",
        modelVersion: "0.1.0",
        featureSchemaVersion: 1,
        predictedRiskLabel: "Severe",
        probabilities: { Critical: 1, High: 0, Medium: 0, Low: 0, Info: 0 },
      }),
    });
    assert(badLabelPred.status === "error" && badLabelPred.errorCode === "invalid_label", "Invalid label rejected");

    const nanProbPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      mockPredictor: () => ({
        status: "success",
        modelVersion: "0.1.0",
        featureSchemaVersion: 1,
        predictedRiskLabel: "High",
        probabilities: { Critical: NaN, High: 1, Medium: 0, Low: 0, Info: 0 },
      }),
    });
    assert(nanProbPred.status === "error" && nanProbPred.errorCode === "invalid_probability_value", "NaN/out-of-range probability rejected");

    const sumProbPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      mockPredictor: () => ({
        status: "success",
        modelVersion: "0.1.0",
        featureSchemaVersion: 1,
        predictedRiskLabel: "High",
        probabilities: { Critical: 0.1, High: 0.2, Medium: 0.1, Low: 0, Info: 0 },
      }),
    });
    assert(sumProbPred.status === "error" && sumProbPred.errorCode === "probability_sum_out_of_range", "Probability sum outside tolerance rejected");

    const mismatchPred = await MLInference.predict(validFeatures, {
      mode: "shadow",
      mockPredictor: () => ({
        status: "success",
        modelVersion: "0.1.0",
        featureSchemaVersion: 2,
        predictedRiskLabel: "High",
        probabilities: { Critical: 0.1, High: 0.8, Medium: 0.1, Low: 0, Info: 0 },
      }),
    });
    assert(mismatchPred.status === "error" && mismatchPred.errorCode === "schema_mismatch", "Schema version mismatch rejected");

    // Shadow mode vs ml_primary vs fallback
    const baseFinding = {
      severity: "medium",
      riskLevel: "medium",
      riskScore: 45,
      featureSchemaVersion: 1,
      mlFeatures: validFeatures,
    };

    const shadowApplied = MLInference.applyPrediction(baseFinding, {
      ...validPred,
      predictedRiskLabel: "Critical",
    }, "shadow");
    assert(shadowApplied.severity === "medium" && shadowApplied.riskLevel === "medium" && shadowApplied.mlPrediction.predictedRiskLabel === "Critical", "Shadow mode preserves heuristic display risk while recording ML prediction");

    const primaryApplied = MLInference.applyPrediction(baseFinding, {
      ...validPred,
      predictedRiskLabel: "Critical",
    }, "ml_primary");
    assert(primaryApplied.severity === "critical" && primaryApplied.heuristicRiskLevel === "medium" && primaryApplied.riskSource === "ml_primary", "ml_primary updates displayed severity while keeping heuristicRiskLevel");

    const fallbackApplied = MLInference.applyPrediction(baseFinding, timeoutPred, "ml_primary");
    assert(fallbackApplied.severity === "medium" && fallbackApplied.riskLevel === "medium" && fallbackApplied.riskSource === "heuristic", "Failed ML prediction in ml_primary falls back to heuristic");

    return results;
  }

  root.KeyFinderMlTests = { runMlTests };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { runMlTests };
    if (require.main === module) {
      const Utils = require("../js/utils.js");
      const Context = require("../js/context.js");
      const Risk = require("../js/risk.js");
      const MLFeatures = require("../js/ml-features.js");
      const MLInference = require("../js/ml-inference.js");
      global.KeyFinderUtils = Utils;
      global.KeyFinderMLFeatures = MLFeatures;
      global.KeyFinderMLInference = MLInference;
      const Background = require("../js/background.js");
      runMlTests({ Utils, Context, Risk, MLFeatures, MLInference, Background }).then((res) => {
        const failed = res.filter((r) => !r.ok);
        for (const r of res) {
          console.log(`${r.ok ? "PASS" : "FAIL"}: ${r.name}${r.detail ? " -> " + r.detail : ""}`);
        }
        console.log(`\nSummary: ${res.length - failed.length} passed, ${failed.length} failed`);
        process.exit(failed.length > 0 ? 1 : 0);
      });
    }
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
