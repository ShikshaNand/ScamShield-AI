/* ==========================================================================
   ScamShield AI v2.0 — Frontend Application Controller
   Pure vanilla ES6 JS; strictly escapes all dynamic content, never renders
   scanned URLs or UPI IDs as clickable links, and stores LLM keys only in
   sessionStorage.
   ========================================================================== */

(function () {
  "use strict";

  const THEME_STORAGE_KEY = "scamshield_theme";
  const HISTORY_STORAGE_KEY = "scamshield_scan_history";
  const LLM_SESSION_KEY = "scamshield_llm_config";
  const MAX_HISTORY_ITEMS = 20;

  const CHANNEL_PLACEHOLDERS = {
    auto: "Paste any SMS, WhatsApp message/export, raw RFC-822 email headers & body, fake job/giveaway offer, or website URL...",
    sms: "Paste SMS text here (e.g. electricity disconnection alert, bank KYC block, parcel delivery fee, or TRAI DLT alert)...",
    whatsapp: "Paste a WhatsApp message or multi-line exported chat ([DD/MM/YY, HH:MM] Sender: message)...",
    url: "Paste a suspicious link or website domain (e.g., https://paypa1-verify.top/login) — analyzed inertly without visiting...",
    email: "Paste full email body and optional raw RFC-822 headers (From, Reply-To, Authentication-Results: spf=fail; dmarc=fail)...",
    offer: "Paste suspicious lottery win, crypto airdrop, YouTube/review prepaid task offer, or grant prize notice...",
    social: "Paste suspicious Digital Arrest video call script, tech-support AnyDesk/OTP vishing, or impersonation chat..."
  };

  const CHANNEL_HELPERS = {
    sms: "Tip: Real banks/services use DLT headers like AX-HDFCBK-S, never 10-digit mobile numbers.",
    whatsapp: "Paste a message or multi-line exported WhatsApp chat. Never enter a UPI PIN to receive money or install .apk files.",
    url: "Links are inspected purely as inert text for homoglyphs, subdomains, risky TLDs, and brand impersonation.",
    email: "Include raw RFC-822 headers (From, Reply-To, Authentication-Results) or fill the metadata fields below."
  };

  const CHANNEL_LABELS = {
    auto: "Auto-Detect",
    sms: "SMS / Text",
    whatsapp: "WhatsApp",
    message: "Messaging",
    url: "Website / URL",
    email: "Email",
    offer: "Fake Offer",
    social: "Call / Social"
  };

  const SENDER_TYPE_LABELS = {
    dlt_header: "TRAI DLT Header",
    shortcode: "Shortcode",
    personal_mobile: "Personal Mobile Number",
    international_number: "International Number",
    alphanumeric: "Alphanumeric Sender",
    unknown: "Unspecified"
  };

  const CATEGORY_FRIENDLY_LABELS = {
    phishing_message: "Phishing Message",
    fraudulent_website: "Fraudulent Website / URL",
    fake_offer: "Fake Offer / Giveaway Scam",
    suspicious_email: "Suspicious / Spoofed Email",
    social_engineering: "Social-Engineering Attempt",
    legitimate: "Legitimate / Benign Content"
  };

  const TACTIC_METADATA = {
    urgency_pressure: {
      label: "Urgency & Pressure",
      desc: "Artificial deadlines like 'within 2 hours' or 'tonight 9:30 PM' to stop careful verification."
    },
    authority_impersonation: {
      label: "Authority Impersonation",
      desc: "Posing as banks, Police, CBI, Customs, TRAI, IRS, or company executives."
    },
    fear_coercion: {
      label: "Fear & Coercion",
      desc: "Threats of arrest, account freeze, power disconnection, or legal prosecution."
    },
    lure_greed: {
      label: "Lure & Greed",
      desc: "Unclaimed refunds, lotteries, crypto airdrops, or high-pay daily task promises."
    },
    secrecy_isolation: {
      label: "Secrecy & Isolation",
      desc: "Pressuring victims not to hang up, tell family, or verify via official callbacks."
    },
    credential_payment_harvest: {
      label: "Credential / Payment Harvest",
      desc: "Asking for OTPs, UPI PINs, passwords, gift cards, wire transfers, or .apk installs."
    }
  };

  const TIER_SHORT_LABELS = {
    safe: "SAFE",
    caution: "CAUTION",
    high_risk: "HIGH RISK",
    critical: "CRITICAL"
  };

  const RESULT_TAB_ORDER = ["summary", "forensics", "ai_psych", "recovery"];

  const state = {
    activeChannel: "auto",
    metadataExpanded: false,
    samples: [],
    activeSampleFilter: "all",
    selectedSampleId: null,
    currentResult: null,
    activeResultTab: "summary",
    showAllSections: false,
    activeFindingSeverity: "all",
    activeTriageTab: "viewed_only",
    checklistState: {},
    history: [],
    llmEnvConfigured: false,
    llmConfig: {
      provider: "none",
      api_key: "",
      model: "",
      base_url: ""
    },
    modelCardCache: null
  };

  const dom = {};

  function cacheDom() {
    dom.healthStatusPill = document.getElementById("healthStatusPill");
    dom.healthStatusText = document.getElementById("healthStatusText");
    dom.openGuideBtn = document.getElementById("openGuideBtn");
    dom.historyCountBadge = document.getElementById("historyCountBadge");
    dom.openHistoryBtn = document.getElementById("openHistoryBtn");
    dom.openModelCardBtn = document.getElementById("openModelCardBtn");
    dom.openSettingsBtn = document.getElementById("openSettingsBtn");
    dom.llmActiveDot = document.getElementById("llmActiveDot");
    dom.themeToggleBtn = document.getElementById("themeToggleBtn");
    dom.themeToggleIcon = document.getElementById("themeToggleIcon");
    dom.themeToggleLabel = document.getElementById("themeToggleLabel");

    dom.llmModeChip = document.getElementById("llmModeChip");
    dom.channelTabs = Array.from(document.querySelectorAll(".channel-tab"));
    dom.channelHelperBanner = document.getElementById("channelHelperBanner");
    dom.channelHelperText = document.getElementById("channelHelperText");
    dom.analyzeForm = document.getElementById("analyzeForm");
    dom.senderFieldGroup = document.getElementById("senderFieldGroup");
    dom.senderFieldLabel = document.getElementById("senderFieldLabel");
    dom.toggleMetadataBtn = document.getElementById("toggleMetadataBtn");
    dom.metadataFieldsGroup = document.getElementById("metadataFieldsGroup");
    dom.metadataFilledBadge = document.getElementById("metadataFilledBadge");
    dom.urlInput = document.getElementById("urlInput");
    dom.senderInput = document.getElementById("senderInput");
    dom.replyToInput = document.getElementById("replyToInput");
    dom.subjectInput = document.getElementById("subjectInput");
    dom.contentInput = document.getElementById("contentInput");
    dom.pasteContentBtn = document.getElementById("pasteContentBtn");
    dom.charCountLabel = document.getElementById("charCountLabel");
    dom.analyzeErrorAlert = document.getElementById("analyzeErrorAlert");
    dom.analyzeErrorMessage = document.getElementById("analyzeErrorMessage");
    dom.analyzeSubmitBtn = document.getElementById("analyzeSubmitBtn");
    dom.analyzeSpinner = document.getElementById("analyzeSpinner");
    dom.analyzeBtnText = document.getElementById("analyzeBtnText");
    dom.clearFormBtn = document.getElementById("clearFormBtn");

    dom.sampleCountChip = document.getElementById("sampleCountChip");
    dom.sampleFilterButtons = Array.from(document.querySelectorAll("[data-sample-filter]"));
    dom.sampleLibraryList = document.getElementById("sampleLibraryList");
    dom.sidebarHistoryList = document.getElementById("sidebarHistoryList");
    dom.clearHistorySidebarBtn = document.getElementById("clearHistorySidebarBtn");

    dom.welcomeHeroState = document.getElementById("welcomeHeroState");
    dom.resultsDashboard = document.getElementById("resultsDashboard");
    dom.verdictHeroBanner = document.getElementById("verdictHeroBanner");
    dom.riskGaugeMount = document.getElementById("riskGaugeMount");
    dom.verdictTierBadge = document.getElementById("verdictTierBadge");
    dom.confidencePill = document.getElementById("confidencePill");
    dom.detectedChannelPill = document.getElementById("detectedChannelPill");
    dom.primaryCategoryPill = document.getElementById("primaryCategoryPill");
    dom.latencyPill = document.getElementById("latencyPill");
    dom.verdictLabelHeading = document.getElementById("verdictLabelHeading");
    dom.executiveSummaryText = document.getElementById("executiveSummaryText");
    dom.analysisTimestamp = document.getElementById("analysisTimestamp");
    dom.toggleAllSectionsBtn = document.getElementById("toggleAllSectionsBtn");
    dom.copyReportBtn = document.getElementById("copyReportBtn");
    dom.copyReportBtnLabel = document.getElementById("copyReportBtnLabel");

    dom.llmAnalysisCard = document.getElementById("llmAnalysisCard");
    dom.llmProviderModelText = document.getElementById("llmProviderModelText");
    dom.llmSummaryText = document.getElementById("llmSummaryText");
    dom.llmNuanceList = document.getElementById("llmNuanceList");

    dom.resultsTabBar = document.getElementById("resultsTabBar");
    dom.resultsTabs = Array.from(document.querySelectorAll("[data-result-tab]"));
    dom.resultPanels = Array.from(document.querySelectorAll("[data-result-panel]"));

    // Tab 1: Summary & Guidance
    dom.doNotActionsList = document.getElementById("doNotActionsList");
    dom.safeNextStepsList = document.getElementById("safeNextStepsList");
    dom.whyRiskyList = document.getElementById("whyRiskyList");
    dom.protectiveSignalsCard = document.getElementById("protectiveSignalsCard");
    dom.protectiveSignalsList = document.getElementById("protectiveSignalsList");

    dom.xraySpanCountChip = document.getElementById("xraySpanCountChip");
    dom.xrayMessageFrameHeader = document.getElementById("xrayMessageFrameHeader");
    dom.xrayPlatformBadge = document.getElementById("xrayPlatformBadge");
    dom.xraySenderText = document.getElementById("xraySenderText");
    dom.xraySenderStatusBadge = document.getElementById("xraySenderStatusBadge");
    dom.xrayForwardedBadge = document.getElementById("xrayForwardedBadge");
    dom.xrayContentBox = document.getElementById("xrayContentBox");
    dom.evidenceInspectorBar = document.getElementById("evidenceInspectorBar");
    dom.inspectorBadge = document.getElementById("inspectorBadge");
    dom.inspectorLabel = document.getElementById("inspectorLabel");
    dom.inspectorReason = document.getElementById("inspectorReason");

    dom.knowledgeCardsSection = document.getElementById("knowledgeCardsSection");
    dom.knowledgeCardsGrid = document.getElementById("knowledgeCardsGrid");
    dom.openGuideFromCardsBtn = document.getElementById("openGuideFromCardsBtn");

    // Tab 2: Deep Forensics
    dom.messagingForensicsCard = document.getElementById("messagingForensicsCard");
    dom.messagingSummaryPill = document.getElementById("messagingSummaryPill");
    dom.messagingForensicsBody = document.getElementById("messagingForensicsBody");
    dom.urlRiskSummaryChip = document.getElementById("urlRiskSummaryChip");
    dom.emailRiskSummaryChip = document.getElementById("emailRiskSummaryChip");
    dom.urlAnatomyBody = document.getElementById("urlAnatomyBody");
    dom.emailAnatomyBody = document.getElementById("emailAnatomyBody");
    dom.findingsFilterButtons = Array.from(document.querySelectorAll("[data-finding-sev]"));
    dom.findingsCountChip = document.getElementById("findingsCountChip");
    dom.findingsGrid = document.getElementById("findingsGrid");

    // Tab 3: AI & Psychology
    dom.breakdownProtectiveChip = document.getElementById("breakdownProtectiveChip");
    dom.scoreBreakdownMount = document.getElementById("scoreBreakdownMount");
    dom.scoreBreakdownNote = document.getElementById("scoreBreakdownNote");
    dom.tacticsRadarMount = document.getElementById("tacticsRadarMount");
    dom.tacticsNumericGrid = document.getElementById("tacticsNumericGrid");
    dom.mlModelNameChip = document.getElementById("mlModelNameChip");
    dom.mlScamProbText = document.getElementById("mlScamProbText");
    dom.mlLegitProbText = document.getElementById("mlLegitProbText");
    dom.mlScamProbBar = document.getElementById("mlScamProbBar");
    dom.mlPredictedCatText = document.getElementById("mlPredictedCatText");
    dom.topRiskTokensList = document.getElementById("topRiskTokensList");
    dom.topSafeTokensList = document.getElementById("topSafeTokensList");
    dom.categoryProbsList = document.getElementById("categoryProbsList");

    // Tab 4: Recovery & Checklist
    dom.checklistProgressBadge = document.getElementById("checklistProgressBadge");
    dom.checklistProgressFill = document.getElementById("checklistProgressFill");
    dom.verificationChecklistContainer = document.getElementById("verificationChecklistContainer");
    dom.triageTabs = Array.from(document.querySelectorAll(".triage-tab"));
    dom.triagePanelBody = document.getElementById("triagePanelBody");
    dom.openHelplinesGuideBtn = document.getElementById("openHelplinesGuideBtn");

    // Modals
    dom.safetyGuideModal = document.getElementById("safetyGuideModal");
    dom.guideSearchInput = document.getElementById("guideSearchInput");
    dom.guideTabsContainer = document.getElementById("guideTabsContainer");
    dom.guideBodyContainer = document.getElementById("guideBodyContainer");

    dom.historyModal = document.getElementById("historyModal");
    dom.historyModalBody = document.getElementById("historyModalBody");
    dom.clearHistoryModalBtn = document.getElementById("clearHistoryModalBtn");

    dom.modelCardModal = document.getElementById("modelCardModal");
    dom.modelCardModalBody = document.getElementById("modelCardModalBody");

    dom.llmSettingsModal = document.getElementById("llmSettingsModal");
    dom.llmSettingsForm = document.getElementById("llmSettingsForm");
    dom.envKeyNotice = document.getElementById("envKeyNotice");
    dom.llmProviderSelect = document.getElementById("llmProviderSelect");
    dom.llmApiKeyInput = document.getElementById("llmApiKeyInput");
    dom.llmModelInput = document.getElementById("llmModelInput");
    dom.llmBaseUrlInput = document.getElementById("llmBaseUrlInput");
    dom.resetLlmSettingsBtn = document.getElementById("resetLlmSettingsBtn");
  }

  /**
   * Shared HTML escaping utility for strict XSS prevention.
   */
  function escapeHtml(value) {
    if (value === null || value === undefined) return "";
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function createEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) {
      el.textContent = String(text);
    }
    return el;
  }

  function normalizeRiskClass(level) {
    const val = String(level || "low").toLowerCase();
    if (
      val === "critical" ||
      val === "high_risk" ||
      val === "high" ||
      val === "caution" ||
      val === "medium" ||
      val === "safe" ||
      val === "low"
    ) {
      return val;
    }
    return "medium";
  }

  function formatMetricPercent(value) {
    const num = Number(value);
    if (!Number.isFinite(num)) return "--";
    if (num <= 1.0001) {
      return (num * 100).toFixed(1) + "%";
    }
    return num.toFixed(1) + "%";
  }

  function formatTimestamp(isoStr) {
    if (!isoStr) return "Just now";
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return String(isoStr);
    return dt.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  }

  /* ------------------------------------------------------------------------
     Theme Management
     ------------------------------------------------------------------------ */
  function applyTheme(theme) {
    const valid = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", valid);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, valid);
    } catch (e) {
      // Ignore storage quota issues
    }
    if (dom.themeToggleIcon && dom.themeToggleLabel) {
      if (valid === "dark") {
        dom.themeToggleIcon.textContent = "☀";
        dom.themeToggleLabel.textContent = "Light";
      } else {
        dom.themeToggleIcon.textContent = "☾";
        dom.themeToggleLabel.textContent = "Dark";
      }
    }
  }

  function initTheme() {
    let initial = "dark";
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") initial = saved;
    } catch (e) {
      // Ignore
    }
    applyTheme(initial);
  }

  /* ------------------------------------------------------------------------
     LLM Settings (sessionStorage only)
     ------------------------------------------------------------------------ */
  function loadLlmSettings() {
    try {
      const raw = sessionStorage.getItem(LLM_SESSION_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          state.llmConfig = {
            provider: String(parsed.provider || "none"),
            api_key: String(parsed.api_key || ""),
            model: String(parsed.model || ""),
            base_url: String(parsed.base_url || "")
          };
        }
      }
    } catch (e) {
      // Fallback to default offline config
    }
    syncLlmSettingsUi();
  }

  function saveLlmSettingsToSession() {
    try {
      sessionStorage.setItem(LLM_SESSION_KEY, JSON.stringify(state.llmConfig));
    } catch (e) {
      // Ignore sessionStorage restrictions
    }
    syncLlmSettingsUi();
  }

  function syncLlmSettingsUi() {
    const provider = state.llmConfig.provider || "none";
    const labels = {
      none: "Offline Hybrid",
      auto: "Auto (Env LLM)",
      gemini: "Live: Gemini",
      openai: "Live: OpenAI",
      ollama: "Live: Ollama"
    };
    dom.llmModeChip.textContent = labels[provider] || "Offline Hybrid";
    if (provider !== "none") {
      dom.llmModeChip.className = "chip chip-accent";
      dom.llmActiveDot.classList.remove("hidden");
    } else {
      dom.llmModeChip.className = "chip chip-muted";
      dom.llmActiveDot.classList.add("hidden");
    }

    dom.llmProviderSelect.value = provider;
    dom.llmApiKeyInput.value = state.llmConfig.api_key || "";
    dom.llmModelInput.value = state.llmConfig.model || "";
    dom.llmBaseUrlInput.value = state.llmConfig.base_url || "";
  }

  function buildRequestLlmConfig() {
    const cfg = { provider: state.llmConfig.provider || "none" };
    if (state.llmConfig.api_key && state.llmConfig.api_key.trim()) {
      cfg.api_key = state.llmConfig.api_key.trim();
    }
    if (state.llmConfig.model && state.llmConfig.model.trim()) {
      cfg.model = state.llmConfig.model.trim();
    }
    if (state.llmConfig.base_url && state.llmConfig.base_url.trim()) {
      cfg.base_url = state.llmConfig.base_url.trim();
    }
    return cfg;
  }

  /* ------------------------------------------------------------------------
     Scan History (localStorage)
     ------------------------------------------------------------------------ */
  function loadHistory() {
    try {
      const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          state.history = parsed.slice(0, MAX_HISTORY_ITEMS);
        }
      }
    } catch (e) {
      state.history = [];
    }
    renderHistoryLists();
  }

  function persistHistory() {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(state.history.slice(0, MAX_HISTORY_ITEMS)));
    } catch (e) {
      // Ignore storage quota issues
    }
    renderHistoryLists();
  }

  function addHistoryEntry(requestPayload, result) {
    const previewSource =
      requestPayload.content ||
      requestPayload.url ||
      requestPayload.subject ||
      result.analyzed_content ||
      "Scan";
    const cleanPreview = String(previewSource).replace(/\s+/g, " ").trim().slice(0, 72);

    const safePayload = {
      content: requestPayload.content || "",
      content_type: requestPayload.content_type || "auto",
      sender: requestPayload.sender || "",
      reply_to: requestPayload.reply_to || "",
      subject: requestPayload.subject || "",
      url: requestPayload.url || ""
    };

    const entry = {
      id: "scan_" + Date.now() + "_" + Math.random().toString(36).slice(2, 7),
      preview: cleanPreview || "Untitled scan",
      risk_score: Number(result.risk_score || 0),
      verdict_tier: result.verdict_tier || "safe",
      verdict_label: result.verdict_label || "",
      primary_category_label: result.primary_category_label || "",
      timestamp: result.timestamp || new Date().toISOString(),
      requestPayload: safePayload,
      result: result
    };

    state.history = [entry].concat(state.history).slice(0, MAX_HISTORY_ITEMS);
    persistHistory();
  }

  function clearAllHistory() {
    state.history = [];
    persistHistory();
  }

  function restoreFromHistoryEntry(entry) {
    if (!entry) return;
    const req = entry.requestPayload || {};
    setActiveChannel(req.content_type || "auto");
    dom.senderInput.value = req.sender || "";
    dom.replyToInput.value = req.reply_to || "";
    dom.subjectInput.value = req.subject || "";
    dom.urlInput.value = req.url || "";
    dom.contentInput.value = req.content || "";
    updateCharCounter();
    syncMetadataVisibility(Boolean(req.reply_to || req.subject || req.url));
    clearAnalyzeError();
    state.selectedSampleId = null;
    highlightSelectedSample();

    if (entry.result) {
      renderResultsDashboard(entry.result);
    }
    closeModal("historyModal");
  }

  function renderHistoryLists() {
    dom.historyCountBadge.textContent = String(state.history.length);
    if (state.history.length > 0) {
      dom.clearHistorySidebarBtn.classList.remove("hidden");
    } else {
      dom.clearHistorySidebarBtn.classList.add("hidden");
    }

    dom.sidebarHistoryList.replaceChildren();
    if (state.history.length === 0) {
      dom.sidebarHistoryList.appendChild(
        createEl("p", "empty-muted", "No scans yet. Completed analyses appear here for 1-click reload.")
      );
    } else {
      state.history.slice(0, 5).forEach(function (entry) {
        const btn = createEl("button", "history-item-btn");
        btn.type = "button";
        const preview = createEl("span", "history-preview", entry.preview);
        const pill = createEl(
          "span",
          "risk-pill risk-pill--" + normalizeRiskClass(entry.verdict_tier),
          String(entry.risk_score) + "/100"
        );
        btn.appendChild(preview);
        btn.appendChild(pill);
        btn.addEventListener("click", function () {
          restoreFromHistoryEntry(entry);
        });
        dom.sidebarHistoryList.appendChild(btn);
      });
    }

    dom.historyModalBody.replaceChildren();
    if (state.history.length === 0) {
      dom.historyModalBody.appendChild(
        createEl("p", "empty-muted", "Your scan history is empty. Run an analysis or pick a sample scenario to get started.")
      );
    } else {
      state.history.forEach(function (entry) {
        const btn = createEl("button", "sample-chip");
        btn.type = "button";

        const main = createEl("div", "sample-chip-main");
        main.appendChild(createEl("span", "sample-chip-title", entry.preview));
        main.appendChild(
          createEl(
            "span",
            "sample-chip-meta",
            (entry.primary_category_label || "Scan") + " · " + formatTimestamp(entry.timestamp)
          )
        );

        const pill = createEl(
          "span",
          "risk-pill risk-pill--" + normalizeRiskClass(entry.verdict_tier),
          (TIER_SHORT_LABELS[entry.verdict_tier] || "SCAN") + " · " + String(entry.risk_score)
        );

        btn.appendChild(main);
        btn.appendChild(pill);
        btn.addEventListener("click", function () {
          restoreFromHistoryEntry(entry);
        });
        dom.historyModalBody.appendChild(btn);
      });
    }
  }

  /* ------------------------------------------------------------------------
     Input Studio Controls
     ------------------------------------------------------------------------ */
  function setActiveChannel(channel) {
    const validChannel = CHANNEL_PLACEHOLDERS[channel] ? channel : "auto";
    state.activeChannel = validChannel;

    dom.channelTabs.forEach(function (tab) {
      const isMatch = tab.getAttribute("data-channel") === validChannel;
      tab.classList.toggle("is-active", isMatch);
      tab.setAttribute("aria-selected", isMatch ? "true" : "false");
    });

    dom.contentInput.placeholder = CHANNEL_PLACEHOLDERS[validChannel] || CHANNEL_PLACEHOLDERS.auto;

    const helperMsg = CHANNEL_HELPERS[validChannel] || "";
    if (helperMsg) {
      dom.channelHelperText.textContent = helperMsg;
      dom.channelHelperBanner.classList.remove("hidden");
    } else {
      dom.channelHelperText.textContent = "";
      dom.channelHelperBanner.classList.add("hidden");
    }

    // Channel-aware sender label & placeholder
    if (validChannel === "sms") {
      dom.senderFieldLabel.textContent = "SMS Sender ID / Number";
      dom.senderInput.placeholder = "e.g. AX-HDFCBK-S or +91 98204 55129";
    } else if (validChannel === "whatsapp") {
      dom.senderFieldLabel.textContent = "WhatsApp Sender / Phone";
      dom.senderInput.placeholder = "e.g. +91 98204 55129 or +92 314 8821904";
    } else {
      dom.senderFieldLabel.textContent = "Sender / From";
      dom.senderInput.placeholder = "CEO Support <ceo@gmail.com>";
    }

    if (validChannel === "url" || validChannel === "email") {
      syncMetadataVisibility(true);
    } else {
      syncMetadataVisibility(state.metadataExpanded);
    }
  }

  function syncMetadataVisibility(forceOpen) {
    if (typeof forceOpen === "boolean") {
      state.metadataExpanded = forceOpen;
    }

    const showSenderForChannel =
      state.activeChannel === "sms" ||
      state.activeChannel === "whatsapp" ||
      state.activeChannel === "email" ||
      state.metadataExpanded ||
      Boolean(dom.senderInput.value.trim());

    dom.senderFieldGroup.classList.toggle("hidden", !showSenderForChannel);
    dom.metadataFieldsGroup.classList.toggle("hidden", !state.metadataExpanded);
    dom.toggleMetadataBtn.setAttribute("aria-expanded", state.metadataExpanded ? "true" : "false");

    const hasExtraMetadata = Boolean(
      dom.urlInput.value.trim() ||
      dom.replyToInput.value.trim() ||
      dom.subjectInput.value.trim()
    );
    dom.metadataFilledBadge.classList.toggle("hidden", !hasExtraMetadata);
  }

  function updateCharCounter() {
    const len = dom.contentInput.value.length;
    dom.charCountLabel.textContent = len + (len === 1 ? " char" : " chars");
  }

  function showAnalyzeError(message) {
    dom.analyzeErrorMessage.textContent = String(message || "Unable to analyze input.");
    dom.analyzeErrorAlert.classList.remove("hidden");
  }

  function clearAnalyzeError() {
    dom.analyzeErrorMessage.textContent = "";
    dom.analyzeErrorAlert.classList.add("hidden");
  }

  function setAnalyzingLoading(isLoading) {
    dom.analyzeSubmitBtn.disabled = isLoading;
    dom.analyzeSpinner.classList.toggle("hidden", !isLoading);
    dom.analyzeBtnText.textContent = isLoading ? "Scanning Threat..." : "Analyze Threat";
  }

  function clearForm() {
    dom.urlInput.value = "";
    dom.senderInput.value = "";
    dom.replyToInput.value = "";
    dom.subjectInput.value = "";
    dom.contentInput.value = "";
    state.selectedSampleId = null;
    highlightSelectedSample();
    updateCharCounter();
    syncMetadataVisibility(state.activeChannel === "url" || state.activeChannel === "email");
    clearAnalyzeError();
    dom.contentInput.focus();
  }

  async function handleQuickPaste() {
    clearAnalyzeError();
    if (navigator.clipboard && navigator.clipboard.readText) {
      try {
        const clip = await navigator.clipboard.readText();
        if (clip) {
          dom.contentInput.value = clip;
          updateCharCounter();
          dom.contentInput.focus();
          return;
        }
      } catch (e) {
        // Browser denied permission; fall back gracefully
      }
    }
    dom.contentInput.focus();
    showAnalyzeError("Clipboard read blocked by browser permissions — press Ctrl+V inside the box to paste.");
  }

  /* ------------------------------------------------------------------------
     API Calls: Health, Samples, Model Info, Analyze
     ------------------------------------------------------------------------ */
  async function fetchHealth() {
    try {
      const resp = await fetch("/api/health", { cache: "no-store" });
      if (!resp.ok) throw new Error("Health check HTTP " + resp.status);
      const data = await resp.json();
      dom.healthStatusPill.classList.remove("status-pill--checking", "status-pill--error");
      dom.healthStatusPill.classList.add("status-pill--ok");
      dom.healthStatusText.textContent = data.engine ? data.engine : "Engine Ready";
      state.llmEnvConfigured = Boolean(data.llm_env_configured);
      dom.envKeyNotice.classList.toggle("hidden", !state.llmEnvConfigured);
    } catch (err) {
      dom.healthStatusPill.classList.remove("status-pill--checking", "status-pill--ok");
      dom.healthStatusPill.classList.add("status-pill--error");
      dom.healthStatusText.textContent = "Engine Unreachable";
    }
  }

  async function fetchSamples() {
    try {
      const resp = await fetch("/api/samples", { cache: "no-store" });
      if (!resp.ok) throw new Error("Samples HTTP " + resp.status);
      const data = await resp.json();
      state.samples = Array.isArray(data.samples) ? data.samples : [];
      renderSamplesLibrary();
    } catch (err) {
      dom.sampleCountChip.textContent = "Unavailable";
      dom.sampleLibraryList.replaceChildren();
      dom.sampleLibraryList.appendChild(
        createEl("p", "empty-muted", "Could not load sample scenarios from backend.")
      );
    }
  }

  function highlightSelectedSample() {
    const buttons = dom.sampleLibraryList.querySelectorAll(".sample-chip");
    buttons.forEach(function (btn) {
      btn.classList.toggle("is-selected", btn.getAttribute("data-sample-id") === state.selectedSampleId);
    });
  }

  function matchesSampleFilter(sample, filterKey) {
    if (filterKey === "all") return true;
    if (filterKey === "sms") return sample.content_type === "sms";
    if (filterKey === "whatsapp") return sample.content_type === "whatsapp";
    if (filterKey === "web_email") {
      return ["url", "email", "offer", "social"].includes(sample.content_type);
    }
    if (filterKey === "safe") return sample.expected_risk === "safe";
    return true;
  }

  function renderSamplesLibrary() {
    dom.sampleLibraryList.replaceChildren();
    const filtered = state.samples.filter(function (s) {
      return matchesSampleFilter(s, state.activeSampleFilter);
    });

    dom.sampleCountChip.textContent =
      state.activeSampleFilter === "all"
        ? String(state.samples.length) + " presets"
        : String(filtered.length) + " of " + String(state.samples.length);

    if (filtered.length === 0) {
      dom.sampleLibraryList.appendChild(createEl("p", "empty-muted", "No scenarios match this filter."));
      return;
    }

    filtered.forEach(function (sample) {
      const btn = createEl("button", "sample-chip");
      btn.type = "button";
      btn.setAttribute("data-sample-id", sample.id || "");
      if (sample.id === state.selectedSampleId) {
        btn.classList.add("is-selected");
      }

      const main = createEl("div", "sample-chip-main");
      main.appendChild(createEl("span", "sample-chip-title", sample.title || "Sample Scenario"));
      const metaText =
        (sample.badge || sample.content_type || "Sample") +
        " · " +
        (CHANNEL_LABELS[sample.content_type] || sample.content_type || "Auto");
      main.appendChild(createEl("span", "sample-chip-meta", metaText));

      const riskKey = normalizeRiskClass(sample.expected_risk);
      const pill = createEl(
        "span",
        "risk-pill risk-pill--" + riskKey,
        TIER_SHORT_LABELS[riskKey] || riskKey.toUpperCase()
      );

      btn.appendChild(main);
      btn.appendChild(pill);

      btn.addEventListener("click", function () {
        state.selectedSampleId = sample.id || null;
        highlightSelectedSample();
        setActiveChannel(sample.content_type || "auto");
        dom.senderInput.value = sample.sender || "";
        dom.replyToInput.value = sample.reply_to || "";
        dom.subjectInput.value = sample.subject || "";
        dom.urlInput.value = sample.url || "";
        dom.contentInput.value = sample.content || "";
        updateCharCounter();
        syncMetadataVisibility(Boolean(sample.reply_to || sample.subject || sample.url));
        clearAnalyzeError();
        submitCurrentAnalysis();
      });

      dom.sampleLibraryList.appendChild(btn);
    });
  }

  async function submitCurrentAnalysis() {
    clearAnalyzeError();

    const payload = {
      content: dom.contentInput.value,
      content_type: state.activeChannel,
      sender: dom.senderInput.value.trim(),
      reply_to: dom.replyToInput.value.trim(),
      subject: dom.subjectInput.value.trim(),
      url: dom.urlInput.value.trim(),
      llm_config: buildRequestLlmConfig()
    };

    setAnalyzingLoading(true);
    try {
      const resp = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });

      let body = null;
      try {
        body = await resp.json();
      } catch (parseErr) {
        body = null;
      }

      if (!resp.ok) {
        const msg = body && body.error ? body.error : "Analysis failed with status HTTP " + resp.status;
        showAnalyzeError(msg);
        return;
      }

      if (!body || typeof body !== "object") {
        showAnalyzeError("Received an unexpected empty response from the server.");
        return;
      }

      state.currentResult = body;
      addHistoryEntry(payload, body);
      renderResultsDashboard(body);
    } catch (err) {
      showAnalyzeError("Network error while contacting /api/analyze. Confirm the Flask server is running.");
    } finally {
      setAnalyzingLoading(false);
    }
  }

  /* ------------------------------------------------------------------------
     Progressive-Disclosure Result Tabs & View Toggle
     ------------------------------------------------------------------------ */
  function syncResultTabVisibility() {
    const showAll = state.showAllSections;
    dom.resultsTabBar.classList.toggle("hidden", showAll);
    dom.toggleAllSectionsBtn.setAttribute("aria-pressed", showAll ? "true" : "false");
    dom.toggleAllSectionsBtn.textContent = showAll ? "Tabbed View" : "Show All Sections";

    dom.resultsTabs.forEach(function (tab) {
      const key = tab.getAttribute("data-result-tab");
      const active = key === state.activeResultTab;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
      tab.tabIndex = active ? 0 : -1;
    });

    dom.resultPanels.forEach(function (panel) {
      const key = panel.getAttribute("data-result-panel");
      const visible = showAll || key === state.activeResultTab;
      panel.classList.toggle("hidden", !visible);
    });
  }

  function setActiveResultTab(tabKey, moveFocus) {
    if (!RESULT_TAB_ORDER.includes(tabKey)) return;
    state.activeResultTab = tabKey;
    syncResultTabVisibility();
    if (moveFocus) {
      const targetTab = dom.resultsTabs.find(function (t) {
        return t.getAttribute("data-result-tab") === tabKey;
      });
      if (targetTab) targetTab.focus();
    }
  }

  /* ------------------------------------------------------------------------
     Results Dashboard Rendering
     ------------------------------------------------------------------------ */
  function renderResultsDashboard(data) {
    state.currentResult = data;
    state.checklistState = {};
    state.activeFindingSeverity = "all";
    syncFindingFilterPills();

    dom.welcomeHeroState.classList.add("hidden");
    dom.resultsDashboard.classList.remove("hidden");
    syncResultTabVisibility();

    renderVerdictBanner(data);
    renderLlmBanner(data.llm_analysis);

    // Tab 1: Summary & Guidance
    renderGuidanceActionPlan(data.guidance);
    renderDriversAndProtective(data.why_risky_bullets, data.protective_signals);
    renderXRayHighlighter(data.analyzed_content, data.annotated_spans, data.messaging_analysis);
    renderKnowledgeCards(data.knowledge_cards || (data.guidance && data.guidance.knowledge_cards));

    // Tab 2: Deep Forensics
    renderMessagingForensics(data.messaging_analysis);
    renderAnatomyInspector(data.url_analysis, data.email_analysis);
    renderFindings(data.findings);

    // Tab 3: AI & Psychology
    renderScoreBreakdownSection(data.score_breakdown);
    renderTacticsRadarSection(data.tactics_radar);
    renderMlInsights(data.ml_insights);

    // Tab 4: Recovery & Checklist
    renderChecklistAndTriage(data.guidance);
  }

  function renderVerdictBanner(data) {
    const tier = data.verdict_tier || "caution";
    dom.verdictHeroBanner.setAttribute("data-tier", tier);

    if (window.ScamShieldCharts) {
      window.ScamShieldCharts.renderRiskGauge(dom.riskGaugeMount, data.risk_score, tier);
    }

    dom.verdictTierBadge.textContent = TIER_SHORT_LABELS[tier] || tier.toUpperCase();

    const msgInfo = data.messaging_analysis && typeof data.messaging_analysis === "object" ? data.messaging_analysis : {};
    const platform = msgInfo.detected_platform;
    if (platform === "whatsapp" || platform === "sms") {
      dom.detectedChannelPill.textContent = "Platform: " + (platform === "whatsapp" ? "WhatsApp" : "SMS");
    } else {
      dom.detectedChannelPill.textContent =
        "Channel: " + (CHANNEL_LABELS[data.detected_channel] || data.detected_channel || "Auto");
    }

    dom.primaryCategoryPill.textContent =
      "Category: " + (data.primary_category_label || data.primary_category || "Unknown");
    dom.confidencePill.textContent = "Confidence: " + String(data.confidence ?? 0) + "%";

    if (data.latency_ms !== undefined && data.latency_ms !== null) {
      const ms = Number(data.latency_ms);
      const msLabel = Number.isFinite(ms) ? ms.toFixed(2) + " ms" : "-- ms";
      dom.latencyPill.textContent = data.cached ? msLabel + " · Cached" : msLabel;
      dom.latencyPill.classList.remove("hidden");
    } else {
      dom.latencyPill.classList.add("hidden");
    }

    dom.verdictLabelHeading.textContent = data.verdict_label || "Analysis Complete";
    dom.executiveSummaryText.textContent = data.executive_summary || "";
    dom.analysisTimestamp.textContent = "Analyzed: " + formatTimestamp(data.timestamp);
    dom.copyReportBtnLabel.textContent = "Copy Safety Report";
  }

  function renderLlmBanner(llmAnalysis) {
    if (!llmAnalysis || !llmAnalysis.enabled) {
      dom.llmAnalysisCard.classList.add("hidden");
      return;
    }
    dom.llmAnalysisCard.classList.remove("hidden");
    const providerLabel = llmAnalysis.provider || "llm";
    const modelLabel = llmAnalysis.model ? " / " + llmAnalysis.model : "";
    dom.llmProviderModelText.textContent = providerLabel + modelLabel;
    dom.llmSummaryText.textContent = llmAnalysis.summary || "";

    dom.llmNuanceList.replaceChildren();
    const notes = Array.isArray(llmAnalysis.nuance_notes) ? llmAnalysis.nuance_notes : [];
    notes.forEach(function (note) {
      dom.llmNuanceList.appendChild(createEl("li", "", note));
    });
  }

  function renderGuidanceActionPlan(guidance) {
    const g = guidance && typeof guidance === "object" ? guidance : {};
    dom.doNotActionsList.replaceChildren();
    const doNots = Array.isArray(g.do_not_actions) ? g.do_not_actions : [];
    if (doNots.length === 0) {
      dom.doNotActionsList.appendChild(createEl("li", "", "No urgent prohibitions flagged."));
    } else {
      doNots.forEach(function (item) {
        dom.doNotActionsList.appendChild(createEl("li", "", item));
      });
    }

    dom.safeNextStepsList.replaceChildren();
    const nextSteps = Array.isArray(g.safe_next_steps) ? g.safe_next_steps : [];
    if (nextSteps.length === 0) {
      dom.safeNextStepsList.appendChild(createEl("li", "", "Continue standard digital hygiene."));
    } else {
      nextSteps.forEach(function (item) {
        dom.safeNextStepsList.appendChild(createEl("li", "", item));
      });
    }
  }

  function renderDriversAndProtective(bullets, protectiveSignals) {
    dom.whyRiskyList.replaceChildren();
    const riskyItems = Array.isArray(bullets) ? bullets : [];
    if (riskyItems.length === 0) {
      dom.whyRiskyList.appendChild(
        createEl("li", "", "No high-risk deception or credential-harvesting patterns were flagged.")
      );
    } else {
      riskyItems.forEach(function (item) {
        dom.whyRiskyList.appendChild(createEl("li", "", item));
      });
    }

    const protective = Array.isArray(protectiveSignals) ? protectiveSignals : [];
    if (protective.length === 0) {
      dom.protectiveSignalsCard.classList.add("hidden");
    } else {
      dom.protectiveSignalsCard.classList.remove("hidden");
      dom.protectiveSignalsList.replaceChildren();
      protective.forEach(function (sig) {
        dom.protectiveSignalsList.appendChild(createEl("li", "", sig));
      });
    }
  }

  function updateEvidenceInspector(span, spanBtn) {
    const allBtns = dom.xrayContentBox.querySelectorAll(".xray-span");
    allBtns.forEach(function (b) {
      b.classList.remove("is-active");
    });
    if (spanBtn) {
      spanBtn.classList.add("is-active");
    }

    if (!span) {
      dom.inspectorBadge.className = "inspector-badge";
      dom.inspectorBadge.textContent = "X-Ray Ready";
      dom.inspectorLabel.textContent = "No suspicious phrases flagged";
      dom.inspectorReason.textContent = "This text did not trigger suspicious inline phrase offsets.";
      return;
    }

    const sev = normalizeRiskClass(span.severity);
    dom.inspectorBadge.className = "inspector-badge inspector-badge--" + sev;
    dom.inspectorBadge.textContent = sev.toUpperCase();
    dom.inspectorLabel.textContent = (span.label || "Indicator") + ' — "' + (span.text || "") + '"';
    dom.inspectorReason.textContent = span.reason || "";
  }

  function renderXRayHighlighter(analyzedContent, annotatedSpans, messagingAnalysis) {
    dom.xrayContentBox.replaceChildren();
    const text = typeof analyzedContent === "string" ? analyzedContent : String(analyzedContent || "");
    const rawSpans = Array.isArray(annotatedSpans) ? annotatedSpans.slice() : [];

    // Authentic SMS / WhatsApp Framing Header
    const msg = messagingAnalysis && typeof messagingAnalysis === "object" ? messagingAnalysis : {};
    const platform = msg.detected_platform;
    if (platform === "whatsapp" || platform === "sms") {
      const profile = msg.sender_profile && typeof msg.sender_profile === "object" ? msg.sender_profile : {};
      dom.xrayMessageFrameHeader.classList.remove("hidden");
      dom.xrayPlatformBadge.className = "platform-badge platform-badge--" + platform;
      dom.xrayPlatformBadge.textContent = platform === "whatsapp" ? "WhatsApp" : "SMS";
      dom.xraySenderText.textContent = profile.raw_sender || "Unknown Sender";

      if (profile.sender_spoof_suspected) {
        dom.xraySenderStatusBadge.className = "chip chip-danger";
        dom.xraySenderStatusBadge.textContent = "Spoof Suspected";
        dom.xraySenderStatusBadge.classList.remove("hidden");
      } else if (profile.dlt_category) {
        dom.xraySenderStatusBadge.className = "chip chip-safe";
        dom.xraySenderStatusBadge.textContent = "DLT: " + profile.dlt_category;
        dom.xraySenderStatusBadge.classList.remove("hidden");
      } else if (profile.country_code) {
        dom.xraySenderStatusBadge.className = "chip chip-muted";
        dom.xraySenderStatusBadge.textContent = "Origin " + profile.country_code;
        dom.xraySenderStatusBadge.classList.remove("hidden");
      } else {
        dom.xraySenderStatusBadge.classList.add("hidden");
      }

      dom.xrayForwardedBadge.classList.toggle("hidden", !profile.forwarded_flag);
    } else {
      dom.xrayMessageFrameHeader.classList.add("hidden");
    }

    rawSpans.sort(function (a, b) {
      return Number(a.start) - Number(b.start);
    });

    const validSpans = [];
    let cursor = 0;
    rawSpans.forEach(function (sp) {
      const start = Number(sp.start);
      const end = Number(sp.end);
      if (
        Number.isInteger(start) &&
        Number.isInteger(end) &&
        start >= cursor &&
        start < end &&
        end <= text.length
      ) {
        validSpans.push(sp);
        cursor = end;
      }
    });

    dom.xraySpanCountChip.textContent = String(validSpans.length) + (validSpans.length === 1 ? " span" : " spans");

    if (!text) {
      dom.xrayContentBox.appendChild(createEl("span", "empty-muted", "No text body provided."));
      updateEvidenceInspector(null, null);
      return;
    }

    const frag = document.createDocumentFragment();
    let pos = 0;
    let firstSpanBtn = null;
    let prioritySpan = null;
    let priorityBtn = null;
    const sevWeight = { critical: 3, high: 2, medium: 1 };

    validSpans.forEach(function (sp) {
      if (sp.start > pos) {
        frag.appendChild(document.createTextNode(text.slice(pos, sp.start)));
      }

      const sev = normalizeRiskClass(sp.severity);
      const spanBtn = createEl("button", "xray-span xray-span--" + sev);
      spanBtn.type = "button";
      spanBtn.textContent = text.slice(sp.start, sp.end);
      spanBtn.setAttribute("title", (sp.label || "Evidence") + ": " + (sp.reason || ""));

      spanBtn.addEventListener("mouseenter", function () {
        updateEvidenceInspector(sp, spanBtn);
      });
      spanBtn.addEventListener("focus", function () {
        updateEvidenceInspector(sp, spanBtn);
      });
      spanBtn.addEventListener("click", function () {
        updateEvidenceInspector(sp, spanBtn);
      });

      if (!firstSpanBtn) firstSpanBtn = spanBtn;
      if (!prioritySpan || (sevWeight[sev] || 0) > (sevWeight[normalizeRiskClass(prioritySpan.severity)] || 0)) {
        prioritySpan = sp;
        priorityBtn = spanBtn;
      }

      frag.appendChild(spanBtn);
      pos = sp.end;
    });

    if (pos < text.length) {
      frag.appendChild(document.createTextNode(text.slice(pos)));
    }

    dom.xrayContentBox.appendChild(frag);
    updateEvidenceInspector(prioritySpan, priorityBtn || firstSpanBtn);
  }

  function renderKnowledgeCards(cards) {
    const list = Array.isArray(cards) ? cards : [];
    dom.knowledgeCardsGrid.replaceChildren();

    if (list.length === 0) {
      dom.knowledgeCardsSection.classList.add("hidden");
      return;
    }

    dom.knowledgeCardsSection.classList.remove("hidden");
    list.forEach(function (card) {
      const el = createEl("article", "knowledge-card");

      const head = createEl("div", "knowledge-card-head");
      head.appendChild(createEl("h4", "knowledge-card-title", card.title || "Scam Pattern"));
      if (card.tag) {
        head.appendChild(createEl("span", "chip chip-accent", card.tag));
      }
      el.appendChild(head);

      if (card.how_it_works) {
        const how = createEl("div", "knowledge-card-row");
        how.appendChild(createEl("span", "knowledge-card-label", "How It Works"));
        how.appendChild(document.createTextNode(card.how_it_works));
        el.appendChild(how);
      }

      if (card.attacker_goal) {
        const goal = createEl("div", "knowledge-card-row");
        goal.appendChild(createEl("span", "knowledge-card-label", "Attacker Goal"));
        goal.appendChild(document.createTextNode(card.attacker_goal));
        el.appendChild(goal);
      }

      if (card.golden_rule) {
        const rule = createEl("div", "knowledge-golden");
        rule.appendChild(createEl("strong", "", "Golden Rule: "));
        rule.appendChild(document.createTextNode(card.golden_rule));
        el.appendChild(rule);
      }

      dom.knowledgeCardsGrid.appendChild(el);
    });
  }

  /* ------------------------------------------------------------------------
     Tab 2: Deep Forensics (Messaging + URL/Email + Severity Findings)
     ------------------------------------------------------------------------ */
  function renderMessagingForensics(messagingAnalysis) {
    dom.messagingForensicsBody.replaceChildren();
    const msg = messagingAnalysis && typeof messagingAnalysis === "object" ? messagingAnalysis : {};
    const isMsg = Boolean(msg.is_messaging_like);
    const platform = msg.detected_platform || "none";
    const riskScore = Number(msg.messaging_risk_score || 0);
    const profile = msg.sender_profile && typeof msg.sender_profile === "object" ? msg.sender_profile : {};
    const archetypes = Array.isArray(msg.scam_archetypes) ? msg.scam_archetypes : [];

    dom.messagingSummaryPill.textContent = isMsg
      ? "Platform: " + platform.toUpperCase() + " (Risk " + riskScore + ")"
      : "Platform: None";

    if (!isMsg && !profile.raw_sender && archetypes.length === 0) {
      dom.messagingForensicsBody.appendChild(
        createEl("p", "empty-muted", "No SMS or WhatsApp messaging indicators were detected for this submission.")
      );
      return;
    }

    if (profile.sender_spoof_suspected) {
      dom.messagingForensicsBody.appendChild(
        createEl(
          "div",
          "email-warning-box",
          "Sender Spoofing Suspected: Message claims institutional or authority status from a personal mobile, unknown, or international VoIP number."
        )
      );
    }

    const kvGrid = createEl("div", "messaging-kv-grid");
    const items = [
      ["Platform", platform ? platform.toUpperCase() : "NONE"],
      ["Raw Sender", profile.raw_sender || "--"],
      ["Sender Classification", SENDER_TYPE_LABELS[profile.sender_type] || profile.sender_type || "Unknown"],
      ["DLT Category", profile.dlt_category || "--"],
      ["Country Code", profile.country_code || "--"],
      ["Chat Turns / Forwarded", String(profile.chat_message_count ?? 1) + (profile.forwarded_flag ? " · Forwarded Flagged" : "")]
    ];

    items.forEach(function ([label, val]) {
      const tile = createEl("div", "messaging-kv-tile");
      tile.appendChild(createEl("div", "messaging-kv-label", label));
      tile.appendChild(createEl("div", "messaging-kv-val", val));
      kvGrid.appendChild(tile);
    });
    dom.messagingForensicsBody.appendChild(kvGrid);

    if (archetypes.length > 0) {
      const archWrap = createEl("div");
      archWrap.appendChild(createEl("h4", "mini-heading", "Detected Messaging Scam Archetypes"));
      const row = createEl("div", "flag-pills-row");
      archetypes.forEach(function (arch) {
        row.appendChild(createEl("span", "risk-pill risk-pill--high_risk", arch));
      });
      archWrap.appendChild(row);
      dom.messagingForensicsBody.appendChild(archWrap);
    }

    const upiHandles = Array.isArray(profile.upi_handles) ? profile.upi_handles : [];
    const apkMentions = Array.isArray(profile.apk_mentions) ? profile.apk_mentions : [];
    if (upiHandles.length > 0 || apkMentions.length > 0) {
      const grid = createEl("div", "upi-apk-grid");

      const upiBox = createEl("div", "upi-apk-box");
      upiBox.appendChild(createEl("h4", "mini-heading", "Extracted UPI Handles (Inert Code Only)"));
      if (upiHandles.length === 0) {
        upiBox.appendChild(createEl("p", "empty-muted", "None detected"));
      } else {
        const row = createEl("div", "code-chip-row");
        upiHandles.forEach(function (handle) {
          row.appendChild(createEl("code", "inert-code-pill", handle));
        });
        upiBox.appendChild(row);
      }
      grid.appendChild(upiBox);

      const apkBox = createEl("div", apkMentions.length > 0 ? "upi-apk-box apk-warning-box" : "upi-apk-box");
      apkBox.appendChild(createEl("h4", "mini-heading", ".APK / Side-Load Package Alerts"));
      if (apkMentions.length === 0) {
        apkBox.appendChild(createEl("p", "empty-muted", "None detected"));
      } else {
        const row = createEl("div", "code-chip-row");
        apkMentions.forEach(function (apk) {
          row.appendChild(createEl("code", "inert-code-pill", apk));
        });
        apkBox.appendChild(row);
      }
      grid.appendChild(apkBox);

      dom.messagingForensicsBody.appendChild(grid);
    }
  }

  function renderAuthChip(label, rawVal) {
    const val = String(rawVal || "unknown").toLowerCase();
    let cls = "auth-chip";
    if (val === "pass") cls += " auth-chip--pass";
    else if (val === "fail" || val === "hardfail" || val === "permerror") cls += " auth-chip--fail";
    else if (val === "softfail" || val === "none" || val === "missing" || val === "temperror") cls += " auth-chip--warn";
    return createEl("span", cls, label + ": " + String(rawVal || "none"));
  }

  function renderAnatomyInspector(urlAnalysis, emailAnalysis) {
    const urlData = urlAnalysis && typeof urlAnalysis === "object" ? urlAnalysis : {};
    const urls = Array.isArray(urlData.urls) ? urlData.urls : [];
    const urlCount = Number(urlData.url_count ?? urls.length);
    const urlRisk = Number(urlData.url_risk_score ?? 0);
    dom.urlRiskSummaryChip.textContent = "URLs: " + urlCount + " (Risk " + urlRisk + ")";

    dom.urlAnatomyBody.replaceChildren();
    if (urls.length === 0) {
      dom.urlAnatomyBody.appendChild(createEl("p", "empty-muted", "No URLs detected in this submission."));
    } else {
      urls.forEach(function (u) {
        const card = createEl("div", "url-card");
        // CRITICAL SECURITY: Inert <code> only, NEVER clickable <a href>
        card.appendChild(createEl("code", "url-code-line", u.url || u.domain || ""));

        const metaRow = createEl("div", "url-meta-row");
        const rLevel = normalizeRiskClass(u.risk_level);
        metaRow.appendChild(createEl("span", "risk-pill risk-pill--" + rLevel, rLevel.toUpperCase() + " · " + String(u.risk_score ?? 0)));
        if (u.domain) metaRow.appendChild(createEl("span", "chip chip-muted", "Domain: " + u.domain));
        if (u.tld) metaRow.appendChild(createEl("span", "chip chip-muted", "TLD: " + u.tld));
        if (u.scheme) metaRow.appendChild(createEl("span", "chip chip-muted", "Scheme: " + u.scheme));
        if (u.impersonated_brand) {
          metaRow.appendChild(createEl("span", "risk-pill risk-pill--critical", "Impersonates: " + u.impersonated_brand));
        }
        card.appendChild(metaRow);

        const flags = Array.isArray(u.flags) ? u.flags : [];
        if (flags.length > 0) {
          const flagsRow = createEl("div", "flag-pills-row");
          flags.forEach(function (flag) {
            flagsRow.appendChild(createEl("span", "flag-pill", flag));
          });
          card.appendChild(flagsRow);
        }

        dom.urlAnatomyBody.appendChild(card);
      });
    }

    const emailData = emailAnalysis && typeof emailAnalysis === "object" ? emailAnalysis : {};
    const header = emailData.header_summary && typeof emailData.header_summary === "object" ? emailData.header_summary : {};
    const isEmailLike = Boolean(emailData.is_email_like);
    const emailRisk = Number(emailData.email_risk_score ?? 0);
    dom.emailRiskSummaryChip.textContent = isEmailLike ? "Email Risk: " + emailRisk : "Email: Not Detected";

    dom.emailAnatomyBody.replaceChildren();
    if (!isEmailLike) {
      dom.emailAnatomyBody.appendChild(
        createEl("p", "empty-muted", "No email headers or sender metadata detected for this submission.")
      );
      return;
    }

    const authRow = createEl("div", "auth-chips-row");
    authRow.appendChild(renderAuthChip("SPF", header.spf));
    authRow.appendChild(renderAuthChip("DKIM", header.dkim));
    authRow.appendChild(renderAuthChip("DMARC", header.dmarc));
    dom.emailAnatomyBody.appendChild(authRow);

    if (header.reply_to_mismatch) {
      dom.emailAnatomyBody.appendChild(
        createEl(
          "div",
          "email-warning-box",
          "Reply-To Mismatch: Replies route to " +
            (header.reply_to_domain || header.reply_to_email || "a different domain") +
            " instead of " +
            (header.from_domain || "sender domain")
        )
      );
    }

    if (header.display_name_spoof) {
      dom.emailAnatomyBody.appendChild(
        createEl(
          "div",
          "email-warning-box",
          "Display-Name Spoofing Detected: Sender display name impersonates an official brand or executive on an unrelated domain."
        )
      );
    }

    const dangerousAttachments = Array.isArray(header.dangerous_attachments) ? header.dangerous_attachments : [];
    if (dangerousAttachments.length > 0) {
      dom.emailAnatomyBody.appendChild(
        createEl("div", "email-warning-box", "Dangerous Attachment(s): " + dangerousAttachments.join(", "))
      );
    }

    const kvGrid = createEl("div", "header-kv-grid");
    const rows = [
      ["From Raw", header.from_raw || header.from_email || "--"],
      ["Display Name", header.from_display_name || "--"],
      ["From Domain", header.from_domain || "--"],
      ["Reply-To", header.reply_to_email || "--"],
      ["Reply Domain", header.reply_to_domain || "--"],
      ["Return-Path", header.return_path || "--"],
      ["Subject", header.subject || "--"]
    ];
    rows.forEach(function ([label, value]) {
      kvGrid.appendChild(createEl("span", "header-kv-label", label));
      kvGrid.appendChild(createEl("span", "header-kv-val", value));
    });
    dom.emailAnatomyBody.appendChild(kvGrid);
  }

  function syncFindingFilterPills() {
    dom.findingsFilterButtons.forEach(function (btn) {
      btn.classList.toggle("is-active", btn.getAttribute("data-finding-sev") === state.activeFindingSeverity);
    });
  }

  function renderFindings(findings) {
    dom.findingsGrid.replaceChildren();
    const allList = Array.isArray(findings) ? findings : [];
    const sevFilter = state.activeFindingSeverity || "all";
    const filtered = sevFilter === "all"
      ? allList
      : allList.filter(function (f) {
          return String(f.severity || "").toLowerCase() === sevFilter;
        });

    dom.findingsCountChip.textContent =
      sevFilter === "all"
        ? String(allList.length) + (allList.length === 1 ? " finding" : " findings")
        : String(filtered.length) + " of " + String(allList.length);

    if (allList.length === 0) {
      dom.findingsGrid.appendChild(
        createEl("p", "empty-muted", "No malicious forensic findings detected across URL, messaging, header, or social checks.")
      );
      return;
    }

    if (filtered.length === 0) {
      dom.findingsGrid.appendChild(
        createEl("p", "empty-muted", "No findings match the '" + sevFilter.toUpperCase() + "' severity filter.")
      );
      return;
    }

    filtered.forEach(function (finding) {
      const card = createEl("article", "finding-item");
      const head = createEl("div", "finding-head");
      head.appendChild(createEl("span", "finding-category", finding.category || "forensic"));

      const sev = normalizeRiskClass(finding.severity);
      head.appendChild(createEl("span", "risk-pill risk-pill--" + sev, sev.toUpperCase()));

      card.appendChild(head);
      card.appendChild(createEl("h4", "finding-title", finding.title || "Finding"));
      card.appendChild(createEl("p", "finding-explanation", finding.explanation || ""));

      if (finding.evidence) {
        card.appendChild(createEl("code", "finding-evidence", finding.evidence));
      }
      dom.findingsGrid.appendChild(card);
    });
  }

  /* ------------------------------------------------------------------------
     Tab 3: AI & Psychology
     ------------------------------------------------------------------------ */
  function renderScoreBreakdownSection(scoreBreakdown) {
    const sb = scoreBreakdown && typeof scoreBreakdown === "object" ? scoreBreakdown : {};
    if (window.ScamShieldCharts && window.ScamShieldCharts.renderScoreBreakdown) {
      window.ScamShieldCharts.renderScoreBreakdown(dom.scoreBreakdownMount, sb);
    }
    const adj = Number(sb.protective_adjustment || 0);
    if (adj < 0) {
      dom.breakdownProtectiveChip.className = "chip chip-safe";
      dom.breakdownProtectiveChip.textContent = "Protective Relief: " + String(adj);
    } else {
      dom.breakdownProtectiveChip.className = "chip chip-muted";
      dom.breakdownProtectiveChip.textContent = "Protective Relief: 0";
    }
    dom.scoreBreakdownNote.textContent =
      "ScamShield fuses NLP classifier probability with deterministic URL, RFC-822 Email, SMS/WhatsApp, and 6-axis social-engineering scores (applying protective relief only when no malicious links or spoofs exist).";
  }

  function renderTacticsRadarSection(tacticsRadar) {
    const data = tacticsRadar && typeof tacticsRadar === "object" ? tacticsRadar : {};
    if (window.ScamShieldCharts) {
      window.ScamShieldCharts.renderTacticsRadar(dom.tacticsRadarMount, data);
    }

    dom.tacticsNumericGrid.replaceChildren();
    Object.entries(TACTIC_METADATA).forEach(function ([key, meta]) {
      const val = Math.round(Number(data[key] || 0));
      const tile = createEl("div", "tactic-mini-stat");

      const head = createEl("div", "tactic-mini-head");
      head.appendChild(createEl("span", "", meta.label));
      head.appendChild(createEl("span", val >= 65 ? "text-risk" : "", String(val) + "/100"));
      tile.appendChild(head);
      tile.appendChild(createEl("span", "tactic-mini-desc", meta.desc));

      dom.tacticsNumericGrid.appendChild(tile);
    });
  }

  function renderTokenBarGroup(container, items, fillClass, prefix) {
    container.replaceChildren();
    const list = Array.isArray(items) ? items : [];
    if (list.length === 0) {
      container.appendChild(createEl("p", "empty-muted", "None detected"));
      return;
    }
    const maxAbs = list.reduce(function (acc, item) {
      return Math.max(acc, Math.abs(Number(item.weight || 0)));
    }, 0.001);

    list.forEach(function (item) {
      const weight = Number(item.weight || 0);
      const pct = Math.max(8, Math.min(100, Math.round((Math.abs(weight) / maxAbs) * 100)));

      const row = createEl("div", "token-row");
      const head = createEl("div", "token-row-head");
      head.appendChild(createEl("span", "token-name", item.token || ""));
      head.appendChild(createEl("span", "token-weight", (prefix || "") + Math.abs(weight).toFixed(3)));

      const track = createEl("div", "token-track");
      const fill = createEl("div", fillClass);
      fill.style.width = pct + "%";
      track.appendChild(fill);

      row.appendChild(head);
      row.appendChild(track);
      container.appendChild(row);
    });
  }

  function renderMlInsights(ml) {
    const insights = ml && typeof ml === "object" ? ml : {};
    dom.mlModelNameChip.textContent = insights.model_name || "TF-IDF Classifier";

    const scamProb = Number(insights.scam_probability || 0);
    const legitProb = Number(insights.legitimate_probability || Math.max(0, 1 - scamProb));
    const scamPct = Math.max(0, Math.min(100, scamProb * 100));

    dom.mlScamProbText.textContent = formatMetricPercent(scamProb);
    dom.mlLegitProbText.textContent = formatMetricPercent(legitProb);
    dom.mlScamProbBar.style.width = scamPct.toFixed(1) + "%";
    dom.mlPredictedCatText.textContent = insights.predicted_category_label || insights.predicted_category || "--";

    renderTokenBarGroup(dom.topRiskTokensList, insights.top_risk_tokens, "token-fill-risk", "+");
    renderTokenBarGroup(dom.topSafeTokensList, insights.top_safe_tokens, "token-fill-safe", "-");

    dom.categoryProbsList.replaceChildren();
    const catProbs =
      insights.category_probabilities && typeof insights.category_probabilities === "object"
        ? Object.entries(insights.category_probabilities)
        : [];

    catProbs.sort(function (a, b) {
      return Number(b[1]) - Number(a[1]);
    });

    if (catProbs.length === 0) {
      dom.categoryProbsList.appendChild(createEl("p", "empty-muted", "Unavailable"));
      return;
    }

    catProbs.forEach(function ([cat, prob]) {
      const pct = Math.max(0, Math.min(100, Number(prob || 0) * 100));
      const row = createEl("div", "token-row");
      const head = createEl("div", "token-row-head");
      head.appendChild(createEl("span", "", CATEGORY_FRIENDLY_LABELS[cat] || cat));
      head.appendChild(createEl("span", "token-weight", pct.toFixed(1) + "%"));

      const track = createEl("div", "token-track");
      const fill = createEl("div", "token-fill-cat");
      fill.style.width = pct.toFixed(1) + "%";
      track.appendChild(fill);

      row.appendChild(head);
      row.appendChild(track);
      dom.categoryProbsList.appendChild(row);
    });
  }

  /* ------------------------------------------------------------------------
     Tab 4: Recovery & Checklist
     ------------------------------------------------------------------------ */
  function renderChecklistAndTriage(guidance) {
    const g = guidance && typeof guidance === "object" ? guidance : {};
    const checklist = Array.isArray(g.verification_checklist) ? g.verification_checklist : [];
    renderChecklist(checklist);

    state.activeTriageTab = "viewed_only";
    renderTriageTabsAndPanel(g.damage_control || {});
  }

  function updateChecklistCounter(total) {
    const checked = Object.values(state.checklistState).filter(Boolean).length;
    const pct = total > 0 ? Math.round((checked / total) * 100) : 0;
    dom.checklistProgressBadge.textContent = checked + " / " + total + " completed";
    dom.checklistProgressBadge.className = checked === total && total > 0 ? "chip chip-safe" : "chip chip-muted";
    dom.checklistProgressFill.style.width = pct + "%";
  }

  function renderChecklist(checklist) {
    dom.verificationChecklistContainer.replaceChildren();
    if (checklist.length === 0) {
      dom.verificationChecklistContainer.appendChild(createEl("p", "empty-muted", "No manual verification items required."));
      updateChecklistCounter(0);
      return;
    }

    checklist.forEach(function (item, idx) {
      const itemId = item.id || ("chk_" + idx);
      const labelEl = createEl("label", "checklist-item");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = Boolean(state.checklistState[itemId]);
      if (checkbox.checked) labelEl.classList.add("is-checked");

      checkbox.addEventListener("change", function () {
        state.checklistState[itemId] = checkbox.checked;
        labelEl.classList.toggle("is-checked", checkbox.checked);
        updateChecklistCounter(checklist.length);
      });

      const textWrap = createEl("div");
      textWrap.appendChild(createEl("span", "checklist-label", item.label || "Verify"));
      if (item.detail) {
        textWrap.appendChild(createEl("span", "checklist-detail", item.detail));
      }

      labelEl.appendChild(checkbox);
      labelEl.appendChild(textWrap);
      dom.verificationChecklistContainer.appendChild(labelEl);
    });

    updateChecklistCounter(checklist.length);
  }

  function renderTriageTabsAndPanel(damageControl) {
    dom.triageTabs.forEach(function (tab) {
      const key = tab.getAttribute("data-triage");
      const active = key === state.activeTriageTab;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });

    dom.triagePanelBody.replaceChildren();
    const scenario = damageControl && damageControl[state.activeTriageTab];
    if (!scenario) {
      dom.triagePanelBody.appendChild(createEl("p", "empty-muted", "No guidance available for this interaction level."));
      return;
    }

    const head = createEl("div", "triage-title-row");
    head.appendChild(createEl("h4", "", scenario.title || "Recovery Steps"));
    if (scenario.urgency) {
      const lower = String(scenario.urgency).toLowerCase();
      const urgencyKey = normalizeRiskClass(
        lower.includes("immediate") || lower.includes("critical")
          ? "critical"
          : lower.includes("high")
            ? "high_risk"
            : lower.includes("low")
              ? "safe"
              : "caution"
      );
      head.appendChild(createEl("span", "risk-pill risk-pill--" + urgencyKey, scenario.urgency));
    }
    dom.triagePanelBody.appendChild(head);

    const stepsList = createEl("ol", "triage-steps-list");
    const steps = Array.isArray(scenario.steps) ? scenario.steps : [];
    steps.forEach(function (step) {
      stepsList.appendChild(createEl("li", "", step));
    });
    dom.triagePanelBody.appendChild(stepsList);
  }

  /* ------------------------------------------------------------------------
     Copy Safety Report
     ------------------------------------------------------------------------ */
  async function copySafetyReport() {
    if (!state.currentResult) return;
    const r = state.currentResult;
    const lines = [
      "=== ScamShield AI Forensic Safety Report ===",
      "Verdict: " + (r.verdict_label || "") + " (" + String(r.risk_score ?? 0) + "/100)",
      "Confidence: " + String(r.confidence ?? 0) + "%",
      "Channel: " + (r.detected_channel || ""),
      "Category: " + (r.primary_category_label || r.primary_category || ""),
      "Timestamp: " + (r.timestamp || ""),
      "",
      "Executive Summary:",
      r.executive_summary || "",
      ""
    ];

    if (Array.isArray(r.why_risky_bullets) && r.why_risky_bullets.length > 0) {
      lines.push("Key Risk Drivers:");
      r.why_risky_bullets.forEach(function (b) {
        lines.push("- " + b);
      });
      lines.push("");
    }

    if (r.guidance && Array.isArray(r.guidance.do_not_actions) && r.guidance.do_not_actions.length > 0) {
      lines.push("Do NOT:");
      r.guidance.do_not_actions.forEach(function (d) {
        lines.push("- " + d);
      });
      lines.push("");
    }

    if (r.guidance && Array.isArray(r.guidance.safe_next_steps) && r.guidance.safe_next_steps.length > 0) {
      lines.push("Safe Next Steps:");
      r.guidance.safe_next_steps.forEach(function (s) {
        lines.push("- " + s);
      });
    }

    const reportText = lines.join("\n");
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(reportText);
      } else {
        const temp = document.createElement("textarea");
        temp.value = reportText;
        temp.style.position = "fixed";
        temp.style.opacity = "0";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        document.body.removeChild(temp);
      }
      dom.copyReportBtnLabel.textContent = "Copied!";
      setTimeout(function () {
        dom.copyReportBtnLabel.textContent = "Copy Safety Report";
      }, 2000);
    } catch (err) {
      dom.copyReportBtnLabel.textContent = "Copy Failed";
    }
  }

  /* ------------------------------------------------------------------------
     Safety Field Guide Modal (`static/knowledge.js`)
     ------------------------------------------------------------------------ */
  function openSafetyGuideModal(initialChapterId) {
    openModal("safetyGuideModal");
    dom.guideSearchInput.value = "";
    if (window.ScamShieldKnowledge && window.ScamShieldKnowledge.renderFieldGuide) {
      window.ScamShieldKnowledge.renderFieldGuide({
        tabsContainer: dom.guideTabsContainer,
        bodyContainer: dom.guideBodyContainer,
        searchInput: dom.guideSearchInput,
        initialChapterId: initialChapterId
      });
    }
  }

  /* ------------------------------------------------------------------------
     Model Card Modal (`GET /api/model-info`)
     ------------------------------------------------------------------------ */
  async function openModelCardModal() {
    openModal("modelCardModal");
    if (state.modelCardCache) {
      renderModelCard(state.modelCardCache);
      return;
    }

    dom.modelCardModalBody.replaceChildren();
    dom.modelCardModalBody.appendChild(createEl("p", "empty-muted", "Loading validation metrics from /api/model-info..."));

    try {
      const resp = await fetch("/api/model-info", { cache: "no-store" });
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      state.modelCardCache = data;
      renderModelCard(data);
    } catch (err) {
      dom.modelCardModalBody.replaceChildren();
      dom.modelCardModalBody.appendChild(
        createEl("div", "error-alert", "Failed to load model evaluation telemetry from /api/model-info.")
      );
    }
  }

  function formatFeaturization(feat) {
    if (!feat) return "TF-IDF Word & Character N-Grams";
    if (typeof feat === "string") return feat;
    if (Array.isArray(feat)) return feat.join(", ");
    if (typeof feat === "object") {
      return Object.entries(feat)
        .map(function ([k, v]) {
          return k + ": " + String(v);
        })
        .join(" | ");
    }
    return String(feat);
  }

  function renderModelCard(info) {
    const m = info && typeof info === "object" ? info : {};
    const metrics = m.selected_model_metrics || {};
    const comparison = Array.isArray(m.model_comparison) ? m.model_comparison : [];
    const cm = m.confusion_matrix || {};
    const cmLabels = Array.isArray(cm.labels) ? cm.labels : ["Scam", "Legitimate"];
    const cmMatrix = Array.isArray(cm.matrix) ? cm.matrix : [[0, 0], [0, 0]];
    const classDist = m.class_distribution && typeof m.class_distribution === "object" ? m.class_distribution : {};

    const distHtml = Object.entries(classDist)
      .map(function ([cat, count]) {
        return '<span class="chip chip-muted">' + escapeHtml(CATEGORY_FRIENDLY_LABELS[cat] || cat) + ": " + escapeHtml(count) + "</span>";
      })
      .join(" ");

    const compRowsHtml = comparison
      .map(function (row) {
        const cls = row.selected ? ' class="is-selected-row"' : "";
        const selBadge = row.selected ? ' <span class="chip chip-safe">Selected</span>' : "";
        return (
          "<tr" + cls + ">" +
          "<td><strong>" + escapeHtml(row.model) + "</strong>" + selBadge + "</td>" +
          "<td>" + escapeHtml(formatMetricPercent(row.accuracy)) + "</td>" +
          "<td>" + escapeHtml(formatMetricPercent(row.macro_f1)) + "</td>" +
          "<td>" + escapeHtml(formatMetricPercent(row.scam_f1)) + "</td>" +
          "<td>" + escapeHtml(formatMetricPercent(row.pr_auc)) + "</td>" +
          "<td>" + escapeHtml(Number(row.latency_ms || 0).toFixed(2)) + " ms</td>" +
          "</tr>"
        );
      })
      .join("");

    const strictSplitText = m.strict_split_before_fit
      ? '<span class="chip chip-safe">Verified: Strict Train/Val Split Before Vectorizer Fit</span>'
      : '<span class="chip chip-muted">Split Status Unknown</span>';

    dom.modelCardModalBody.innerHTML =
      '<div class="verdict-top-badges">' +
      '<span class="chip chip-accent">' + escapeHtml(m.model_name || "Hybrid ML") + "</span>" +
      strictSplitText +
      '<span class="chip chip-muted">Corpus: ' + escapeHtml(m.corpus_size ?? "--") + " (Train " + escapeHtml(m.train_size ?? "--") + " / Val " + escapeHtml(m.val_size ?? "--") + ")</span>" +
      "</div>" +
      '<p class="settings-note"><strong>Featurization:</strong> ' + escapeHtml(formatFeaturization(m.featurization)) + "</p>" +
      '<div class="metrics-kpi-grid">' +
      '<div class="kpi-tile"><div class="kpi-label">Accuracy</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.accuracy)) + "</div></div>" +
      '<div class="kpi-tile"><div class="kpi-label">Macro F1</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.macro_f1)) + "</div></div>" +
      '<div class="kpi-tile"><div class="kpi-label">Scam Precision</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.scam_precision)) + "</div></div>" +
      '<div class="kpi-tile"><div class="kpi-label">Scam Recall</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.scam_recall)) + "</div></div>" +
      '<div class="kpi-tile"><div class="kpi-label">Scam F1</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.scam_f1)) + "</div></div>" +
      '<div class="kpi-tile"><div class="kpi-label">PR-AUC</div><div class="kpi-value">' + escapeHtml(formatMetricPercent(metrics.pr_auc)) + "</div></div>" +
      "</div>" +
      '<div><h4 class="mini-heading">Validation Model Comparison</h4>' +
      '<div class="data-table-wrap"><table class="data-table">' +
      "<thead><tr><th>Model</th><th>Accuracy</th><th>Macro F1</th><th>Scam F1</th><th>PR-AUC</th><th>Latency</th></tr></thead>" +
      "<tbody>" + compRowsHtml + "</tbody></table></div></div>" +
      '<div><h4 class="mini-heading">Binary Validation Confusion Matrix</h4>' +
      '<div class="confusion-grid">' +
      "<div></div>" +
      '<div class="cm-header">Pred: ' + escapeHtml(cmLabels[0] || "Scam") + "</div>" +
      '<div class="cm-header">Pred: ' + escapeHtml(cmLabels[1] || "Legitimate") + "</div>" +
      '<div class="cm-header">Actual: ' + escapeHtml(cmLabels[0] || "Scam") + "</div>" +
      '<div class="cm-cell cm-cell--diag">' + escapeHtml(cmMatrix[0] ? cmMatrix[0][0] : 0) + " (TP)</div>" +
      '<div class="cm-cell">' + escapeHtml(cmMatrix[0] ? cmMatrix[0][1] : 0) + " (FN)</div>" +
      '<div class="cm-header">Actual: ' + escapeHtml(cmLabels[1] || "Legitimate") + "</div>" +
      '<div class="cm-cell">' + escapeHtml(cmMatrix[1] ? cmMatrix[1][0] : 0) + " (FP)</div>" +
      '<div class="cm-cell cm-cell--diag">' + escapeHtml(cmMatrix[1] ? cmMatrix[1][1] : 0) + " (TN)</div>" +
      "</div></div>" +
      '<div><h4 class="mini-heading">Corpus Class Distribution</h4>' +
      '<div class="verdict-top-badges">' + distHtml + "</div></div>";
  }

  /* ------------------------------------------------------------------------
     Modal Management
     ------------------------------------------------------------------------ */
  function openModal(modalId) {
    const el = document.getElementById(modalId);
    if (!el) return;
    el.classList.remove("hidden");
  }

  function closeModal(modalId) {
    const el = document.getElementById(modalId);
    if (!el) return;
    el.classList.add("hidden");
  }

  function closeAllModals() {
    closeModal("safetyGuideModal");
    closeModal("historyModal");
    closeModal("modelCardModal");
    closeModal("llmSettingsModal");
  }

  /* ------------------------------------------------------------------------
     Event Binding & Initialization
     ------------------------------------------------------------------------ */
  function bindEvents() {
    dom.themeToggleBtn.addEventListener("click", function () {
      const current = document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
      applyTheme(current === "dark" ? "light" : "dark");
    });

    dom.channelTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        setActiveChannel(tab.getAttribute("data-channel") || "auto");
      });
    });

    dom.toggleMetadataBtn.addEventListener("click", function () {
      syncMetadataVisibility(!state.metadataExpanded);
    });

    [dom.urlInput, dom.senderInput, dom.replyToInput, dom.subjectInput].forEach(function (input) {
      input.addEventListener("input", function () {
        syncMetadataVisibility(state.metadataExpanded);
      });
    });

    dom.contentInput.addEventListener("input", updateCharCounter);
    dom.contentInput.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        submitCurrentAnalysis();
      }
    });

    dom.pasteContentBtn.addEventListener("click", handleQuickPaste);

    dom.analyzeForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitCurrentAnalysis();
    });

    dom.clearFormBtn.addEventListener("click", clearForm);
    dom.copyReportBtn.addEventListener("click", copySafetyReport);

    dom.sampleFilterButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeSampleFilter = btn.getAttribute("data-sample-filter") || "all";
        dom.sampleFilterButtons.forEach(function (b) {
          b.classList.toggle("is-active", b === btn);
        });
        renderSamplesLibrary();
      });
    });

    // Result Tabs + Left/Right Arrow Keyboard Navigation
    dom.resultsTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        setActiveResultTab(tab.getAttribute("data-result-tab") || "summary", false);
      });
      tab.addEventListener("keydown", function (e) {
        const idx = RESULT_TAB_ORDER.indexOf(tab.getAttribute("data-result-tab"));
        if (idx < 0) return;
        if (e.key === "ArrowRight") {
          e.preventDefault();
          setActiveResultTab(RESULT_TAB_ORDER[(idx + 1) % RESULT_TAB_ORDER.length], true);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          setActiveResultTab(RESULT_TAB_ORDER[(idx - 1 + RESULT_TAB_ORDER.length) % RESULT_TAB_ORDER.length], true);
        } else if (e.key === "Home") {
          e.preventDefault();
          setActiveResultTab(RESULT_TAB_ORDER[0], true);
        } else if (e.key === "End") {
          e.preventDefault();
          setActiveResultTab(RESULT_TAB_ORDER[RESULT_TAB_ORDER.length - 1], true);
        }
      });
    });

    dom.toggleAllSectionsBtn.addEventListener("click", function () {
      state.showAllSections = !state.showAllSections;
      syncResultTabVisibility();
    });

    dom.findingsFilterButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.activeFindingSeverity = btn.getAttribute("data-finding-sev") || "all";
        syncFindingFilterPills();
        if (state.currentResult) {
          renderFindings(state.currentResult.findings);
        }
      });
    });

    dom.triageTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        state.activeTriageTab = tab.getAttribute("data-triage") || "viewed_only";
        if (state.currentResult && state.currentResult.guidance) {
          renderTriageTabsAndPanel(state.currentResult.guidance.damage_control || {});
        }
      });
    });

    dom.openGuideBtn.addEventListener("click", function () {
      openSafetyGuideModal("sms_dlt");
    });

    dom.openGuideFromCardsBtn.addEventListener("click", function () {
      let chapter = "sms_dlt";
      if (state.currentResult) {
        const msg = state.currentResult.messaging_analysis || {};
        const archetypes = (msg.scam_archetypes || []).join(" ").toLowerCase();
        if (archetypes.includes("digital arrest")) chapter = "digital_arrest";
        else if (msg.detected_platform === "whatsapp") chapter = "whatsapp_upi";
        else if (msg.detected_platform === "sms") chapter = "sms_dlt";
        else if (state.currentResult.primary_category === "fraudulent_website") chapter = "url_reading";
        else if (state.currentResult.primary_category === "suspicious_email") chapter = "email_bec";
      }
      openSafetyGuideModal(chapter);
    });

    dom.openHelplinesGuideBtn.addEventListener("click", function () {
      openSafetyGuideModal("helplines");
    });

    dom.openHistoryBtn.addEventListener("click", function () {
      renderHistoryLists();
      openModal("historyModal");
    });

    dom.clearHistorySidebarBtn.addEventListener("click", clearAllHistory);
    dom.clearHistoryModalBtn.addEventListener("click", clearAllHistory);
    dom.openModelCardBtn.addEventListener("click", openModelCardModal);

    dom.openSettingsBtn.addEventListener("click", function () {
      syncLlmSettingsUi();
      openModal("llmSettingsModal");
    });

    dom.llmSettingsForm.addEventListener("submit", function (e) {
      e.preventDefault();
      state.llmConfig = {
        provider: dom.llmProviderSelect.value || "none",
        api_key: dom.llmApiKeyInput.value || "",
        model: dom.llmModelInput.value || "",
        base_url: dom.llmBaseUrlInput.value || ""
      };
      saveLlmSettingsToSession();
      closeModal("llmSettingsModal");
    });

    dom.resetLlmSettingsBtn.addEventListener("click", function () {
      state.llmConfig = { provider: "none", api_key: "", model: "", base_url: "" };
      saveLlmSettingsToSession();
    });

    document.querySelectorAll("[data-close-modal]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        closeModal(btn.getAttribute("data-close-modal"));
      });
    });

    document.querySelectorAll(".modal-backdrop").forEach(function (backdrop) {
      backdrop.addEventListener("click", function (e) {
        if (e.target === backdrop) {
          backdrop.classList.add("hidden");
        }
      });
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        closeAllModals();
      }
    });
  }

  function init() {
    cacheDom();
    initTheme();
    loadLlmSettings();
    loadHistory();
    setActiveChannel("auto");
    updateCharCounter();
    syncMetadataVisibility(false);
    bindEvents();
    fetchHealth();
    fetchSamples();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
