/**
 * Sentinel AI - Explainable Cyber Trust Assistant
 * Content Script (Webpage Telemetry & DOM Auditor)
 */

console.log("Sentinel AI DOM Telemetry Auditor Activated.");

// List of common third-party tracking domain segments
const TRACKER_DOMAINS = [
  "google-analytics.com", "googletagmanager.com", "doubleclick.net",
  "facebook.net", "facebook.com/tr", "scorecardresearch.com", 
  "adnxs.com", "quantserve.com", "hotjar.com", "mixpanel.com"
];

// List of sensitive input names/types
const SENSITIVE_INPUT_KEYWORDS = [
  "card", "cvv", "ssn", "socialsecurity", "passport", "bank", 
  "credit", "identity", "phone", "mobile", "billing"
];

// Listen for messages from popup or background service worker
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'scanDOM') {
    try {
      const telemetry = compilePageTelemetry();
      sendResponse(telemetry);
    } catch (e) {
      console.error("Sentinel AI telemetry compilation failed:", e);
      sendResponse({ error: e.message });
    }
  }
  return true; // Keep channel open
});

/**
 * Orchestrates full telemetry collection across DOM, DNA, Privacy, Behavior, and text blocks.
 */
function compilePageTelemetry() {
  const dom = inspectDOM();
  const privacy = inspectPrivacy();
  const dna = inspectDNA();
  const behavior = inspectBehavior();
  const textContent = extractVisibleText();
  
  return {
    dom,
    privacy,
    dna,
    behavior,
    textContent
  };
}

function inspectDOM() {
  const result = {
    formsCount: 0,
    inputsCount: 0,
    hasPasswordForms: false,
    insecurePasswordForm: false,
    detectedBrandImpersonation: false,
    mixedContentCount: 0,
    formStructures: []
  };

  const forms = document.querySelectorAll("form");
  result.formsCount = forms.length;
  
  forms.forEach(form => {
    const pwInputs = form.querySelectorAll("input[type='password']");
    if (pwInputs.length > 0) {
      result.hasPasswordForms = true;
      
      const action = form.getAttribute("action") || "";
      const currentProtocol = window.location.protocol;
      
      if (currentProtocol === "http:" || (action.startsWith("http:") && !action.startsWith("https:"))) {
        result.insecurePasswordForm = true;
      }
    }
    
    // Track form inputs configuration (types lists)
    const inputs = form.querySelectorAll("input");
    inputs.forEach(inp => {
      const typeAttr = inp.getAttribute("type") || "text";
      result.formStructures.push(typeAttr);
    });
  });

  const allInputs = document.querySelectorAll("input");
  result.inputsCount = allInputs.length;

  // Brand Impersonation Audit
  const title = (document.title || "").toLowerCase();
  const host = window.location.hostname.toLowerCase();
  const brandKeywords = ["google", "microsoft", "paypal", "netflix", "chase", "bankofamerica", "amazon", "facebook"];
  
  for (const brand of brandKeywords) {
    if (title.includes(brand) && !host.includes(brand)) {
      result.detectedBrandImpersonation = true;
      break;
    }
  }

  // Mixed Content count (active resources over http:// on an https:// page)
  if (window.location.protocol === "https:") {
    const scripts = document.querySelectorAll("script[src^='http://']");
    const images = document.querySelectorAll("img[src^='http://']");
    const iframes = document.querySelectorAll("iframe[src^='http://']");
    result.mixedContentCount = scripts.length + images.length + iframes.length;
  }

  return result;
}

function inspectPrivacy() {
  const result = {
    cookiesCount: 0,
    thirdPartyTrackers: 0,
    fingerprintingDetected: false,
    hasPrivacyPolicy: false,
    sensitiveInputsFound: false
  };

  // Count cookies
  try {
    const cookieString = document.cookie || "";
    result.cookiesCount = cookieString ? cookieString.split(";").length : 0;
  } catch (e) {
    // Cookie reading restricted on this host
  }

  // Count Tracker Scripts
  const scripts = document.querySelectorAll("script[src]");
  scripts.forEach(s => {
    const src = s.getAttribute("src") || "";
    if (TRACKER_DOMAINS.some(domain => src.toLowerCase().includes(domain))) {
      result.thirdPartyTrackers++;
    }
  });

  // Verify Privacy policy links
  const links = document.querySelectorAll("a");
  links.forEach(a => {
    const text = (a.innerText || "").toLowerCase();
    const href = (a.getAttribute("href") || "").toLowerCase();
    if (
      text.includes("privacy") || 
      text.includes("policy") || 
      href.includes("privacy") || 
      href.includes("terms")
    ) {
      result.hasPrivacyPolicy = true;
    }
  });

  // Check for sensitive forms fields
  const inputs = document.querySelectorAll("input");
  inputs.forEach(inp => {
    const name = (inp.getAttribute("name") || "").toLowerCase();
    const id = (inp.getAttribute("id") || "").toLowerCase();
    const placeholder = (inp.getAttribute("placeholder") || "").toLowerCase();
    
    if (
      SENSITIVE_INPUT_KEYWORDS.some(kw => 
        name.includes(kw) || id.includes(kw) || placeholder.includes(kw)
      )
    ) {
      result.sensitiveInputsFound = true;
    }
  });

  // Monitor Canvas Fingerprinting calls (Canvas calls in window properties)
  // Simple heuristic checks: search script codes for canvas drawing calls
  const inlineScripts = document.querySelectorAll("script:not([src])");
  inlineScripts.forEach(s => {
    const txt = s.innerText || "";
    if (txt.includes("getImageData") || txt.includes("toDataURL")) {
      result.fingerprintingDetected = true;
    }
  });

  return result;
}

function inspectDNA() {
  const result = {
    formsCount: document.querySelectorAll("form").length,
    scriptsCount: document.querySelectorAll("script").length,
    inputsCount: document.querySelectorAll("input").length,
    hiddenIframesCount: 0,
    externalScriptDomains: [],
    formStructures: []
  };

  // Gather hidden frames
  const iframes = document.querySelectorAll("iframe");
  iframes.forEach(f => {
    const style = window.getComputedStyle(f);
    const isHidden = 
      style.display === "none" || 
      style.visibility === "hidden" || 
      style.opacity === "0" ||
      f.width === "0" || 
      f.height === "0" ||
      parseInt(style.width) === 0 || 
      parseInt(style.height) === 0;
      
    if (isHidden) {
      result.hiddenIframesCount++;
    }
  });

  // Collect script domain segments
  const scripts = document.querySelectorAll("script[src]");
  scripts.forEach(s => {
    try {
      const src = s.getAttribute("src") || "";
      if (src.startsWith("http://") || src.startsWith("https://")) {
        const url = new URL(src);
        result.externalScriptDomains.push(url.hostname);
      }
    } catch(e) {}
  });
  
  result.externalScriptDomains = [...new Set(result.externalScriptDomains)];

  // Form input configurations list
  const inputs = document.querySelectorAll("form input");
  inputs.forEach(inp => {
    result.formStructures.push(inp.getAttribute("type") || "text");
  });

  return result;
}

function inspectBehavior() {
  const result = {
    hiddenIframesCount: 0,
    scriptUrls: [],
    inlineScriptsText: [],
    permissionsRequested: [],
    qrImageSources: []
  };

  // 1. Gather script URLs & first 200 chars of inline code blocks
  const scripts = document.querySelectorAll("script");
  scripts.forEach(s => {
    const src = s.getAttribute("src");
    if (src) {
      result.scriptUrls.push(src);
    } else {
      const txt = s.innerText || "";
      if (txt.trim()) {
        result.inlineScriptsText.push(txt.substring(0, 200));
      }
    }
  });

  // 2. Scan for hidden iframes
  const iframes = document.querySelectorAll("iframe");
  iframes.forEach(f => {
    const style = window.getComputedStyle(f);
    const isHidden = 
      style.display === "none" || 
      style.visibility === "hidden" || 
      f.width === "0" || 
      f.height === "0";
    if (isHidden) {
      result.hiddenIframesCount++;
    }
  });

  // 3. Scan for visual image files (QR Code candidate nodes)
  const images = document.querySelectorAll("img");
  images.forEach(img => {
    const src = img.getAttribute("src") || "";
    const w = img.width || 0;
    const h = img.height || 0;
    
    // Filter out pixel trackers (keep images size > 60px)
    if (src && (w > 60 || h > 60)) {
      if (src.startsWith("http") || src.startsWith("data:image/")) {
        result.qrImageSources.push(src);
      }
    }
  });

  return result;
}

function extractVisibleText() {
  // Grab the first 2500 characters of text content to run scam language NLP
  try {
    const bodyText = document.body.innerText || document.body.textContent || "";
    // Clean whitespaces
    const cleaned = bodyText.replace(/\s+/g, " ").trim();
    return cleaned.substring(0, 2500);
  } catch (e) {
    return "";
  }
}
