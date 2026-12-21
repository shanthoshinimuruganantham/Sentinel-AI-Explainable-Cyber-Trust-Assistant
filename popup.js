/**
 * Sentinel AI - Explainable Cyber Trust Assistant
 * Popup Logic Controller (V2.0.0 Platform Edition)
 */

document.addEventListener('DOMContentLoaded', () => {
  initAnalysis();
  
  // Setup rescan button listener
  const rescanBtn = document.getElementById('rescan-btn');
  if (rescanBtn) {
    rescanBtn.addEventListener('click', () => {
      const svgIcon = rescanBtn.querySelector('svg');
      if (svgIcon) {
        svgIcon.style.transition = 'transform 0.6s ease';
        svgIcon.style.transform = 'rotate(360deg)';
        setTimeout(() => { svgIcon.style.transform = 'rotate(0deg)'; }, 600);
      }
      initAnalysis();
    });
  }

  // Setup dashboard buttons listeners
  const openDashboardBtn = document.getElementById('open-dashboard-btn');
  const launchDashboardAction = document.getElementById('launch-dashboard-action');
  
  const launchDashboard = () => {
    if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.create) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const urlStr = (tabs && tabs[0]) ? tabs[0].url : '';
        chrome.tabs.create({ url: 'dashboard.html?url=' + encodeURIComponent(urlStr) });
      });
    } else {
      window.open('dashboard.html?url=' + encodeURIComponent(window.location.href));
    }
  };
  
  if (openDashboardBtn) openDashboardBtn.addEventListener('click', launchDashboard);
  if (launchDashboardAction) launchDashboardAction.addEventListener('click', launchDashboard);
});

function initAnalysis() {
  showLoading();
  
  if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0]) {
        const activeTab = tabs[0];
        const urlStr = activeTab.url;

        if (!urlStr || urlStr.startsWith('chrome://') || urlStr.startsWith('chrome-extension://') || urlStr.startsWith('about:')) {
          displaySystemPage(urlStr || "");
          return;
        }

        // Query the content script for deep DOM, privacy, behavior, and text telemetry
        chrome.tabs.sendMessage(activeTab.id, { action: 'scanDOM' }, (telemetryResponse) => {
          const telemetry = (telemetryResponse && !chrome.runtime.lastError) ? telemetryResponse : null;
          
          // Send gathered data to background.js for FastAPI analysis
          chrome.runtime.sendMessage(
            { 
              action: 'analyzeUrlRemote', 
              url: urlStr, 
              domTelemetry: telemetry ? telemetry.dom : null,
              behaviorTelemetry: telemetry ? telemetry.behavior : null,
              privacyTelemetry: telemetry ? telemetry.privacy : null,
              dnaTelemetry: telemetry ? telemetry.dna : null,
              textContent: telemetry ? telemetry.textContent : ""
            },
            (response) => {
              if (response && response.success && response.data) {
                loggerInfo("Remote analysis successful", response.data);
                
                const backendStatus = document.getElementById('backend-status');
                if (backendStatus) backendStatus.innerText = 'Platform AI Online';
                
                const result = response.data;
                const isHttps = result.details ? result.details.ssl_verified : result.url.startsWith('https:');
                
                updateUI(activeTab.title, result.domain, result.trust_score, isHttps, result.category_scores, result.details);
              } else {
                loggerInfo("Local fallback mode triggered", response?.error);
                
                const backendStatus = document.getElementById('backend-status');
                if (backendStatus) backendStatus.innerText = 'Local Heuristic Mode';
                
                runLocalFallback(urlStr, activeTab.title || 'Webpage', telemetry);
              }
            }
          );
        });
      } else {
        showError('Unable to access tab information.');
      }
    });
  } else {
    // Falls back in mock environments
    const mockUrl = window.location.href;
    runLocalFallback(mockUrl, document.title || 'Local Test Page', null);
  }
}

function showLoading() {
  document.getElementById('site-name').innerText = 'Auditing...';
  document.getElementById('site-url').innerText = 'Querying website telemetry...';
  document.getElementById('score-num').innerText = '--';
  document.getElementById('status-val').innerText = 'Analyzing';
  document.getElementById('intent-val').innerText = 'Intent: Scanning...';
  
  // Reset score ring
  const scoreRing = document.getElementById('score-ring');
  if (scoreRing) {
    scoreRing.style.strokeDashoffset = '251.2';
  }
  
  // Reset preview bars
  document.getElementById('bar-url').style.width = '0%';
  document.getElementById('bar-ssl').style.width = '0%';
  document.getElementById('bar-behavior').style.width = '0%';
  document.getElementById('bar-brand').style.width = '0%';
  
  const container = document.body;
  container.className = ''; 
}

function showError(message) {
  document.getElementById('site-name').innerText = 'Scan Blocked';
  document.getElementById('site-url').innerText = message;
}

function displaySystemPage(urlStr) {
  const container = document.body;
  container.className = 'safe-theme theme-applied';
  
  document.getElementById('site-name').innerText = 'Protected System Page';
  document.getElementById('site-url').innerText = urlStr.substring(0, 40) + '...';
  document.getElementById('score-num').innerText = '100';
  document.getElementById('status-val').innerText = 'System Safe';
  document.getElementById('intent-val').innerText = 'Intent: Safe Web Operations';
  
  const scoreRing = document.getElementById('score-ring');
  if (scoreRing) scoreRing.style.strokeDashoffset = '0';
  
  const protocolBadge = document.getElementById('protocol-badge');
  protocolBadge.className = 'protocol-badge https';
  protocolBadge.innerText = 'SECURE';

  // Set all bars to 100%
  document.getElementById('bar-url').style.width = '100%';
  document.getElementById('bar-ssl').style.width = '100%';
  document.getElementById('bar-behavior').style.width = '100%';
  document.getElementById('bar-brand').style.width = '100%';
  
  const backendStatus = document.getElementById('backend-status');
  if (backendStatus) backendStatus.innerText = 'Platform Safe';
}

function updateUI(title, domain, score, isHttps, category_scores, details) {
  document.getElementById('site-name').innerText = title || domain;
  document.getElementById('site-url').innerText = domain;

  // Protocol Badge
  const protocolBadge = document.getElementById('protocol-badge');
  if (isHttps) {
    protocolBadge.className = 'protocol-badge https';
    protocolBadge.innerText = 'HTTPS';
  } else {
    protocolBadge.className = 'protocol-badge http';
    protocolBadge.innerText = 'HTTP';
  }

  // Trust Score
  document.getElementById('score-num').innerText = score;
  const scoreRing = document.getElementById('score-ring');
  if (scoreRing) {
    const circumference = 251.2;
    const offset = circumference - (score / 100) * circumference;
    scoreRing.style.strokeDashoffset = offset;
  }

  // Intent Display
  if (details && details.ml_intent) {
    document.getElementById('intent-val').innerText = `Intent: ${details.ml_intent}`;
  }

  // Theme styling
  let themeClass = 'safe-theme';
  let riskText = 'Safe';
  if (score < 50) {
    themeClass = 'danger-theme';
    riskText = 'Dangerous';
  } else if (score < 80) {
    themeClass = 'warning-theme';
    riskText = 'Suspicious';
  }
  
  document.body.className = `${themeClass} theme-applied`;
  document.getElementById('status-val').innerText = riskText;

  // Update Category progress bars
  if (category_scores) {
    document.getElementById('bar-url').style.width = `${category_scores.url_safety}%`;
    document.getElementById('bar-ssl').style.width = `${category_scores.ssl_security}%`;
    document.getElementById('bar-behavior').style.width = `${category_scores.website_behavior}%`;
    document.getElementById('bar-brand').style.width = `${category_scores.brand_authenticity}%`;
  }
}

function runLocalFallback(urlStr, pageTitle, telemetry) {
  try {
    const url = new URL(urlStr);
    const domain = url.hostname;
    const isHttps = url.protocol === 'https:';
    
    // Default fallback scores calculation
    let url_score = 100;
    let ssl_score = isHttps ? 100 : 30;
    let behave_score = 100;
    let brand_score = 100;
    
    if (urlStr.length > 75) url_score -= 20;
    if (domain.split('.').length > 3) url_score -= 15;
    if (domain.includes('-')) url_score -= 10;
    
    if (telemetry && telemetry.dom) {
      if (telemetry.dom.detectedBrandImpersonation) brand_score -= 50;
      if (telemetry.dom.hiddenIframesCount > 0) behave_score -= (telemetry.dom.hiddenIframesCount * 20);
      if (telemetry.dom.insecurePasswordForm) ssl_score -= 20;
    }
    
    url_score = Math.max(0, url_score);
    ssl_score = Math.max(0, ssl_score);
    behave_score = Math.max(0, behave_score);
    brand_score = Math.max(0, brand_score);
    
    const aggregatedScore = int((url_score + ssl_score + behave_score + brand_score) / 4.0);
    const category_scores = {
      "url_safety": url_score,
      "ssl_security": ssl_score,
      "website_behavior": behave_score,
      "brand_authenticity": brand_score
    };
    
    const mockDetails = {
      "ml_intent": aggregatedScore >= 80 ? "Safe" : "Suspicious"
    };
    
    updateUI(pageTitle, domain, aggregatedScore, isHttps, category_scores, mockDetails);
    
  } catch (error) {
    showError('Invalid Page Context');
  }
}

function int(val) {
  return Math.floor(val);
}

function loggerInfo(msg, data) {
  console.log(`Sentinel AI [Logger]: ${msg}`, data);
}
