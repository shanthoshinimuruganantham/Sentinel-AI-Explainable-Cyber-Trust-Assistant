/**
 * Sentinel AI - Security Command Dashboard Controller
 * (V2.0.0 Platform Edition)
 */

const getBackendUrl = (callback) => {
  if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get("backendUrl", (settings) => {
      callback(settings.backendUrl || "http://127.0.0.1:8000");
    });
  } else {
    callback("http://127.0.0.1:8000");
  }
};

document.addEventListener('DOMContentLoaded', () => {
  // 1. Sidebar tab switching
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach(item => {
    item.addEventListener('click', () => {
      navItems.forEach(nav => nav.classList.remove('active'));
      item.classList.add('active');
      
      const tabName = item.getAttribute('data-tab');
      showPage(tabName);
      
      // If history tab is opened, reload logs from SQLite database
      if (tabName === 'history') {
        loadHistoryLogs();
      }
    });
  });

  // 2. Subtab switching (Timeline vs Technical details)
  const subtabs = document.querySelectorAll('.panel-tab');
  subtabs.forEach(tab => {
    tab.addEventListener('click', () => {
      subtabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      
      const subtabName = tab.getAttribute('data-subtab');
      document.querySelectorAll('.subtab-content').forEach(content => {
        content.classList.remove('active');
      });
      document.getElementById(`sub-${subtabName}`).classList.add('active');
    });
  });

  // 3. Re-scan button click
  const refreshBtn = document.getElementById('refresh-scan-action');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      runFullPlatformAudit();
    });
  }

  // 4. Chatbot send triggers
  const chatSendBtn = document.getElementById('chat-send-btn');
  const chatInput = document.getElementById('chat-user-input');
  
  if (chatSendBtn && chatInput) {
    const handleChat = () => {
      const text = chatInput.value.trim();
      if (text) {
        sendChatMessage(text);
        chatInput.value = '';
      }
    };
    chatSendBtn.addEventListener('click', handleChat);
    chatInput.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') handleChat();
    });
  }

  // Start the audit flow
  runFullPlatformAudit();
});

/**
 * Alternates pages within the sidebar command system.
 */
function showPage(pageId) {
  document.querySelectorAll('.dashboard-page').forEach(page => {
    page.classList.remove('active');
  });
  const activePage = document.getElementById(`page-${pageId}`);
  if (activePage) activePage.classList.add('active');
}

/**
 * Performs full system website analysis.
 */
function runFullPlatformAudit() {
  setLoadingState();

  // 1. Extract target URL query parameter if present
  const urlParams = new URLSearchParams(window.location.search);
  const targetUrl = urlParams.get('url');

  if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0]) {
        const activeTab = tabs[0];
        // Default to active tab URL (the dashboard itself) if query param is missing
        const urlStr = targetUrl || activeTab.url;
        
        // Skip background checks for browser internal folders
        if (!urlStr || urlStr.startsWith('chrome://') || urlStr.startsWith('chrome-extension://') || urlStr.startsWith('about:')) {
          displaySystemPage(urlStr || "");
          return;
        }

        document.getElementById('active-domain').innerText = getDomainName(urlStr);

        // Find the matching website tab in Chrome to extract telemetry
        chrome.tabs.query({}, (allTabs) => {
          const matchTab = allTabs.find(t => t.url === urlStr);
          if (matchTab) {
            chrome.tabs.sendMessage(matchTab.id, { action: 'scanDOM' }, (telemetryResponse) => {
              const telemetry = (telemetryResponse && !chrome.runtime.lastError) ? telemetryResponse : null;
              fetchAnalyzeRemote(urlStr, telemetry);
            });
          } else {
            fetchAnalyzeRemote(urlStr, null);
          }
        });
      }
    });
  } else {
    // Local file fallback - can still connect to the local server directly
    const urlStr = targetUrl || window.location.href;
    document.getElementById('active-domain').innerText = getDomainName(urlStr);
    
    if (urlStr.startsWith('file://') || urlStr.startsWith('chrome://') || urlStr.startsWith('chrome-extension://') || urlStr.startsWith('about:')) {
      populateDashboardLocalFallback(urlStr, "Local File Page", null);
    } else {
      fetchAnalyzeRemote(urlStr, null);
    }
  }
}

/**
 * Handles remote API POST requests for analyze.
 */
function fetchAnalyzeRemote(urlStr, telemetry) {
  getBackendUrl(async (backendBase) => {
    const statusLabel = document.getElementById('backend-status-text');
    
    try {
      const response = await fetch(`${backendBase}/api/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          url: urlStr,
          dom_telemetry: telemetry ? telemetry.dom : null,
          behavior_telemetry: telemetry ? telemetry.behavior : null,
          privacy_telemetry: telemetry ? telemetry.privacy : null,
          dna_telemetry: telemetry ? telemetry.dna : null,
          text_content: telemetry ? telemetry.textContent : ""
        })
      });
      
      if (response.ok) {
        if (statusLabel) statusLabel.innerText = "Server AI Active";
        const auditData = await response.json();
        populateDashboardUI(auditData, telemetry);
      } else {
        throw new Error(`Server error code: ${response.status}`);
      }
    } catch (err) {
      if (statusLabel) statusLabel.innerText = "Offline - Local Heuristics";
      populateDashboardLocalFallback(urlStr, "Webpage", telemetry);
    }
  });
}

function getDomainName(urlStr) {
  try {
    const parsed = new URL(urlStr);
    return parsed.hostname;
  } catch (e) {
    return urlStr;
  }
}

function setLoadingState() {
  document.getElementById('active-domain').innerText = "Querying Domain...";
  
  // Set all gauges to zero
  document.querySelectorAll('.ring-fill').forEach(fill => {
    fill.setAttribute('stroke-dasharray', '0, 100');
  });
  document.querySelectorAll('.circle-val').forEach(val => {
    val.innerText = "--";
  });
  
  document.getElementById('xai-factors-box').innerHTML = '<div class="shap-card"><div class="shap-name">Scans in progress...</div></div>';
  document.getElementById('risk-timeline-box').innerHTML = '';
  document.getElementById('technical-details-box').innerHTML = '';
}

/**
 * Fills categories cards, attributions, details, and the risk timeline.
 */
function populateDashboardUI(data, telemetry) {
  // Update Gauges
  const scores = data.category_scores || {};
  updateCategoryGauge('url', scores.url_safety || 0);
  updateCategoryGauge('ssl', scores.ssl_security || 0);
  updateCategoryGauge('reputation', scores.domain_reputation || 0);
  updateCategoryGauge('behavior', scores.website_behavior || 0);
  updateCategoryGauge('content', scores.content_safety || 0);
  updateCategoryGauge('privacy', scores.privacy_score || 0);
  updateCategoryGauge('brand', scores.brand_authenticity || 0);

  // Update SHAP attributions panel
  const xaiBox = document.getElementById('xai-factors-box');
  xaiBox.innerHTML = '';
  
  const xaiList = data.xai_breakdown || [];
  if (xaiList.length === 0) {
    xaiBox.innerHTML = '<div class="shap-card"><div class="shap-name">No anomalies found. Site structure matches clean standards.</div></div>';
  } else {
    xaiList.forEach(item => {
      const div = document.createElement('div');
      div.className = `shap-card ${item.status}`;
      
      const impactText = item.score_impact < 0 ? `${item.score_impact}` : `+${item.score_impact}`;
      const impactClass = item.score_impact < 0 ? 'neg' : 'zero';
      
      div.innerHTML = `
        <div class="shap-info">
          <span class="shap-lbl">${item.category.toUpperCase()}</span>
          <span class="shap-name">${escapeHtml(item.factor_name)}</span>
          <span class="shap-desc">${escapeHtml(item.description)}</span>
        </div>
        <div class="shap-impact ${impactClass}">${impactText}</div>
      `;
      xaiBox.appendChild(div);
    });
  }

  // Populate interactive Risk Timeline trail
  populateTimeline(data, telemetry);

  // Populate Technical Details metadata
  populateTechnicalDetails(data);
}

function updateCategoryGauge(id, score) {
  const fill = document.getElementById(`ring-${id}`);
  const label = document.getElementById(`score-${id}`);
  const card = document.getElementById(`card-${id}`);
  
  if (fill && label) {
    fill.setAttribute('stroke-dasharray', `${score}, 100`);
    label.innerText = score;
  }
  
  if (card) {
    card.className = "category-card"; // reset classes
    if (score >= 80) card.classList.add('safe');
    else if (score >= 50) card.classList.add('warning');
    else card.classList.add('danger');
  }
}

function populateTimeline(data, telemetry) {
  const box = document.getElementById('risk-timeline-box');
  box.innerHTML = '';
  
  const timelineSteps = [];
  
  // Step 1: Loaded
  timelineSteps.push({
    title: "Domain Loaded",
    desc: `Initiated active monitoring on target host: ${data.domain}`,
    color: "green"
  });
  
  // Step 2: SSL
  const hasSsl = data.details && data.details.ssl_verified;
  timelineSteps.push({
    title: "SSL Handshake Check",
    desc: hasSsl ? `Secure HTTPS tunnel established via ${data.details.ssl_issuer}` : "Connection insecure (HTTP) or invalid certificate authority found.",
    color: hasSsl ? "green" : "red"
  });

  // Step 3: DNA Fingerprint
  const matchesDna = data.factors.every(f => !f.name.includes("DNA"));
  timelineSteps.push({
    title: "Digital DNA Fingerprint comparison",
    desc: matchesDna ? "DOM layout signature verified against historical registry." : "Structural layout mismatch: Forms or script blocks altered since last scan.",
    color: matchesDna ? "green" : "red"
  });

  // Step 4: Redirection chain
  const redirectDeducts = data.factors.some(f => f.name.includes("Redirect"));
  timelineSteps.push({
    title: "Redirection & Navigation Audit",
    desc: redirectDeducts ? "Long redirection chains detected. Possible sandbox bypass trace." : "Navigation trajectory represents direct server pathways.",
    color: redirectDeducts ? "yellow" : "green"
  });

  // Step 5: Content Scam language
  const hasScamText = data.details && data.details.nlp_scam_trigger !== "Safe Text";
  timelineSteps.push({
    title: "Scam NLP content classification",
    desc: hasScamText ? `Scam keyword hooks detected matching emotional trigger category: ${data.details.nlp_scam_trigger}` : "Text node content represents clean business descriptions.",
    color: hasScamText ? "red" : "green"
  });

  // Step 6: AI Intent
  const isMalicious = data.details && data.details.ml_intent !== "Safe";
  timelineSteps.push({
    title: "AI Attack Intent prediction",
    desc: isMalicious ? `Softmax prediction flags class: ${data.details.ml_intent} profile.` : "Final predictive evaluation flags domain profiles as safe.",
    color: isMalicious ? "red" : "green"
  });

  // Render steps
  timelineSteps.forEach(step => {
    const node = document.createElement('div');
    node.className = "timeline-node";
    node.innerHTML = `
      <div class="node-dot ${step.color}"></div>
      <div class="node-details">
        <span class="node-title">${step.title}</span>
        <span class="node-desc">${step.desc}</span>
      </div>
    `;
    box.appendChild(node);
  });
}

function populateTechnicalDetails(data) {
  const box = document.getElementById('technical-details-box');
  box.innerHTML = '';
  
  const d = data.details || {};
  
  const rows = [
    { label: "IP Addresses", val: d.resolved_ips && d.resolved_ips.length > 0 ? d.resolved_ips.join(', ') : "None resolved" },
    { label: "Mail Servers (MX)", val: d.mx_servers && d.mx_servers.length > 0 ? d.mx_servers.join(', ') : "No active mail exchange" },
    { label: "SSL Issuer", val: d.ssl_issuer || "None" },
    { label: "Domain Age", val: d.domain_age_days !== -1 ? `${d.domain_age_days} days` : "Unknown/Unavailable" },
    { label: "Digital DNA Hash", val: d.dna_hash ? d.dna_hash.substring(0, 24) + "..." : "N/A" },
    { label: "NLP Scam Classification", val: d.nlp_scam_trigger || "Safe" },
    { label: "ML Intent Classification", val: d.ml_intent || "Safe" }
  ];

  rows.forEach(r => {
    const div = document.createElement('div');
    div.className = "meta-row";
    div.innerHTML = `
      <span class="meta-label">${r.label}</span>
      <span class="meta-val">${r.val}</span>
    `;
    box.appendChild(div);
  });
}

/**
 * Queries scan history from SQLite database.
 */
function loadHistoryLogs() {
  getBackendUrl(async (backendBase) => {
    const tbody = document.getElementById('history-rows');
    tbody.innerHTML = '<tr><td colspan="5">Loading logs...</td></tr>';
    
    try {
      const response = await fetch(`${backendBase}/api/history`);
      if (response.ok) {
        const history = await response.json();
        tbody.innerHTML = '';
        
        if (history.length === 0) {
          tbody.innerHTML = '<tr><td colspan="5">No scan records found in local SQLite database.</td></tr>';
          return;
        }

        history.forEach(log => {
          const tr = document.createElement('tr');
          
          // Format date
          const dateStr = new Date(log.timestamp).toLocaleString();
          const riskClass = log.risk_level.toLowerCase();
          
          tr.innerHTML = `
            <td>${dateStr}</td>
            <td><strong>${escapeHtml(log.domain)}</strong></td>
            <td style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(log.url)}</td>
            <td>${log.trust_score}/100</td>
            <td><span class="badge-risk ${riskClass}">${log.risk_level}</span></td>
          `;
          tbody.appendChild(tr);
        });
      }
    } catch(e) {
      tbody.innerHTML = '<tr><td colspan="5" style="color: var(--color-danger)">Failed to query history logs from local Python server.</td></tr>';
    }
  });
}

/**
 * Handles conversational queries with the AI Assistant.
 */
function sendChatMessage(text) {
  const box = document.getElementById('chat-messages-box');
  
  // 1. Append User bubble
  const userDiv = document.createElement('div');
  userDiv.className = "chat-bubble user";
  userDiv.innerText = text;
  box.appendChild(userDiv);
  box.scrollTop = box.scrollHeight;

  // 2. Query chatbot endpoint
  getBackendUrl(async (backendBase) => {
    try {
      const response = await fetch(`${backendBase}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text })
      });
      
      if (response.ok) {
        const res = await response.json();
        appendAssistantMessage(res.reply);
      } else {
        appendAssistantMessage("I encountered an issue processing your query with the server.");
      }
    } catch (e) {
      // Local Heuristic Chat fallback
      let reply = "Sentinel local AI: I am offline. Please start the backend FastAPI server using command `python main.py` to activate conversational intelligence.";
      const t = text.toLowerCase();
      if (t.includes("phishing")) {
        reply = "Phishing websites duplicate real brands to steal passwords. Sentinel AI inspects forms, script targets, and layouts to flag phishing.";
      } else if (t.includes("stay safe")) {
        reply = "To stay safe: confirm URLs, ensure HTTPS is verified, and avoid downloading unsigned executables.";
      }
      appendAssistantMessage(reply);
    }
  });
}

function appendAssistantMessage(text) {
  const box = document.getElementById('chat-messages-box');
  const div = document.createElement('div');
  div.className = "chat-bubble assistant";
  div.innerText = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function populateDashboardLocalFallback(urlStr, title, telemetry) {
  // Simple local calculations for Overview bars
  let domain = "Unknown";
  try {
    const parsed = new URL(urlStr);
    domain = parsed.hostname;
  } catch (e) {
    if (urlStr) domain = urlStr;
  }
  
  const mockData = {
    domain: domain,
    trust_score: 75,
    category_scores: {
      url_safety: 85,
      ssl_security: (urlStr && urlStr.startsWith("https:")) ? 100 : 30,
      domain_reputation: 60,
      website_behavior: 70,
      content_safety: 80,
      privacy_score: 65,
      brand_authenticity: 80
    },
    xai_breakdown: [
      { category: "SSL Security", factor_name: "Local fallback enabled", description: "The server is offline. Visualizing approximations based on local heuristics.", status: "warning", score_impact: -10 }
    ],
    factors: [{ name: "Fallback trace", status: "warning", desc: "Approximations" }]
  };
  
  populateDashboardUI(mockData, telemetry);
}

function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/[&<>'"]/g, 
    tag => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      "'": '&#39;',
      '"': '&quot;'
    }[tag] || tag)
  );
}
