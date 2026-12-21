/**
 * Sentinel AI - Explainable Cyber Trust Assistant
 * Background Service Worker (V2.0.0 Platform Edition)
 */

// Memory storage to track redirect hops per tab ID
const redirectChains = {};

// Initialize defaults
if (chrome.runtime && chrome.runtime.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    console.log("Sentinel AI Service Worker Activated.");
    chrome.storage.local.set({
      backendUrl: "http://127.0.0.1:8000",
      blockList: []
    });
  });
}

// 1. Listen to Redirect Hops
if (chrome.webNavigation && chrome.webNavigation.onBeforeRedirect && chrome.webNavigation.onCompleted) {
  chrome.webNavigation.onBeforeRedirect.addListener((details) => {
    // Only monitor main frame navigation
    if (details.frameId === 0) {
      const tabId = details.tabId;
      if (!redirectChains[tabId]) {
        redirectChains[tabId] = [];
      }
      // Record redirected URLs
      redirectChains[tabId].push(details.redirectUrl);
    }
  });

  // Clear redirect chain memory when navigation completes or fails
  chrome.webNavigation.onCompleted.addListener((details) => {
    if (details.frameId === 0) {
      // Keep it briefly for querying, then flush on tab close/updates
    }
  });
}

// 2. Main Message Router
if (chrome.runtime && chrome.runtime.onMessage) {
  chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'analyzeUrlRemote') {
      const tabId = sender.tab ? sender.tab.id : null;
      let chainLength = 1;
      
      if (tabId && redirectChains[tabId]) {
        chainLength += redirectChains[tabId].length;
        // Flush redirect count after scoring
        delete redirectChains[tabId];
      }
      
      // Inject redirect length into behavior telemetry payload
      if (request.behaviorTelemetry) {
        request.behaviorTelemetry.redirectChainLength = chainLength;
      } else {
        request.behaviorTelemetry = { redirectChainLength: chainLength };
      }
      
      fetchRemoteAnalysis(request)
        .then(result => sendResponse({ success: true, data: result }))
        .catch(err => sendResponse({ success: false, error: err.message }));
        
      return true; // Keep async channel open
    }
  });
}

/**
 * Sends unified telemetry request to FastAPI endpoint.
 */
async function fetchRemoteAnalysis(request) {
  const settings = await chrome.storage.local.get("backendUrl");
  const backendBase = settings.backendUrl || "http://127.0.0.1:8000";
  
  const response = await fetch(`${backendBase}/api/analyze`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      url: request.url,
      dom_telemetry: request.domTelemetry,
      behavior_telemetry: request.behaviorTelemetry,
      privacy_telemetry: request.privacyTelemetry,
      dna_telemetry: request.dnaTelemetry,
      text_content: request.textContent
    })
  });
  
  if (!response.ok) {
    throw new Error(`Server returned code: ${response.status}`);
  }
  return await response.json();
}

// 3. Intercept & Scan Downloads (Download Safety Scanner)
if (chrome.downloads && chrome.downloads.onCreated) {
  chrome.downloads.onCreated.addListener((downloadItem) => {
    console.log("Download Intercepted:", downloadItem.filename);
    
    chrome.storage.local.get("backendUrl", async (settings) => {
      const backendBase = settings.backendUrl || "http://127.0.0.1:8000";
      
      try {
        const response = await fetch(`${backendBase}/api/scan-download`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            filename: downloadItem.filename,
            download_url: downloadItem.url,
            mime_type: downloadItem.mime,
            file_size: downloadItem.fileSize
          })
        });
        
        if (response.ok) {
          const scanResult = await response.json();
          
          if (scanResult.threat_level === "Dangerous") {
            // Block/Cancel the download
            chrome.downloads.cancel(downloadItem.id, () => {
              console.log(`Cancelled dangerous download: ${downloadItem.filename}`);
              
              // Show alert notification
              chrome.notifications.create("download_blocked", {
                type: "basic",
                iconUrl: "icons/icon128.png",
                title: "Sentinel AI: Malware Blocked",
                message: `Blocked download of: ${downloadItem.filename}. Reason: Flagged by Threat Intel.`,
                priority: 2
              });
            });
          } else if (scanResult.threat_level === "Suspicious") {
            // Show alert warning without blocking
            chrome.notifications.create("download_warning", {
              type: "basic",
              iconUrl: "icons/icon128.png",
              title: "Sentinel AI: Security Warning",
              message: `Warning: ${downloadItem.filename} is an executable or archive with suspicious traits. Proceed with caution.`,
              priority: 1
            });
          }
        }
      } catch (e) {
        console.warn("Failed to check download safety with remote server.", e);
      }
    });
  });
}
