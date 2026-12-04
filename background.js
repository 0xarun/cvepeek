// Background service worker for CVE Lookup Edge Extension

const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const CVE_ORG_BASE_URL = 'https://cveawg.mitre.org/api/cve';
const API_TIMEOUT = 10000;

// Create context menu on install
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'lookup-cve',
    title: 'CVEPeek: Lookup Details',
    contexts: ['selection'],
    documentUrlPatterns: ['<all_urls>']
  });
  console.log('CVEPeek: Context menu created');
});

// Also create on startup (in case install event didn't fire)
chrome.runtime.onStartup.addListener(() => {
  chrome.contextMenus.create({
    id: 'lookup-cve',
    title: 'CVEPeek: Lookup Details',
    contexts: ['selection'],
    documentUrlPatterns: ['<all_urls>']
  });
  console.log('CVEPeek: Context menu created on startup');
});

// Handle context menu click - store CVE and open extension popup
chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  console.log('CVEPeek: Context menu clicked', info);
  
  if (info.menuItemId === 'lookup-cve' && info.selectionText) {
    const cveId = info.selectionText.trim().toUpperCase();
    console.log('CVEPeek: Selected text:', cveId);
    
    // Validate CVE format
    if (!/^CVE-\d{4}-\d{4,}$/.test(cveId)) {
      console.log('CVEPeek: Invalid CVE format');
      return;
    }

    // Store CVE ID for popup to read (use local storage as session may not be available in SW)
    await chrome.storage.local.set({ 'cvepeek-pending': cveId });
    console.log('CVEPeek: Stored CVE, opening popup');
    
    // Open the extension's own popup (attached to toolbar icon)
    try {
      await chrome.action.openPopup();
      console.log('CVEPeek: Popup opened successfully');
    } catch (error) {
      console.log('CVEPeek: Could not open popup:', error);
      // Fallback: create a popup window
      const popupUrl = chrome.runtime.getURL('popup.html') + `?cve=${encodeURIComponent(cveId)}`;
      chrome.windows.create({
        url: popupUrl,
        type: 'popup',
        width: 400,
        height: 500
      });
    }
  }
});

// Fetch CVE details from NVD
async function fetchFromNVD(cveId) {
  const url = `${NVD_BASE_URL}?cveId=${cveId}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_TIMEOUT);
  
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'Edge-CVE-Lookup/1.0'
      }
    });
    
    if (!response.ok) {
      throw new Error(`NVD API error: ${response.status}`);
    }
    
    const data = await response.json();
    
    if (!data.vulnerabilities || data.vulnerabilities.length === 0) {
      throw new Error('CVE not found in NVD');
    }
    
    return parseNVDResponse(data.vulnerabilities[0].cve, cveId);
  } finally {
    clearTimeout(timeoutId);
  }
}

// Fetch CVE details from CVE.org
async function fetchFromCVEOrg(cveId) {
  const url = `${CVE_ORG_BASE_URL}/${cveId}`;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_TIMEOUT);
  
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'Accept': 'application/json',
        'User-Agent': 'Edge-CVE-Lookup/1.0'
      }
    });
    
    if (!response.ok) {
      throw new Error(`CVE.org API error: ${response.status}`);
    }
    
    const data = await response.json();
    return parseCVEOrgResponse(data, cveId);
  } finally {
    clearTimeout(timeoutId);
  }
}

// Parse NVD API response
function parseNVDResponse(vuln, cveId) {
  const descriptions = vuln.descriptions || [];
  const englishDesc = descriptions.find(d => d.lang === 'en') || descriptions[0];
  const description = englishDesc?.value || 'No description available';
  
  const published = vuln.published ? new Date(vuln.published).toLocaleDateString() : 'Unknown';
  const lastModified = vuln.lastModified ? new Date(vuln.lastModified).toLocaleDateString() : 'Unknown';
  
  // Extract CVSS metrics
  let severity = 'Unknown';
  let cvssScore = null;
  let vectorString = '';
  
  const metrics = vuln.metrics || {};
  const cvssV31 = metrics.cvssMetricV31?.[0]?.cvssData;
  const cvssV30 = metrics.cvssMetricV30?.[0]?.cvssData;
  const cvssV2 = metrics.cvssMetricV2?.[0]?.cvssData;
  const cvssData = cvssV31 || cvssV30 || cvssV2;
  
  if (cvssData) {
    severity = cvssData.baseSeverity || 'Unknown';
    cvssScore = cvssData.baseScore || null;
    vectorString = cvssData.vectorString || '';
  }
  
  // Extract products and versions
  const products = new Set();
  const versions = new Set();
  
  const configurations = vuln.configurations || [];
  for (const config of configurations) {
    const nodes = config.nodes || [];
    for (const node of nodes) {
      const cpeMatches = node.cpeMatch || [];
      for (const cpe of cpeMatches) {
        if (cpe.vulnerable) {
          const cpeParts = cpe.criteria.split(':');
          if (cpeParts.length >= 5) {
            const vendor = cpeParts[3];
            const product = cpeParts[4];
            const version = cpeParts[5];
            
            if (vendor && product) products.add(`${vendor}/${product}`);
            if (version && version !== '*') versions.add(version);
          }
        }
      }
    }
  }
  
  const references = (vuln.references || []).map(ref => ref.url).filter(Boolean);
  
  return {
    id: cveId,
    published,
    lastModified,
    description,
    severity,
    cvssScore,
    vectorString,
    products: Array.from(products),
    versions: Array.from(versions),
    references,
    source: 'NVD'
  };
}

// Parse CVE.org API response
function parseCVEOrgResponse(data, cveId) {
  const containers = data.containers || {};
  const cna = containers.cna || {};
  const adp = containers.adp || [];
  
  const descriptions = cna.descriptions || [];
  const englishDesc = descriptions.find(d => d.lang === 'en') || descriptions[0];
  const description = englishDesc?.value || 'No description available';
  
  const published = cna.datePublished ? new Date(cna.datePublished).toLocaleDateString() : 'Unknown';
  const lastModified = data.cveMetadata?.dateUpdated ? new Date(data.cveMetadata.dateUpdated).toLocaleDateString() : 'Unknown';
  
  let severity = 'Unknown';
  let cvssScore = null;
  let vectorString = '';
  
  for (const adpEntry of adp) {
    const metrics = adpEntry.metrics || [];
    for (const metric of metrics) {
      const cvss = metric.cvssV3_1 || metric.cvssV3_0 || metric.cvssV2;
      if (cvss) {
        severity = cvss.baseSeverity || 'Unknown';
        cvssScore = cvss.baseScore || null;
        vectorString = cvss.vectorString || '';
        break;
      }
    }
    if (severity !== 'Unknown') break;
  }
  
  const products = new Set();
  const versions = new Set();
  
  const affected = cna.affected || [];
  for (const item of affected) {
    if (item.vendor && item.product) {
      products.add(`${item.vendor}/${item.product}`);
    }
    const itemVersions = item.versions || [];
    for (const version of itemVersions) {
      if (version.version && version.status === 'affected') {
        versions.add(version.version);
      }
    }
  }
  
  const references = (cna.references || []).map(ref => ref.url).filter(Boolean);
  
  return {
    id: cveId,
    published,
    lastModified,
    description,
    severity,
    cvssScore,
    vectorString,
    products: Array.from(products),
    versions: Array.from(versions),
    references,
    source: 'CVE.org'
  };
}

// Main fetch function with fallback
async function fetchCVEDetails(cveId) {
  try {
    return await fetchFromNVD(cveId);
  } catch (nvdError) {
    console.log('NVD fetch failed, trying CVE.org:', nvdError);
    try {
      return await fetchFromCVEOrg(cveId);
    } catch (cveOrgError) {
      throw new Error(`Both APIs failed. NVD: ${nvdError.message}. CVE.org: ${cveOrgError.message}`);
    }
  }
}

// Listen for messages from side panel
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'FETCH_CVE') {
    fetchCVEDetails(message.cveId)
      .then(details => sendResponse({ success: true, data: details }))
      .catch(error => sendResponse({ success: false, error: error.message }));
    return true; // Async response
  }
});