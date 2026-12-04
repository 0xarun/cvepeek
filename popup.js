// Popup script for CVEPeek Edge Extension
// Reads CVE from storage (set by context menu click)

const severityColors = {
  'CRITICAL': '#f85149',
  'HIGH': '#d29922',
  'MEDIUM': '#a371f7',
  'LOW': '#3fb950',
  'NONE': '#8b949e',
  'UNKNOWN': '#8b949e'
};

function getSeverityColor(severity) {
  return severityColors[severity?.toUpperCase()] || severityColors.UNKNOWN;
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

async function loadCVEDetails(cveId) {
  const loadingEl = document.getElementById('loading');
  const errorEl = document.getElementById('error');
  const contentEl = document.getElementById('content');
  const emptyStateEl = document.getElementById('emptyState');
  
  try {
    // Request CVE details from background script
    const response = await chrome.runtime.sendMessage({
      type: 'FETCH_CVE',
      cveId: cveId
    });
    
    loadingEl.style.display = 'none';
    
    if (!response.success) {
      throw new Error(response.error || 'Failed to fetch CVE details');
    }
    
    const details = response.data;
    renderCVEDetails(details);
    contentEl.style.display = 'block';
    emptyStateEl.style.display = 'none';
    
  } catch (error) {
    loadingEl.style.display = 'none';
    errorEl.textContent = `Error: ${error.message}`;
    errorEl.style.display = 'block';
    emptyStateEl.style.display = 'none';
  }
}

function renderCVEDetails(details) {
  // CVE ID Card
  document.getElementById('cveId').textContent = details.id;
  document.getElementById('sourceBadge').textContent = details.source;
  
  // Key details
  document.getElementById('published').textContent = details.published;
  document.getElementById('modified').textContent = details.lastModified;
  
  const severityBadge = document.getElementById('severityBadge');
  const cvssDisplay = details.cvssScore !== null 
    ? `${details.cvssScore} (${details.severity})` 
    : details.severity;
  severityBadge.textContent = cvssDisplay;
  severityBadge.style.backgroundColor = getSeverityColor(details.severity);
  
  // CVSS Vector
  if (details.vectorString) {
    document.getElementById('vectorRow').style.display = 'block';
    document.getElementById('vectorString').textContent = details.vectorString;
  }
  
  // Description
  document.getElementById('description').textContent = details.description;
  
  // Products
  if (details.products.length > 0) {
    document.getElementById('productsSection').style.display = 'block';
    const productsEl = document.getElementById('products');
    productsEl.innerHTML = details.products
      .map(p => `<span class="tag">${escapeHtml(p)}</span>`)
      .join('');
  }
  
  // Versions
  if (details.versions.length > 0) {
    document.getElementById('versionsSection').style.display = 'block';
    const versionsEl = document.getElementById('versions');
    versionsEl.innerHTML = details.versions
      .map(v => `<span class="tag">${escapeHtml(v)}</span>`)
      .join('');
  }
  
  // References (limit to 2 main ones)
  if (details.references.length > 0) {
    document.getElementById('referencesSection').style.display = 'block';
    const refsEl = document.getElementById('references');
    const mainRefs = details.references.slice(0, 2); // Only show first 2
    refsEl.innerHTML = mainRefs
      .map(ref => `<li><a href="${escapeHtml(ref)}" target="_blank">${escapeHtml(ref)}</a></li>`)
      .join('');
  }
}

// Initialize - check for pending CVE in storage
async function init() {
  const { 'cvepeek-pending': pendingCVE } = await chrome.storage.local.get('cvepeek-pending');
  
  if (pendingCVE) {
    // Clear it so it doesn't show again on next popup open
    await chrome.storage.local.remove('cvepeek-pending');
    loadCVEDetails(pendingCVE);
  } else {
    // Opened from toolbar without CVE - show empty state
    document.getElementById('loading').style.display = 'none';
    document.getElementById('content').style.display = 'none';
    document.getElementById('emptyState').style.display = 'block';
  }
}

init();