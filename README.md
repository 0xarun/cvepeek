# CVEPeek - Edge Browser Extension

A Manifest V3 Edge/Chrome extension that lets you right-click any CVE number on web pages to fetch vulnerability details from NVD and CVE.org.

(Testing Nvidia nemotron-3-ultra-550b-a55b free model by building random things.)

## Features

- **Right-click context menu** on any selected CVE ID
- **Side panel** with detailed vulnerability information
- **Popup** showing all CVEs detected on current page
- **Visual highlighting** of CVE IDs on pages (subtle dashed underline)
- **Dual API sources**: NVD (primary) → CVE.org (fallback)
- **Rich details**: Published date, severity, CVSS score, description, affected products/versions, references

## Installation (Manual - Developer Mode)

### 1. Generate Icons
Open `icons/generate-icons.html` in your browser and click all three buttons to download:
- `icon16.png`
- `icon48.png`  
- `icon128.png`

Save them to the `icons/` folder.

### 2. Install in Edge
1. Open Edge and go to `edge://extensions/`
2. Enable **Developer mode** (toggle in bottom-left)
3. Click **Load unpacked**
4. Select the `cve-lookup-edge` folder
5. The extension should appear in your toolbar

### 3. Test It
1. Open `test-page.html` in Edge (or any page with CVE IDs)
2. Right-click any CVE ID (e.g., `CVE-2021-44228`)
3. Select **"Lookup CVE Details"** from context menu
4. View details in the **side panel** (opens on right)

## Usage

### Context Menu
- Select any CVE ID text on a webpage
- Right-click → "CVEPeek: Lookup Details"
- Extension popup opens with vulnerability info

### Extension Popup
- Click the extension icon in toolbar
- See all CVEs detected on current page
- Click any CVE to open details in side panel

### Side Panel
Shows:
- CVE ID & data source (NVD or CVE.org)
- Published & last modified dates
- Severity with color-coded badge
- CVSS score & vector string
- Full description
- Affected products & versions
- Reference links (clickable)

## Supported CVE Format
`CVE-YYYY-NNNN` or `CVE-YYYY-NNNNNN` (e.g., CVE-2023-12345, CVE-2024-123456)

## Data Sources
- **NVD (Primary)**: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- **CVE.org (Fallback)**: `https://cveawg.mitre.org/api/cve/`

## Project Structure
```
cve-lookup-edge/
├── manifest.json       # Extension manifest (Manifest V3)
├── background.js       # Service worker - context menu & API fetching
├── content.js          # Content script - detects CVEs on pages
├── sidepanel.html      # Side panel UI
├── sidepanel.js        # Side panel logic
├── popup.html          # Toolbar popup UI
├── popup.js            # Popup logic
├── icons/              # Extension icons
│   ├── icon.svg        # Source SVG
│   ├── generate-icons.html  # Icon generator
│   ├── icon16.png      # Generated (16x16)
│   ├── icon48.png      # Generated (48x48)
│   └── icon128.png     # Generated (128x128)
├── test-page.html      # Test page with sample CVEs
└── README.md           # This file
```

## Development

### Reload Extension After Changes
1. Go to `edge://extensions/`
2. Click refresh icon on the extension card

### Debug Background Script
1. Go to `edge://extensions/`
2. Click "Service worker" link under the extension
3. Opens DevTools for background script

### Debug Side Panel
1. Right-click side panel → Inspect

### Debug Content Script
1. Open DevTools on any page (F12)
2. Console shows content script logs

## Permissions Used
- `contextMenus` - Right-click menu
- `activeTab` - Access current tab
- `scripting` - Inject content script
- `sidePanel` - Side panel UI
- `storage` - Session storage for selected CVE
- `host_permissions` - NVD & CVE.org API access

## Troubleshooting

**Context menu not appearing?**
- Reload the extension
- Refresh the webpage
- Check if text is actually selected

**Side panel not opening?**
- Ensure you're on a regular webpage (not edge:// URLs)
- Check Edge version supports sidePanel API (v114+)

**API errors?**
- Check network connectivity
- NVD has rate limits (no API key = 5 req/30 sec)
- CVE.org is fallback if NVD fails

## License
MIT
