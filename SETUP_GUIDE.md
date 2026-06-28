# PhishShield Developer Setup Guide

## Table of Contents
1. [Prerequisites](#prerequisites)
2. [Local Development Setup](#local-development-setup)
3. [Frontend Development](#frontend-development)
4. [Backend API Development](#backend-api-development)
5. [Testing & Validation](#testing--validation)
6. [Debugging Tips](#debugging-tips)
7. [Common Issues](#common-issues)

---

## Prerequisites

- **Python 3.8+** (recommended: 3.11)
- **Node.js 16+** (optional, for frontend bundling)
- **Git**
- **Docker** (optional, for containerized development)
- **Chromium Browser** (required for Playwright)

### System Requirements
- **RAM:** 2GB minimum (4GB+ recommended)
- **Disk:** 500MB free space
- **OS:** Linux, macOS, or Windows (WSL2 recommended)

---

## Local Development Setup

### Step 1: Clone Repository

```bash
git clone https://github.com/phishield/phishield.git
cd phishield
```

### Step 2: Create Python Virtual Environment

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On macOS/Linux:
source venv/bin/activate

# On Windows:
venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
# Upgrade pip
pip install --upgrade pip setuptools wheel

# Install Python dependencies
pip install -r requirements.txt

# Install development dependencies (optional)
pip install -r requirements-dev.txt

# Install Playwright browsers
python -m playwright install chromium
```

### Step 4: Verify Installation

```bash
# Check Python version
python --version

# Check key packages
pip show fastapi uvicorn playwright scikit-learn

# Test Playwright
playwright install-deps chromium
```

---

## Frontend Development

### Running the Frontend

**Option 1: Direct File Opening**
```bash
# Open HTML file directly in browser
open phishing_detector.html  # macOS
xdg-open phishing_detector.html  # Linux
start phishing_detector.html  # Windows
```

**Option 2: Local Web Server**
```bash
# Python 3
python -m http.server 8001

# Then visit: http://localhost:8001/phishing_detector.html
```

**Option 3: Live Server (VS Code)**
1. Install "Live Server" extension
2. Right-click `phishing_detector.html`
3. Select "Open with Live Server"

### Frontend Customization

#### Changing Colors
Edit the CSS variables in `phishing_detector.html`:

```html
<style>
    :root {
        --color-safe: #10B981;        /* Safe/Green */
        --color-threat: #EF4444;      /* Threat/Red */
        --color-analysis: #6366F1;    /* Analysis/Blue */
        --color-dark: #1F2937;        /* Dark text */
        --color-light: #F9FAFB;       /* Light background */
    }
</style>
```

#### Changing Branding
Search and replace:
- "PhishShield" → Your service name
- Logo colors and styling
- Domain names and API endpoints

#### Adding Custom Checks
```javascript
// In phishing_detector.html, add to performScan():
const customCheck = {
    delay: 4000,
    index: 5,
    name: 'Custom Check',
    icon: '⚡',
    result: Math.random() > 0.3
};
checks.push(customCheck);
```

---

## Backend API Development

### Running the API

**Basic Start:**
```bash
python phishing_detector_api.py
```

**With Auto-Reload (Development):**
```bash
uvicorn phishing_detector_api:app --reload --host 0.0.0.0 --port 8000
```

**With Debug Logging:**
```bash
uvicorn phishing_detector_api:app --reload --log-level debug
```

### Accessing API Documentation

- **Swagger UI:** http://localhost:8000/docs
- **ReDoc:** http://localhost:8000/redoc
- **OpenAPI JSON:** http://localhost:8000/openapi.json

### Testing API Endpoints

**Using cURL:**
```bash
# Test health check
curl http://localhost:8000/health

# Analyze a URL
curl -X POST "http://localhost:8000/analyze" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://google.com"}'

# Test batch analysis
curl -X POST "http://localhost:8000/batch" \
  -H "Content-Type: application/json" \
  -d '{"urls": ["https://google.com", "https://example.com"]}'
```

**Using Python:**
```python
import httpx
import asyncio

async def test_api():
    async with httpx.AsyncClient() as client:
        response = await client.post(
            "http://localhost:8000/analyze",
            json={"url": "https://google.com"}
        )
        print(response.json())

asyncio.run(test_api())
```

**Using Postman:**
1. Import OpenAPI spec: http://localhost:8000/openapi.json
2. Create POST request to `/analyze`
3. Body (JSON):
   ```json
   {
     "url": "https://example.com"
   }
   ```

### Modifying Analysis Rules

Edit the analyzer classes in `phishing_detector_api.py`:

```python
class URLStructureAnalyzer:
    def __init__(self):
        # Add new suspicious keywords
        self.suspicious_keywords = [
            'verify', 'confirm', 'update',
            'YOUR_NEW_KEYWORD'  # Add here
        ]
        
        # Adjust penalties
        self.penalties = {
            'https_missing': 15,
            'suspicious_tld': 12,
            # Add new penalties
        }

    async def analyze(self, url: str) -> CheckResult:
        # Add custom logic here
        if special_condition:
            risk_score += custom_penalty
```

### Adding Threat Databases

```python
class DomainBlacklistChecker:
    async def analyze(self, url: str) -> CheckResult:
        # Add new threat database
        phishtank_result = await query_phishtank(url)
        if phishtank_result['is_phishing']:
            risk_score = 95
        
        # Add Google Safe Browsing
        gsb_result = await query_google_safebrowsing(url)
        if gsb_result['threat_found']:
            risk_score = max(risk_score, 85)
        
        return CheckResult(...)
```

### Training ML Models

```python
# train_models.py
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import joblib

# Load training data
# X_train, y_train = load_data()

# Train Random Forest
rf = RandomForestClassifier(n_estimators=100, max_depth=10)
rf.fit(X_train, y_train)

# Train XGBoost
from xgboost import XGBClassifier
xgb = XGBClassifier(n_estimators=200, learning_rate=0.1)
xgb.fit(X_train, y_train)

# Save models
joblib.dump(rf, 'models/random_forest.pkl')
joblib.dump(xgb, 'models/xgboost.pkl')

# Evaluate
print(f"RF Accuracy: {rf.score(X_test, y_test)}")
print(f"XGB Accuracy: {xgb.score(X_test, y_test)}")
```

---

## Testing & Validation

### Unit Tests

Create `test_phishing_detector.py`:

```python
import pytest
from phishing_detector_api import (
    URLStructureAnalyzer,
    DomainBlacklistChecker,
    HTMLContentScanner,
    VisualSimilarityAnalyzer
)

@pytest.mark.asyncio
async def test_url_structure_analysis():
    analyzer = URLStructureAnalyzer()
    
    # Test safe URL
    result = await analyzer.analyze("https://google.com")
    assert result.status == "PASS"
    
    # Test suspicious URL
    result = await analyzer.analyze("https://go0gle-secure.tk")
    assert result.status == "WARNING"

@pytest.mark.asyncio
async def test_blacklist_checker():
    checker = DomainBlacklistChecker()
    
    # Test malicious domain
    result = await checker.analyze("https://paypal-secure-login.com")
    assert result.risk_score > 50

# Run tests
# pytest test_phishing_detector.py -v
```

### Integration Tests

```bash
# Test full API pipeline
curl -X POST "http://localhost:8000/analyze" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://google.com"}' | jq '.overall_risk_score'

# Should return low risk score
```

### Performance Testing

```python
import time
import asyncio
from phishing_detector_api import analyze_url, URLAnalysisRequest

async def performance_test():
    urls = [
        "https://google.com",
        "https://example.com",
        "https://suspicious.tk"
    ]
    
    start = time.time()
    for url in urls:
        result = await analyze_url(URLAnalysisRequest(url=url))
    elapsed = time.time() - start
    
    print(f"Analyzed {len(urls)} URLs in {elapsed:.2f}s")
    print(f"Average: {elapsed/len(urls):.2f}s per URL")

asyncio.run(performance_test())
```

---

## Debugging Tips

### Enable Debug Logging

```python
# In phishing_detector_api.py, add at top:
import logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

# Use in code:
logger.debug(f"Analyzing URL: {url}")
logger.warning(f"Suspicious pattern found: {pattern}")
logger.error(f"Analysis failed: {error}")
```

### Check API Response Structure

```python
import json

response = await analyze_url(URLAnalysisRequest(url="https://example.com"))
print(json.dumps(response.dict(), indent=2))
```

### Monitor Browser Automation

```python
# In HTMLContentScanner.analyze():
async with async_playwright() as p:
    browser = await p.chromium.launch(headless=False)  # See browser
    page = await browser.new_page()
    await page.goto(url)
    
    # Take screenshot for debugging
    await page.screenshot(path=f"debug_{url}.png")
```

### Profiling Performance

```python
import cProfile
import pstats

profiler = cProfile.Profile()
profiler.enable()

# Run analysis
result = asyncio.run(analyze_url(URLAnalysisRequest(url="https://example.com")))

profiler.disable()
stats = pstats.Stats(profiler)
stats.sort_stats('cumulative')
stats.print_stats(10)  # Top 10 slowest functions
```

---

## Common Issues

### Issue: Playwright Installation Fails

**Solution:**
```bash
# Install system dependencies
# Ubuntu/Debian:
sudo apt-get install libglib2.0-0 libgconf-2-4

# macOS:
brew install chromium

# Then reinstall
pip install --upgrade playwright
playwright install chromium
```

### Issue: API Returns 503 Service Unavailable

**Solution:**
```bash
# Check if Playwright browser is hung
# Restart the API:
pkill -f uvicorn
python phishing_detector_api.py

# Increase browser pool size in config
max_concurrent_browsers = 1  # Reduce concurrency
```

### Issue: Rate Limiting Errors

**Solution:**
```python
# Disable rate limiting for development
# In phishing_detector_api.py:
# Comment out: @limiter.limit("100/minute")
```

### Issue: False Positives on Legitimate Domains

**Solution:**
1. Lower `phishing_threshold` in config.ini
2. Update whitelist_domains with legitimate domains
3. Retrain ML model with recent data
4. Review feature_importance weights

### Issue: Slow Response Times

**Solution:**
```python
# Enable caching
enable_caching = true

# Reduce HTML scanning timeout
timeout_ms = 5000  # Lower from 10000

# Disable visual similarity for speed
enable_visual_analysis = false

# Limit concurrent analyses
max_concurrent_analyses = 10
```

### Issue: SSL Certificate Verification Errors

**Solution:**
```python
# Temporary (development only):
import ssl
ssl._create_default_https_context = ssl._create_unverified_context

# Production: Fix SSL configuration
enable_ssl_verify = true
```

---

## Next Steps

1. **Customize for your needs** - Update colors, branding, rules
2. **Connect threat databases** - Integrate PhishTank, Google Safe Browsing APIs
3. **Train ML models** - Use your labeled phishing dataset
4. **Deploy to production** - Use Docker/Kubernetes
5. **Monitor & iterate** - Track accuracy and false positive rates

---

## Support & Resources

- **API Docs:** http://localhost:8000/docs
- **Repository:** https://github.com/phishield/phishield
- **Issues:** https://github.com/phishield/phishield/issues
- **Discord:** https://discord.gg/phishield

Happy hacking! 🛡️
