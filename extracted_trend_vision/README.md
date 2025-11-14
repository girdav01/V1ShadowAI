# Trend Vision One - Shadow AI Detection Suite

## 🎯 Overview

Comprehensive Shadow AI detection and prevention system for Trend Vision One (US Region). This suite deploys **15 advanced detection rules** across three layers to identify and block unauthorized AI service usage in your organization.

### What is Shadow AI?

Shadow AI refers to the unauthorized use of AI services (ChatGPT, Claude, etc.) by employees without proper security controls, leading to:
- Data exfiltration and IP theft
- Compliance violations (GDPR, HIPAA, etc.)
- Credential exposure
- Loss of sensitive business data

### Why Traditional URL Blocking Fails

- Thousands of AI API endpoints and wrappers
- Cloud function proxies (Lambda, Cloud Functions, Workers)
- Constantly evolving service landscape
- Encrypted traffic (HTTPS)

## 🏗️ Architecture

This solution uses **behavioral pattern detection** instead of URL blacklists:

```
┌─────────────────────────────────────────────────────────────┐
│                  SHADOW AI DETECTION SUITE                  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  Layer 1: Application-Level Detection (6 Rules)            │
│  ├── API Traffic Pattern Detection                         │
│  ├── AI Payload Signature Detection                        │
│  ├── Data Exfiltration Detection                          │
│  ├── Header Fingerprinting                                 │
│  ├── API Key Detection                                     │
│  └── Behavioral Analytics                                  │
│                                                             │
│  Layer 2: Network-Level Detection (3 Rules)               │
│  ├── DNS Shadow AI Detection                               │
│  ├── Proxy/Wrapper Detection                               │
│  └── Network Volume Anomaly                                │
│                                                             │
│  Layer 3: Data Loss Prevention (6 Rules)                  │
│  ├── Source Code Protection                                │
│  ├── Credentials Protection                                │
│  ├── PII Protection                                        │
│  ├── Financial Data Protection                             │
│  ├── Customer Data Protection                              │
│  └── Intellectual Property Protection                      │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- Trend Vision One account (US region)
- API key with XDR permissions
- Python 3.8 or higher
- Network access to `api.xdr.trendmicro.com`

### Installation

```bash
# Clone or download the repository
git clone <your-repo-url>
cd shadow-ai-detection

# Install dependencies
pip install -r requirements.txt

# Deploy all rules
python deploy_complete_suite.py
```

### Getting Your API Key

1. Log into Trend Vision One: https://portal.xdr.trendmicro.com
2. Navigate to: **Administration → API Keys**
3. Create new API key with **XDR** permissions
4. Copy the key (you won't see it again!)

## 📊 Detection Capabilities

### Layer 1: Application-Level Detection

#### 1. API Traffic Pattern Detection
- Detects POST requests with AI-typical characteristics
- Monitors request/response sizes (1KB - 100MB)
- Identifies Bearer token authentication
- Analyzes response entropy
- **Threshold**: 50+ risk score = Alert

#### 2. AI Payload Signature Detection
- Identifies AI API JSON structures
- Detects model names (GPT, Claude, Gemini, etc.)
- Recognizes prompt/message parameters
- Checks for AI-specific headers
- **Action**: Block unauthorized services

#### 3. Data Exfiltration Detection
- Monitors large data uploads (>10KB)
- Detects source code in payloads
- Identifies SQL queries and database schemas
- Scans for sensitive keywords
- Finds PII patterns (emails, credit cards)
- **Action**: Block + Capture full payload

#### 4. Header Fingerprinting
- OpenAI: `Bearer sk-*`, `openai-organization`
- Anthropic: `x-api-key: sk-ant-*`, `anthropic-version`
- Google: `AIza*` keys
- Cohere, Hugging Face, Replicate patterns
- **Confidence**: 50+ = Block

#### 5. API Key Detection
- Detects exposed API keys in traffic
- Patterns for 8+ major AI services
- Scans headers, body, URLs
- Identifies keys in config files
- **Action**: CRITICAL ALERT + Block

#### 6. Behavioral Analytics
- 24-hour user activity profiling
- Tracks API call frequency (>50 = alert)
- Monitors upload volumes (>50MB = alert)
- Detects burst patterns
- Compares to user/department baselines
- **Score**: 60+ = Alert

### Layer 2: Network-Level Detection

#### 1. DNS Detection
- Monitors queries to known AI domains
- Pattern matching for API subdomains
- High-entropy subdomain detection (proxies)
- Recently registered domain checks (<90 days)
- **Coverage**: 20+ AI service domains

#### 2. Proxy/Wrapper Detection
- Detects cloud function usage:
  - AWS Lambda
  - Azure Functions
  - Google Cloud Functions
  - Cloudflare Workers
  - Vercel/Netlify
- Correlates with AI service IP ranges
- Identifies request chaining patterns
- **Confidence**: 60+ = Alert

#### 3. Network Volume Anomaly
- Baseline deviation detection
- Upload/download ratio analysis
- Burst pattern identification
- Time-of-day anomalies
- **Threshold**: 3x baseline = Alert

### Layer 3: Data Loss Prevention

#### 1. Source Code Protection
- Detects function/class definitions
- Identifies import statements
- Recognizes code block markers
- Scans for SQL queries
- **Action**: Block + Alert

#### 2. Credentials Protection
- Password patterns
- API key formats
- Access tokens
- Private keys (PEM format)
- AWS/Azure credentials
- Database connection strings
- **Action**: CRITICAL BLOCK

#### 3. PII Protection
- Email addresses (5+ = alert)
- Phone numbers (3+ = alert)
- SSN patterns
- Credit card numbers
- Driver's license numbers
- Medical record indicators
- **Compliance**: GDPR, HIPAA, CCPA

#### 4. Financial Data Protection
- Revenue/profit keywords
- Financial figures ($X.XXM/B)
- Account numbers
- Confidential markers
- **Action**: Block + Legal alert

#### 5. Customer Data Protection
- Customer ID patterns
- CRM data exports
- Contact list indicators
- Multi-record datasets
- **Action**: Block

#### 6. Intellectual Property Protection
- Patent information
- Trade secrets
- Technical specifications
- Research data
- **Action**: CRITICAL BLOCK + Legal/IP team alert

## 📋 Deployment Guide

### Step 1: Pre-Deployment

```bash
# Test API connectivity
python trend_vision_one_shadow_ai.py --test-connection

# Review detection rules
python trend_vision_one_shadow_ai.py --list-rules
```

### Step 2: Full Deployment

```bash
python deploy_complete_suite.py
```

**What happens:**
1. Displays deployment plan (15 rules)
2. Asks for confirmation
3. Deploys application layer (6 rules)
4. Deploys network layer (3 rules)
5. Deploys DLP layer (6 rules)
6. Generates deployment report
7. Creates whitelist template

**Expected time**: 2-3 minutes

### Step 3: Configuration

Edit `shadow_ai_whitelist_template.json`:

```json
{
  "approved_ai_services": {
    "openai": {
      "enabled": true,
      "domains": ["api.openai.com"],
      "use_cases": ["Customer support"],
      "departments": ["Marketing"],
      "data_restrictions": ["No PII", "No source code"]
    }
  }
}
```

Upload to Trend Vision One:
1. Settings → Custom Configurations
2. Upload whitelist JSON
3. Apply to all rules

### Step 4: Monitoring Phase (48-72 hours)

```bash
# View real-time dashboard
python monitoring_dashboard.py

# Option 3: Continuous monitoring (refreshes every 15 min)
```

**During this phase:**
- All rules in ALERT mode only
- Review every alert
- Build whitelist of approved services
- Identify false positives
- Tune thresholds

### Step 5: Enforcement

After tuning, enable BLOCK mode:

1. Log into Trend Vision One
2. Navigate to: **XDR → Detection Rules → Custom Scripts**
3. For high-confidence rules, change action to **Block**:
   - API Key Detection
   - Data Exfiltration Detection
   - Credentials Protection
   - PII Protection
4. Keep medium-confidence rules in ALERT mode

## 📊 Monitoring Dashboard

### Features

- **Overview**: Total alerts, unique users, block rate
- **Severity Breakdown**: Critical/High/Medium/Low
- **Top Detection Rules**: Most triggered rules
- **Top Users**: Users with most Shadow AI activity
- **AI Services Detected**: Which services are being used
- **Response Actions**: Block vs Alert ratio
- **Data Metrics**: Total data exfiltration volume
- **Timeline**: Hourly alert distribution
- **Recommendations**: Automated tuning suggestions

### Usage

```bash
# One-time report (last 24 hours)
python monitoring_dashboard.py
# Option 1

# Weekly report
python monitoring_dashboard.py
# Option 2 (last 7 days)

# Continuous monitoring
python monitoring_dashboard.py
# Option 3
```

### Sample Output

```
================================================================================
                      SHADOW AI DETECTION DASHBOARD
                            Last 24 Hours
================================================================================

📊 OVERVIEW
--------------------------------------------------------------------------------
Total Alerts: 127
Unique Users: 23
Unique Destinations: 15
Blocked Attempts: 45
Alerted Attempts: 82
Alert Rate: 5.3 alerts/hour

🚨 SEVERITY BREAKDOWN
--------------------------------------------------------------------------------
CRITICAL         15 ( 11.8%) ███████
HIGH            42 ( 33.1%) ████████████████
MEDIUM          55 ( 43.3%) █████████████████████
LOW             15 ( 11.8%) ███████

📋 TOP DETECTION RULES
--------------------------------------------------------------------------------
1. AI_Payload_Signature_Detection                            45 ( 35.4%)
2. Shadow_AI_API_Pattern_Detection                          32 ( 25.2%)
3. Shadow_AI_Data_Exfiltration                             18 ( 14.2%)
4. API_Key_Leakage_Detection                                12 (  9.4%)
5. AI_Service_Header_Detection                              10 (  7.9%)

👤 TOP USERS BY SHADOW AI ACTIVITY
--------------------------------------------------------------------------------
1. john.smith@company.com              | Alerts:   23 | Services: openai
2. jane.doe@company.com                | Alerts:   18 | Services: anthropic, openai
3. bob.wilson@company.com              | Alerts:   15 | Services: openai
```

## 🔧 Configuration Files

### shadow_ai_whitelist_template.json

Configure approved AI services and exceptions.

**Key sections:**
- `approved_ai_services`: Whitelist of authorized AI services
- `corporate_exclusions`: Internal domains to exclude
- `risk_tolerance`: Detection thresholds
- `notification_settings`: Alert routing

### Detection Thresholds

| Risk Score | Action | Description |
|-----------|--------|-------------|
| 70-100 | Block | High confidence Shadow AI |
| 40-69 | Alert | Medium confidence |
| 20-39 | Log | Low confidence |
| 0-19 | Ignore | Below threshold |

## 🎯 Best Practices

### 1. Start with Alert Mode
- Deploy all rules in ALERT mode first
- Monitor for 48-72 hours
- Build whitelist incrementally
- Only then enable BLOCK mode

### 2. Build a Whitelist
- Identify legitimate AI use cases
- Get approval from security/legal
- Document business justification
- Set data restrictions per use case

### 3. User Education
- Communicate the policy
- Explain why Shadow AI is risky
- Provide approved alternatives
- Offer training on secure AI usage

### 4. Regular Tuning
- Weekly review of alerts
- Monthly threshold adjustments
- Quarterly rule effectiveness review
- Track false positive rate (<5% target)

### 5. Incident Response
For CRITICAL alerts:
1. Immediate notification to security team
2. Capture full payload for analysis
3. Rotate any exposed credentials
4. Interview user to understand intent
5. Document findings

## 🔍 Troubleshooting

### High False Positive Rate

**Symptoms**: >20% of alerts are false positives

**Solutions**:
1. Increase detection thresholds
2. Add legitimate services to whitelist
3. Exclude internal development/testing domains
4. Review user department baselines

### No Alerts Generated

**Symptoms**: Zero alerts after deployment

**Possible causes**:
1. Rules not activated in Vision One console
2. Monitoring wrong network segments
3. Traffic not routed through Vision One
4. All AI traffic is approved/whitelisted

**Check**:
```bash
# Verify rule deployment
python trend_vision_one_shadow_ai.py --verify

# Check API connectivity
curl -H "Authorization: Bearer YOUR_API_KEY" \
  https://api.xdr.trendmicro.com/v3.0/xdr/customScripts
```

### Too Many Alerts

**Symptoms**: >100 alerts per day

**Solutions**:
1. Enable BLOCK mode for high-confidence rules (reduces repeat offenses)
2. Increase thresholds for behavioral rules
3. Focus on top offending users - targeted education
4. Consider departmental exemptions (e.g., R&D)

### API Rate Limiting

**Symptoms**: Deployment fails with 429 errors

**Solution**: Add delays between rule deployments
```python
# In deploy_complete_suite.py, increase:
time.sleep(5)  # Between each rule deployment
```

## 📞 Support

### Trend Vision One Support
- US Support: +1-888-865-8330
- Portal: https://success.trendmicro.com
- Documentation: https://docs.trendmicro.com/en-us/enterprise/trend-vision-one

### Common Issues

**Issue**: "Authorization failed"
- **Fix**: Verify API key has XDR permissions
- Regenerate API key if needed

**Issue**: "Region mismatch"
- **Fix**: Confirm you're using US region API endpoint
- Update base_url if using different region

**Issue**: "Rule deployment succeeded but not visible"
- **Fix**: Wait 5-10 minutes for propagation
- Refresh Vision One console
- Check rule status in API

## 📝 License

Internal use only - Proprietary cybersecurity detection rules

## 🤝 Contributing

This is a production security tool. Changes should be:
1. Tested in non-production environment
2. Reviewed by security team
3. Documented with justification
4. Approved by CISO

## 🔐 Security Considerations

- **API Keys**: Store securely, never commit to git
- **Logs**: May contain sensitive data, encrypt at rest
- **Reports**: Restrict access to security team
- **Whitelist**: Require approval workflow for additions

## 📈 Metrics to Track

### SOC Dashboard KPIs
1. **Shadow AI Detection Rate**: Alerts/day
2. **Block Effectiveness**: % blocked vs alerted
3. **Top Users**: Repeat offenders list
4. **Data at Risk**: Volume sent to AI services
5. **False Positive Rate**: Target <5%
6. **Response Time**: Time to alert investigation

### Business Metrics
1. **Policy Compliance Rate**: % users following policy
2. **Approved AI Adoption**: Usage of sanctioned tools
3. **Risk Reduction**: Trend over time
4. **Training Effectiveness**: Repeat violations post-training

## 🗺️ Roadmap

### Q1 2025
- [ ] Machine learning-based detection enhancement
- [ ] Integration with SIEM platforms
- [ ] Automated response playbooks
- [ ] User risk scoring

### Q2 2025
- [ ] Multi-region support (EU, APAC)
- [ ] Mobile device detection
- [ ] Browser extension monitoring
- [ ] Enhanced reporting dashboard

## 📚 Additional Resources

- [Trend Vision One Documentation](https://docs.trendmicro.com)
- [Shadow IT Best Practices](https://www.trendmicro.com/shadow-it)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)

---

**Created for Hackfest 2025**  
*Advanced Threat Detection - Shadow AI Prevention*
