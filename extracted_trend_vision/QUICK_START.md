# QUICK START GUIDE - Trend Vision One Shadow AI Detection

## ⚡ 5-Minute Setup

### Step 1: Get Your API Key (2 minutes)

1. Open: https://portal.xdr.trendmicro.com
2. Go to: **Administration → API Keys**
3. Click: **Add API Key**
4. Name: "Shadow AI Detection"
5. Permissions: Select **XDR**
6. Click: **Add**
7. **IMPORTANT**: Copy the key immediately (you won't see it again!)

### Step 2: Install Dependencies (1 minute)

```bash
pip install -r requirements.txt
```

### Step 3: Deploy Rules (2 minutes)

```bash
python deploy_complete_suite.py
```

When prompted:
- Paste your API key
- Confirm region: `us`
- Type `yes` to confirm deployment

**Output:**
```
✅ Total Rules Deployed: 15
   - Application Layer: 6 rules
   - Network Layer: 3 rules
   - DLP Layer: 6 rules
```

### Step 4: Configure Whitelist

Edit `shadow_ai_whitelist_template.json`:

```json
{
  "approved_ai_services": {
    "openai": {
      "enabled": true,
      "domains": ["api.openai.com"],
      "use_cases": ["Customer support automation"],
      "departments": ["Marketing"],
      "data_restrictions": ["No PII", "No source code", "No financial data"]
    }
  }
}
```

Upload to Trend Vision One:
1. Settings → Custom Configurations
2. Upload JSON file
3. Apply to detection rules

## 📊 View Results

```bash
python monitoring_dashboard.py
```

Select Option 1 for immediate 24-hour report.

## 🎯 What's Happening?

Your deployment created 15 detection rules:

### High Priority (BLOCK Mode Ready)
✅ API Key Detection - Blocks exposed credentials  
✅ Data Exfiltration - Blocks large data uploads  
✅ Credentials Protection - Blocks password exposure  

### Medium Priority (ALERT Mode)
⚠️ API Pattern Detection - Detects AI API usage  
⚠️ Payload Signature - Identifies AI requests  
⚠️ Header Fingerprinting - Recognizes AI services  

### Background Analysis
📊 Behavioral Analytics - Learns user patterns  
📊 Network Volume Anomaly - Detects unusual traffic  
📊 DNS Detection - Monitors domain queries  

## 🔍 First Day Checklist

### Hour 1: Verify Deployment
- [ ] Log into Trend Vision One
- [ ] Navigate to: XDR → Detection Rules → Custom Scripts
- [ ] Confirm all 15 rules show "Active" status
- [ ] Check: All rules in "ALERT" mode (not BLOCK yet)

### Hours 2-24: Monitor
- [ ] Run monitoring dashboard every 2-4 hours
- [ ] Review alert descriptions
- [ ] Note any false positives
- [ ] Identify which AI services are being used

### Day 2: Initial Tuning
- [ ] Compile list of legitimate AI usage
- [ ] Add approved services to whitelist
- [ ] Adjust thresholds if >20% false positive rate
- [ ] Document user departments and use cases

### Day 3: Enable Blocking
- [ ] Enable BLOCK mode for high-confidence rules:
  - API_Key_Leakage_Detection
  - Shadow_AI_Data_Exfiltration
  - Shadow_AI_Credentials_Protection
- [ ] Keep others in ALERT mode
- [ ] Monitor blocked attempts

## 🚨 Alert Response Workflow

### CRITICAL Alerts
Example: `API_Key_Leakage_Detection`

**Immediate Actions (< 15 minutes):**
1. Open alert in Vision One
2. Identify exposed key service (OpenAI, Anthropic, etc.)
3. Capture full session data
4. Rotate the exposed key immediately
5. Contact user

**Follow-up (< 1 hour):**
1. Investigate how key was exposed
2. Check for other exposed secrets
3. Review user's other recent activity
4. File incident report

### HIGH Alerts
Example: `Shadow_AI_Data_Exfiltration`

**Actions (< 1 hour):**
1. Review what data was sent
2. Classify data sensitivity
3. Determine if data contained:
   - PII
   - Source code
   - Financial information
   - Customer data
4. Contact user to understand intent
5. Block further attempts if malicious

### MEDIUM Alerts
Example: `AI_Payload_Signature_Detection`

**Actions (< 4 hours):**
1. Review user and service
2. Check if service is on approved list
3. If legitimate use case, add to whitelist
4. If shadow AI, contact user for education

## 📈 Week 1 Goals

- [ ] **Detection Coverage**: Confirm rules catching Shadow AI
- [ ] **False Positive Rate**: Achieve <10%
- [ ] **User Education**: Contact top 5 users
- [ ] **Whitelist Complete**: Document all approved AI services
- [ ] **Blocking Enabled**: High-confidence rules in BLOCK mode

## 🎓 Common Scenarios

### Scenario 1: Developer Using ChatGPT for Code Help
**Alert**: `AI_Payload_Signature_Detection`  
**Action**: 
- If using personal account → Policy violation
- If approved use case → Add to whitelist
- Education on approved tools (GitHub Copilot?)

### Scenario 2: Marketing Using AI for Content
**Alert**: `Shadow_AI_API_Pattern_Detection`  
**Action**:
- Review data being sent
- If no sensitive info → Approve use case
- Document in whitelist
- Set data restrictions

### Scenario 3: API Key in Slack/Email
**Alert**: `API_Key_Leakage_Detection`  
**Critical Action**:
1. Rotate key immediately
2. Review all usage of that key
3. Mandatory security training
4. Possible access restriction

### Scenario 4: CRM Export to AI
**Alert**: `Shadow_AI_Customer_Data_Protection`  
**Critical Action**:
1. BLOCK immediately
2. Data breach assessment
3. Legal/Compliance notification
4. User disciplinary action
5. Review data access policies

## 💡 Pro Tips

### Reduce False Positives
1. **Whitelist internal tools**: Add your own APIs
2. **Exclude dev/test environments**: Different rules for prod vs dev
3. **Baseline learning**: Give 72 hours for behavior learning
4. **Department profiles**: Different thresholds per department

### Improve Detection
1. **Enable all DLP rules**: Comprehensive data protection
2. **Lower thresholds gradually**: Start high, tune down
3. **Monitor DNS**: Catches proxy usage
4. **Correlate alerts**: Multiple low-confidence = high-confidence

### User Adoption
1. **Communicate early**: Announce Shadow AI policy
2. **Provide alternatives**: Offer approved AI tools
3. **Show the risk**: Real examples of AI data leaks
4. **Quick approval process**: Don't make it painful to get AI approved

## 🔧 Troubleshooting

### "No alerts generated"
```bash
# Check rule status
python trend_vision_one_shadow_ai.py --verify

# Test with safe payload
curl -X POST https://api.openai.com/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4","messages":[{"role":"user","content":"test"}]}'
```

### "Too many false positives"
- Increase risk score thresholds
- Add legitimate domains to whitelist
- Review user baselines
- Check if internal APIs triggering rules

### "API connection failed"
- Verify API key is correct
- Check key permissions (needs XDR)
- Confirm region is correct (us)
- Test: `curl -H "Authorization: Bearer YOUR_KEY" https://api.xdr.trendmicro.com/v3.0/health`

## 📞 Need Help?

### Quick Checks
1. Is internet connection working?
2. Is API key valid and has XDR permissions?
3. Are you using US region?
4. Have 15 minutes passed since deployment?

### Support
- **Trend Micro Support**: +1-888-865-8330
- **Documentation**: https://docs.trendmicro.com/en-us/enterprise/trend-vision-one
- **Community**: https://success.trendmicro.com

## 🎉 Success Criteria

After 1 week, you should have:
- ✅ All 15 rules deployed and active
- ✅ <10% false positive rate
- ✅ Whitelist configured for approved AI
- ✅ At least 3 high-confidence rules in BLOCK mode
- ✅ Top users contacted and educated
- ✅ Weekly monitoring schedule established
- ✅ Integration with SOC workflows

---

**You're now protecting your organization from Shadow AI! 🛡️**

Next: Run `python monitoring_dashboard.py` to see your first report.
