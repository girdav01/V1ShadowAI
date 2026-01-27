#!/usr/bin/env python3
"""
Trend Vision One - Shadow AI Detection Rule Generator
Generates and deploys advanced Shadow AI detection rules to Trend Vision One (US Region)
Author: Cybersecurity Detection Engineering
"""

import requests
import json
import time
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime
import hashlib

# Trend Vision One API Configuration
API_BASE_URL_US = "https://api.xdr.trendmicro.com"
API_VERSION = "v3.0"

@dataclass
class TrendVisionOneConfig:
    """Configuration for Trend Vision One API"""
    api_key: str
    region: str = "us"
    base_url: str = API_BASE_URL_US
    timeout: int = 30


class TrendVisionOneAPI:
    """Trend Vision One API Client"""
    
    def __init__(self, config: TrendVisionOneConfig):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {config.api_key}',
            'Content-Type': 'application/json',
            'TMV1-Filter': 'v1',
            'User-Agent': 'ShadowAI-Detection-System/1.0'
        })
    
    def _make_request(self, method: str, endpoint: str, data: Optional[Dict] = None) -> Dict:
        """Make API request with error handling"""
        url = f"{self.config.base_url}/{API_VERSION}/{endpoint}"
        
        try:
            if method == 'GET':
                response = self.session.get(url, timeout=self.config.timeout)
            elif method == 'POST':
                response = self.session.post(url, json=data, timeout=self.config.timeout)
            elif method == 'PUT':
                response = self.session.put(url, json=data, timeout=self.config.timeout)
            elif method == 'DELETE':
                response = self.session.delete(url, timeout=self.config.timeout)
            
            response.raise_for_status()
            return response.json() if response.content else {}
        
        except requests.exceptions.RequestException as e:
            print(f"API Request Error: {e}")
            if hasattr(e.response, 'text'):
                print(f"Response: {e.response.text}")
            raise
    
    def create_custom_script(self, script_data: Dict) -> Dict:
        """Create custom detection script"""
        return self._make_request('POST', 'xdr/customScripts', script_data)
    
    def create_network_rule(self, rule_data: Dict) -> Dict:
        """Create network security rule"""
        return self._make_request('POST', 'xdr/networkRules', rule_data)
    
    def create_suspicious_object(self, object_data: Dict) -> Dict:
        """Add suspicious object to detection list"""
        return self._make_request('POST', 'xdr/threatintel/suspiciousObjects', object_data)
    
    def create_dlp_rule(self, dlp_data: Dict) -> Dict:
        """Create DLP detection rule"""
        return self._make_request('POST', 'dlp/rules', dlp_data)
    
    def get_existing_rules(self) -> List[Dict]:
        """Get existing detection rules"""
        return self._make_request('GET', 'xdr/customScripts')


class ShadowAIRuleGenerator:
    """Generate Shadow AI detection rules for Trend Vision One"""
    
    def __init__(self, api_client: TrendVisionOneAPI):
        self.api = api_client
        self.rules_created = []
    
    def generate_api_pattern_detection_rule(self) -> Dict:
        """Rule 1: API Traffic Pattern Detection"""
        rule = {
            "name": "Shadow_AI_API_Pattern_Detection",
            "description": "Detects unusual API POST patterns indicative of AI service usage",
            "severity": "medium",
            "enabled": True,
            "script": """
# Shadow AI API Pattern Detection
import re
import json

def analyze_request(http_request):
    score = 0
    indicators = []
    
    # Check HTTP method and size
    if http_request.method == "POST":
        score += 10
        
        # Check request size (1KB to 100MB range typical for AI)
        request_size = len(http_request.body)
        if 1024 < request_size < 104857600:
            score += 15
            indicators.append(f"Request size in AI range: {request_size} bytes")
    
    # Check headers for AI patterns
    headers = http_request.headers
    if headers.get('Content-Type') == 'application/json':
        score += 10
    
    if 'Authorization' in headers and 'Bearer' in headers['Authorization']:
        score += 15
        indicators.append("Bearer token authentication detected")
    
    # Check for non-standard user agents
    user_agent = headers.get('User-Agent', '')
    if not any(browser in user_agent for browser in ['Chrome', 'Firefox', 'Safari', 'Edge']):
        score += 20
        indicators.append(f"Non-browser User-Agent: {user_agent[:50]}")
    
    # Analyze request body for AI indicators
    try:
        if http_request.body:
            body_str = http_request.body.decode('utf-8', errors='ignore')
            
            # Check for AI-specific JSON structure
            ai_keywords = ['model', 'prompt', 'messages', 'temperature', 'max_tokens', 
                          'top_p', 'stream', 'system', 'user', 'assistant']
            
            keyword_count = sum(1 for keyword in ai_keywords if keyword in body_str.lower())
            if keyword_count >= 3:
                score += 25
                indicators.append(f"AI API keywords found: {keyword_count}")
            
            # Check for specific model names
            ai_models = ['gpt-', 'claude-', 'gemini-', 'llama', 'mistral', 'palm-', 'clawdbot-', 'clawd-']
            for model in ai_models:
                if model in body_str.lower():
                    score += 30
                    indicators.append(f"AI model detected: {model}")
                    break
    except Exception as e:
        pass
    
    # Check response patterns
    response = http_request.response
    if response:
        response_size = len(response.body)
        if response_size > 500:
            score += 10
        
        # Check for high entropy (AI-generated content)
        entropy = calculate_entropy(response.body)
        if entropy > 6.5:
            score += 15
            indicators.append(f"High entropy response: {entropy:.2f}")
    
    # Frequency check (requests per hour)
    user_id = http_request.user_id
    request_count = get_user_request_count(user_id, hours=1)
    if request_count > 10:
        score += 20
        indicators.append(f"High frequency: {request_count} requests/hour")
    
    # Decision logic
    if score >= 50:
        return {
            "action": "alert",
            "severity": "high" if score >= 70 else "medium",
            "description": "Shadow AI API usage detected",
            "score": score,
            "indicators": indicators,
            "recommendation": "Block and investigate"
        }
    elif score >= 30:
        return {
            "action": "log",
            "severity": "low",
            "description": "Possible Shadow AI activity",
            "score": score,
            "indicators": indicators
        }
    
    return None

def calculate_entropy(data):
    import math
    from collections import Counter
    
    if not data:
        return 0
    
    # Calculate Shannon entropy
    counter = Counter(data)
    length = len(data)
    entropy = -sum((count/length) * math.log2(count/length) for count in counter.values())
    return entropy

def get_user_request_count(user_id, hours=1):
    # Query historical requests from user
    # This would interface with Vision One's data lake
    return query_user_activity(user_id, hours)
""",
            "tags": ["shadow-ai", "api-detection", "data-exfiltration"],
            "mitre_attack": ["T1567.002", "T1071.001"]  # Exfiltration to Cloud, Application Layer Protocol
        }
        return rule
    
    def generate_ai_payload_signature_rule(self) -> Dict:
        """Rule 2: AI Payload Signature Detection"""
        rule = {
            "name": "AI_Payload_Signature_Detection",
            "description": "Content-based detection of AI API payloads",
            "severity": "high",
            "enabled": True,
            "script": """
# AI Payload Signature Detection
import json
import re

def analyze_payload(http_request):
    indicators = []
    confidence = 0
    
    try:
        body_str = http_request.body.decode('utf-8', errors='ignore')
        
        # Try to parse as JSON
        try:
            payload = json.loads(body_str)
        except:
            payload = None
        
        # Pattern 1: OpenAI-style API call
        if payload and isinstance(payload, dict):
            # Check for model parameter
            if 'model' in payload:
                model_value = str(payload['model']).lower()
                openai_models = ['gpt-3.5', 'gpt-4', 'gpt-4o', 'text-davinci', 'text-curie']
                anthropic_models = ['claude-3', 'claude-2', 'claude-instant']
                google_models = ['gemini-pro', 'gemini-ultra', 'palm-2']
                clawdbot_models = ['clawdbot-1', 'clawdbot-2', 'clawdbot-pro', 'clawd-mini', 'clawd-ultra']
                other_models = ['llama', 'mistral', 'mixtral', 'falcon']
                
                all_models = openai_models + anthropic_models + google_models + clawdbot_models + other_models
                
                for model in all_models:
                    if model in model_value:
                        confidence += 40
                        indicators.append(f"AI Model identified: {model}")
                        break
            
            # Check for prompt/messages structure
            if 'prompt' in payload:
                confidence += 25
                indicators.append("Prompt parameter detected")
            
            if 'messages' in payload:
                confidence += 25
                indicators.append("Messages array detected (chat format)")
                
                # Analyze message structure
                messages = payload.get('messages', [])
                if isinstance(messages, list) and len(messages) > 0:
                    roles = [msg.get('role') for msg in messages if isinstance(msg, dict)]
                    if any(role in ['system', 'user', 'assistant'] for role in roles):
                        confidence += 15
                        indicators.append("Chat message roles detected")
            
            # Check for AI parameters
            ai_params = {
                'temperature': 10,
                'max_tokens': 10,
                'top_p': 10,
                'top_k': 10,
                'frequency_penalty': 10,
                'presence_penalty': 10,
                'stop': 5,
                'stream': 15,
                'n': 5,
                'best_of': 5
            }
            
            for param, score in ai_params.items():
                if param in payload:
                    confidence += score
                    indicators.append(f"AI parameter: {param}")
        
        # Pattern 2: Check URL patterns
        url = http_request.url.lower()
        ai_endpoints = [
            '/v1/chat/completions',
            '/v1/completions',
            '/v1/engines',
            '/generate',
            '/inference',
            '/predict',
            '/completions',
            '/messages'
        ]
        
        for endpoint in ai_endpoints:
            if endpoint in url:
                confidence += 30
                indicators.append(f"AI endpoint: {endpoint}")
                break
        
        # Pattern 3: Check for large text inputs (prompts)
        if payload and isinstance(payload, dict):
            for key in ['prompt', 'input', 'text', 'content']:
                if key in payload:
                    text_value = str(payload[key])
                    if len(text_value) > 100:
                        confidence += 15
                        indicators.append(f"Large text input detected: {len(text_value)} chars")
                        
                        # Check for code or structured data in prompt
                        if any(marker in text_value for marker in ['```', 'def ', 'class ', 'function', 'import ', 'SELECT ', 'FROM ']):
                            confidence += 20
                            indicators.append("Code or SQL in prompt - potential data exfiltration")
        
        # Pattern 4: Check headers for AI service indicators
        headers = http_request.headers
        ai_headers = [
            'openai-organization',
            'anthropic-version',
            'x-api-key',
            'anthropic-api-key'
        ]
        
        for header in ai_headers:
            if header.lower() in [h.lower() for h in headers.keys()]:
                confidence += 25
                indicators.append(f"AI service header: {header}")
        
        # Decision making
        if confidence >= 60:
            # Check if domain is approved
            domain = extract_domain(http_request.url)
            if not is_approved_ai_service(domain):
                return {
                    "action": "block",
                    "severity": "high",
                    "description": "Unauthorized AI API call detected",
                    "confidence": confidence,
                    "indicators": indicators,
                    "domain": domain,
                    "recommendation": "Block and alert security team"
                }
        elif confidence >= 40:
            return {
                "action": "alert",
                "severity": "medium",
                "description": "Suspected AI API usage",
                "confidence": confidence,
                "indicators": indicators
            }
    
    except Exception as e:
        print(f"Error analyzing payload: {e}")
    
    return None

def extract_domain(url):
    import re
    match = re.search(r'https?://([^/]+)', url)
    return match.group(1) if match else ''

def is_approved_ai_service(domain):
    # Check against whitelist of approved AI services
    approved_services = get_approved_ai_whitelist()
    return domain in approved_services

def get_approved_ai_whitelist():
    # This would be configured in Vision One
    return [
        'api.openai.com',  # If OpenAI is approved
        'api.anthropic.com',  # If Anthropic is approved
        # Add your approved AI services here
    ]
""",
            "tags": ["shadow-ai", "content-inspection", "api-security"],
            "mitre_attack": ["T1071.001"]
        }
        return rule
    
    def generate_data_exfiltration_rule(self) -> Dict:
        """Rule 3: Data Exfiltration Detection"""
        rule = {
            "name": "Shadow_AI_Data_Exfiltration",
            "description": "Detects large data uploads to AI services (potential data exfiltration)",
            "severity": "critical",
            "enabled": True,
            "script": """
# Shadow AI Data Exfiltration Detection
import re
import json

def detect_exfiltration(http_request):
    risk_score = 0
    findings = []
    sensitive_data_found = []
    
    # Check request size - large uploads are suspicious
    request_size = len(http_request.body)
    if request_size > 10240:  # > 10KB
        risk_score += 20
        findings.append(f"Large request body: {request_size} bytes")
        
        if request_size > 102400:  # > 100KB
            risk_score += 30
            findings.append("Very large upload - critical alert")
    
    try:
        body_str = http_request.body.decode('utf-8', errors='ignore')
        
        # Pattern 1: Check for code blocks
        if '```' in body_str or 'def ' in body_str or 'class ' in body_str:
            risk_score += 25
            findings.append("Source code detected in payload")
            sensitive_data_found.append("source_code")
        
        # Pattern 2: Check for SQL queries
        sql_keywords = ['SELECT ', 'INSERT ', 'UPDATE ', 'DELETE ', 'CREATE TABLE', 'DROP ']
        if any(keyword in body_str.upper() for keyword in sql_keywords):
            risk_score += 30
            findings.append("SQL queries detected - potential database schema exposure")
            sensitive_data_found.append("sql_queries")
        
        # Pattern 3: Check for sensitive keywords
        sensitive_keywords = [
            'confidential', 'secret', 'internal', 'proprietary',
            'password', 'api_key', 'token', 'credentials',
            'ssn', 'social security', 'credit card', 'account number'
        ]
        
        found_keywords = [kw for kw in sensitive_keywords if kw in body_str.lower()]
        if found_keywords:
            risk_score += 15 * len(found_keywords)
            findings.append(f"Sensitive keywords: {', '.join(found_keywords)}")
            sensitive_data_found.append("sensitive_keywords")
        
        # Pattern 4: Check for email addresses (PII)
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        emails = re.findall(email_pattern, body_str)
        if len(emails) > 3:
            risk_score += 20
            findings.append(f"Multiple email addresses detected: {len(emails)}")
            sensitive_data_found.append("pii_emails")
        
        # Pattern 5: Check for credit card patterns
        cc_pattern = r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'
        if re.search(cc_pattern, body_str):
            risk_score += 50
            findings.append("Potential credit card numbers detected")
            sensitive_data_found.append("financial_data")
        
        # Pattern 6: Check for IP addresses (infrastructure info)
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        ips = re.findall(ip_pattern, body_str)
        if len(ips) > 5:
            risk_score += 15
            findings.append(f"Multiple IP addresses: {len(ips)}")
            sensitive_data_found.append("infrastructure_data")
        
        # Pattern 7: Check for structured data (JSON, XML)
        if body_str.count('{') > 10 or body_str.count('<') > 10:
            risk_score += 15
            findings.append("Large structured data upload")
        
        # Pattern 8: Check for customer/employee IDs
        id_patterns = [
            r'\b[Ee][Mm][Pp][-_]?\d{4,8}\b',  # Employee IDs
            r'\b[Cc][Uu][Ss][Tt][-_]?\d{4,8}\b',  # Customer IDs
            r'\b[Uu][Ss][Ee][Rr][-_]?\d{4,8}\b'  # User IDs
        ]
        
        for pattern in id_patterns:
            if re.search(pattern, body_str):
                risk_score += 20
                findings.append("Employee/Customer ID patterns detected")
                sensitive_data_found.append("identifiers")
                break
        
        # Pattern 9: Check for file contents being uploaded
        file_indicators = [
            'filename', 'file_content', 'document',
            'base64', 'attachment'
        ]
        if any(indicator in body_str.lower() for indicator in file_indicators):
            risk_score += 15
            findings.append("File upload detected")
        
        # Check response for AI confirmation
        response = http_request.response
        if response:
            response_str = response.body.decode('utf-8', errors='ignore')
            if any(term in response_str.lower() for term in ['completion', 'generated', 'assistant', 'model']):
                risk_score += 20
                findings.append("AI response confirmed - data was processed by AI")
    
    except Exception as e:
        print(f"Error in exfiltration detection: {e}")
    
    # Decision logic
    if risk_score >= 70:
        return {
            "action": "block",
            "severity": "critical",
            "description": "Critical data exfiltration to AI service detected",
            "risk_score": risk_score,
            "findings": findings,
            "sensitive_data": sensitive_data_found,
            "recommendation": "IMMEDIATE ACTION: Block, capture full payload, alert SOC",
            "requires_review": True,
            "capture_full_session": True
        }
    elif risk_score >= 40:
        return {
            "action": "alert",
            "severity": "high",
            "description": "Potential data exfiltration to AI service",
            "risk_score": risk_score,
            "findings": findings,
            "sensitive_data": sensitive_data_found,
            "recommendation": "Alert security team for review"
        }
    elif risk_score >= 20:
        return {
            "action": "log",
            "severity": "medium",
            "description": "Suspicious data upload pattern",
            "risk_score": risk_score,
            "findings": findings
        }
    
    return None
""",
            "tags": ["shadow-ai", "data-exfiltration", "dlp", "critical"],
            "mitre_attack": ["T1567.002", "T1530"]
        }
        return rule
    
    def generate_header_fingerprint_rule(self) -> Dict:
        """Rule 5: Protocol & Header Analysis"""
        rule = {
            "name": "AI_Service_Header_Detection",
            "description": "Advanced header fingerprinting for AI service detection",
            "severity": "high",
            "enabled": True,
            "script": """
# AI Service Header Fingerprinting
import re

def fingerprint_ai_service(http_request):
    headers = {k.lower(): v for k, v in http_request.headers.items()}
    url = http_request.url.lower()
    matches = []
    confidence = 0
    service_identified = None
    
    # OpenAI Fingerprint
    if 'authorization' in headers:
        auth = headers['authorization']
        if auth.startswith('Bearer sk-'):
            confidence += 50
            service_identified = 'OpenAI'
            matches.append("OpenAI API key pattern detected")
            
            # Additional OpenAI indicators
            if 'openai-organization' in headers:
                confidence += 30
                matches.append("OpenAI Organization header")
    
    # Anthropic (Claude) Fingerprint
    if 'x-api-key' in headers:
        api_key = headers['x-api-key']
        if api_key.startswith('sk-ant-'):
            confidence += 50
            service_identified = 'Anthropic'
            matches.append("Anthropic API key detected")

        if 'anthropic-version' in headers:
            confidence += 30
            matches.append("Anthropic version header")

    # ClawdBot Fingerprint
    if 'x-clawdbot-key' in headers or 'clawdbot-api-key' in headers:
        confidence += 50
        service_identified = 'ClawdBot'
        matches.append("ClawdBot API key header detected")

    if 'x-clawdbot-auth' in headers:
        confidence += 40
        service_identified = 'ClawdBot'
        matches.append("ClawdBot auth header detected")

    if 'clawdbot-version' in headers or 'x-clawdbot-version' in headers:
        confidence += 30
        service_identified = 'ClawdBot'
        matches.append("ClawdBot version header detected")

    if 'authorization' in headers:
        auth = headers['authorization']
        # ClawdBot API key pattern (cb- prefix)
        if 'Bearer cb-' in auth or auth.startswith('Bearer cb_'):
            confidence += 50
            service_identified = 'ClawdBot'
            matches.append("ClawdBot Bearer token detected")

    # Google AI Fingerprint
    if 'authorization' in headers:
        auth = headers['authorization']
        if 'AIza' in auth:
            confidence += 45
            service_identified = 'Google AI'
            matches.append("Google API key pattern")
    
    if 'x-goog-api-key' in headers:
        confidence += 40
        service_identified = 'Google AI'
        matches.append("Google-specific API key header")
    
    # Cohere Fingerprint
    if 'authorization' in headers:
        auth = headers['authorization']
        if any(x in auth for x in ['Bearer co-', 'Token co-']):
            confidence += 45
            service_identified = 'Cohere'
            matches.append("Cohere API key pattern")
    
    # Hugging Face Fingerprint
    if 'authorization' in headers:
        auth = headers['authorization']
        if 'hf_' in auth:
            confidence += 45
            service_identified = 'Hugging Face'
            matches.append("Hugging Face token detected")
    
    # Replicate Fingerprint
    if 'authorization' in headers:
        auth = headers['authorization']
        if auth.startswith('Token r8_'):
            confidence += 45
            service_identified = 'Replicate'
            matches.append("Replicate API token")
    
    # Generic AI API patterns
    generic_ai_headers = [
        'x-api-key',
        'api-key',
        'x-api-token',
        'x-auth-token',
        'x-application-key'
    ]
    
    for header in generic_ai_headers:
        if header in headers and not service_identified:
            confidence += 15
            matches.append(f"Generic AI header: {header}")
    
    # URL-based detection
    ai_endpoints = [
        '/v1/chat/completions',
        '/v1/completions',
        '/v1/engines',
        '/v1/models',
        '/generate',
        '/inference',
        '/predict',
        '/api/generate',
        '/messages'
    ]
    
    for endpoint in ai_endpoints:
        if endpoint in url:
            confidence += 25
            matches.append(f"AI endpoint: {endpoint}")
    
    # Domain-based detection
    ai_domains = [
        'openai.com',
        'anthropic.com',
        'cohere.ai',
        'ai21.com',
        'huggingface.co',
        'replicate.com',
        'together.xyz',
        'together.ai',
        'groq.com',
        'mistral.ai',
        'perplexity.ai',
        'clawdbot.ai',
        'clawdbot.com',
        'api.clawdbot.com',
        'api.clawdbot.ai'
    ]
    
    for domain in ai_domains:
        if domain in url:
            confidence += 30
            if not service_identified:
                service_identified = domain.split('.')[0].title()
            matches.append(f"Known AI domain: {domain}")
    
    # WebSocket detection for streaming AI
    if 'upgrade' in headers and headers['upgrade'].lower() == 'websocket':
        if any(indicator in url for indicator in ['chat', 'stream', 'ws', 'generate']):
            confidence += 20
            matches.append("WebSocket AI streaming detected")
    
    # User-Agent analysis
    if 'user-agent' in headers:
        ua = headers['user-agent'].lower()
        sdk_indicators = [
            'openai-python',
            'anthropic-sdk',
            'langchain',
            'llama-index',
            'openai-node',
            'python-requests',  # Often used for API calls
            'axios',  # JS HTTP client
            'okhttp',  # Android/Java
            'clawdbot-sdk',
            'clawdbot-python',
            'clawdbot-node',
            'clawdbot'
        ]
        
        for indicator in sdk_indicators:
            if indicator in ua:
                confidence += 20
                matches.append(f"AI SDK detected: {indicator}")
    
    # Decision logic
    if confidence >= 50:
        # Check if domain is approved
        domain = extract_domain(http_request.url)
        is_approved = check_approved_service(service_identified, domain)
        
        if not is_approved:
            return {
                "action": "block",
                "severity": "high",
                "description": f"Unauthorized AI service detected: {service_identified or 'Unknown'}",
                "confidence": confidence,
                "matches": matches,
                "service": service_identified,
                "domain": domain,
                "recommendation": "Block and investigate API key usage"
            }
        else:
            return {
                "action": "log",
                "severity": "info",
                "description": f"Approved AI service usage: {service_identified}",
                "confidence": confidence,
                "service": service_identified
            }
    elif confidence >= 30:
        return {
            "action": "alert",
            "severity": "medium",
            "description": "Possible AI service usage",
            "confidence": confidence,
            "matches": matches
        }
    
    return None

def extract_domain(url):
    import re
    match = re.search(r'https?://([^/]+)', url)
    return match.group(1) if match else ''

def check_approved_service(service, domain):
    # Check against whitelist
    approved_config = get_approved_ai_config()
    
    if service and service in approved_config.get('services', []):
        return True
    
    if domain and domain in approved_config.get('domains', []):
        return True
    
    return False

def get_approved_ai_config():
    # This would be loaded from Vision One configuration
    return {
        "services": [],  # e.g., ['OpenAI', 'Anthropic']
        "domains": []    # e.g., ['api.openai.com']
    }
""",
            "tags": ["shadow-ai", "header-analysis", "fingerprinting"],
            "mitre_attack": ["T1071.001"]
        }
        return rule
    
    def generate_api_key_detection_rule(self) -> Dict:
        """Rule 8: Token/API Key Detection"""
        rule = {
            "name": "API_Key_Leakage_Detection",
            "description": "Detects exposed API keys in traffic (critical security issue)",
            "severity": "critical",
            "enabled": True,
            "script": """
# API Key Leakage Detection
import re

def detect_api_keys(http_request):
    keys_found = []
    locations = []
    severity = "critical"
    
    # Define API key patterns for various services
    patterns = {
        'OpenAI': r'sk-[A-Za-z0-9]{48}',
        'Anthropic': r'sk-ant-api\d{2}-[A-Za-z0-9_-]{95}',
        'Google': r'AIza[0-9A-Za-z_-]{35}',
        'Hugging Face': r'hf_[A-Za-z0-9]{32,}',
        'Cohere': r'co-[A-Za-z0-9]{40}',
        'Azure OpenAI': r'[a-f0-9]{32}',
        'AWS Bedrock': r'AKIA[0-9A-Z]{16}',
        'Replicate': r'r8_[A-Za-z0-9]{40}',
        'ClawdBot': r'cb[-_][A-Za-z0-9]{32,}'
    }
    
    # Check Authorization header
    headers = http_request.headers
    if 'Authorization' in headers:
        auth_value = headers['Authorization']
        for service, pattern in patterns.items():
            matches = re.findall(pattern, auth_value)
            if matches:
                keys_found.append({
                    'service': service,
                    'key_preview': matches[0][:15] + '...',
                    'location': 'Authorization header',
                    'full_match': matches[0]
                })
                locations.append('header')
    
    # Check other common headers
    api_key_headers = ['X-API-Key', 'Api-Key', 'X-Auth-Token', 'X-Application-Key', 'Anthropic-API-Key']
    for header_name in api_key_headers:
        if header_name in headers:
            header_value = headers[header_name]
            for service, pattern in patterns.items():
                matches = re.findall(pattern, header_value)
                if matches:
                    keys_found.append({
                        'service': service,
                        'key_preview': matches[0][:15] + '...',
                        'location': f'{header_name} header',
                        'full_match': matches[0]
                    })
                    locations.append('header')
    
    # Check request body
    try:
        body_str = http_request.body.decode('utf-8', errors='ignore')
        
        for service, pattern in patterns.items():
            matches = re.findall(pattern, body_str)
            if matches:
                for match in matches:
                    keys_found.append({
                        'service': service,
                        'key_preview': match[:15] + '...',
                        'location': 'Request body',
                        'full_match': match
                    })
                    locations.append('body')
        
        # Check for keys in JSON fields
        if '{' in body_str:
            import json
            try:
                payload = json.loads(body_str)
                key_fields = ['api_key', 'apiKey', 'token', 'secret', 'key', 'authorization']
                
                def search_dict(obj, path=''):
                    if isinstance(obj, dict):
                        for k, v in obj.items():
                            if k.lower() in key_fields:
                                for service, pattern in patterns.items():
                                    if isinstance(v, str) and re.match(pattern, v):
                                        keys_found.append({
                                            'service': service,
                                            'key_preview': v[:15] + '...',
                                            'location': f'JSON field: {path}.{k}',
                                            'full_match': v
                                        })
                            else:
                                search_dict(v, f'{path}.{k}' if path else k)
                    elif isinstance(obj, list):
                        for i, item in enumerate(obj):
                            search_dict(item, f'{path}[{i}]')
                
                search_dict(payload)
            except:
                pass
        
        # Check for config files being uploaded
        config_indicators = [
            '.env', 'config.json', 'settings.json', 'credentials',
            'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'API_KEY'
        ]
        
        if any(indicator in body_str for indicator in config_indicators):
            severity = "critical"
            locations.append('config_file')
    
    except Exception as e:
        print(f"Error checking body: {e}")
    
    # Check URL parameters (query string)
    url = http_request.url
    if '?' in url:
        query_string = url.split('?')[1]
        for service, pattern in patterns.items():
            matches = re.findall(pattern, query_string)
            if matches:
                for match in matches:
                    keys_found.append({
                        'service': service,
                        'key_preview': match[:15] + '...',
                        'location': 'URL parameter',
                        'full_match': match
                    })
                    locations.append('url')
    
    # Decision logic
    if keys_found:
        # Check if keys are being sent to legitimate services
        domain = extract_domain(http_request.url)
        is_legitimate_target = check_legitimate_endpoint(domain, keys_found)
        
        if not is_legitimate_target or 'config_file' in locations:
            return {
                "action": "block",
                "severity": "critical",
                "description": "API KEY EXPOSURE DETECTED - CRITICAL SECURITY INCIDENT",
                "keys_found": len(keys_found),
                "services": list(set(k['service'] for k in keys_found)),
                "locations": list(set(locations)),
                "details": [
                    {
                        'service': k['service'],
                        'location': k['location'],
                        'preview': k['key_preview']
                    } for k in keys_found
                ],
                "recommendation": "IMMEDIATE ACTION REQUIRED: Block traffic, capture full payload, rotate all exposed keys, alert security team",
                "capture_full_session": True,
                "alert_dlp": True,
                "user": http_request.user_id,
                "timestamp": http_request.timestamp
            }
        else:
            return {
                "action": "alert",
                "severity": "high",
                "description": "API keys detected in transit (legitimate usage)",
                "keys_found": len(keys_found),
                "services": list(set(k['service'] for k in keys_found)),
                "recommendation": "Monitor for key rotation policy compliance"
            }
    
    return None

def extract_domain(url):
    import re
    match = re.search(r'https?://([^/]+)', url)
    return match.group(1) if match else ''

def check_legitimate_endpoint(domain, keys_found):
    # Map services to their legitimate endpoints
    legitimate_mappings = {
        'OpenAI': ['api.openai.com', 'api.openai.azure.com'],
        'Anthropic': ['api.anthropic.com'],
        'Google': ['generativelanguage.googleapis.com', 'aiplatform.googleapis.com'],
        'Hugging Face': ['huggingface.co', 'api-inference.huggingface.co'],
        'Cohere': ['api.cohere.ai'],
        'Replicate': ['api.replicate.com'],
        'ClawdBot': ['api.clawdbot.com', 'api.clawdbot.ai', 'clawdbot.com', 'clawdbot.ai']
    }
    
    for key_info in keys_found:
        service = key_info['service']
        if service in legitimate_mappings:
            if domain not in legitimate_mappings[service]:
                return False  # Key being sent to wrong endpoint
    
    return True
""",
            "tags": ["shadow-ai", "api-key", "secrets", "critical", "dlp"],
            "mitre_attack": ["T1552.001", "T1552.004"]  # Credentials in Files, Private Keys
        }
        return rule
    
    def generate_behavioral_analytics_rule(self) -> Dict:
        """Rule 4: Behavioral Analytics"""
        rule = {
            "name": "AI_Usage_Behavior_Profile",
            "description": "Cumulative behavior analysis for Shadow AI detection",
            "severity": "medium",
            "enabled": True,
            "script": """
# Behavioral Analytics for Shadow AI Detection
from datetime import datetime, timedelta

def analyze_user_behavior(user_id, time_window_hours=24):
    score = 0
    anomalies = []
    
    # Get user's activity for the time window
    end_time = datetime.now()
    start_time = end_time - timedelta(hours=time_window_hours)
    
    user_requests = get_user_requests(user_id, start_time, end_time)
    
    # Metric 1: Total API calls
    total_calls = len(user_requests)
    if total_calls > 50:
        score += 15
        anomalies.append(f"High API call volume: {total_calls} in {time_window_hours}h")
    
    if total_calls > 100:
        score += 25
        anomalies.append(f"Extremely high volume: {total_calls} calls")
    
    # Metric 2: Unique endpoints accessed
    unique_endpoints = set()
    for req in user_requests:
        domain = extract_domain(req.url)
        endpoint = extract_endpoint(req.url)
        unique_endpoints.add(f"{domain}{endpoint}")
    
    if len(unique_endpoints) > 3:
        score += 20
        anomalies.append(f"Multiple AI endpoints: {len(unique_endpoints)}")
    
    # Metric 3: Upload volume
    total_upload_bytes = sum(len(req.body) for req in user_requests)
    upload_mb = total_upload_bytes / (1024 * 1024)
    
    if upload_mb > 50:
        score += 20
        anomalies.append(f"High upload volume: {upload_mb:.2f} MB")
    
    if upload_mb > 100:
        score += 30
        anomalies.append(f"Critical upload volume: {upload_mb:.2f} MB")
    
    # Metric 4: Average response time (AI inference typically 2-30 seconds)
    response_times = [req.response_time for req in user_requests if hasattr(req, 'response_time')]
    if response_times:
        avg_response_time = sum(response_times) / len(response_times)
        
        if 2 <= avg_response_time <= 30:
            score += 15
            anomalies.append(f"Response times match AI inference: {avg_response_time:.2f}s avg")
    
    # Metric 5: Request similarity (repeated similar requests)
    if len(user_requests) > 5:
        similarities = calculate_request_similarities(user_requests)
        high_similarity_pairs = sum(1 for sim in similarities if sim > 0.8)
        
        if high_similarity_pairs > 3:
            score += 15
            anomalies.append(f"Repeated similar requests: {high_similarity_pairs} pairs")
    
    # Metric 6: Time pattern analysis
    request_hours = [req.timestamp.hour for req in user_requests]
    if request_hours:
        # Check for unusual hours (e.g., late night automated usage)
        unusual_hours = sum(1 for h in request_hours if h < 6 or h > 22)
        if unusual_hours > len(request_hours) * 0.3:
            score += 10
            anomalies.append(f"Unusual hours: {unusual_hours} requests outside 6am-10pm")
    
    # Metric 7: Compare to user's baseline
    user_baseline = get_user_baseline(user_id)
    if user_baseline:
        if total_calls > user_baseline['avg_calls'] * 3:
            score += 20
            anomalies.append("Activity 3x above user baseline")
        
        if upload_mb > user_baseline['avg_upload_mb'] * 3:
            score += 20
            anomalies.append("Upload volume 3x above baseline")
    
    # Metric 8: Department comparison
    department = get_user_department(user_id)
    dept_baseline = get_department_baseline(department)
    
    if dept_baseline and total_calls > dept_baseline['p95_calls']:
        score += 15
        anomalies.append("Activity exceeds 95th percentile for department")
    
    # Metric 9: Burst detection
    bursts = detect_request_bursts(user_requests)
    if bursts > 2:
        score += 15
        anomalies.append(f"Multiple activity bursts detected: {bursts}")
    
    # Metric 10: Check for known AI API patterns
    ai_pattern_matches = 0
    for req in user_requests:
        if has_ai_api_pattern(req):
            ai_pattern_matches += 1
    
    if ai_pattern_matches > total_calls * 0.5:
        score += 30
        anomalies.append(f"High AI pattern match rate: {ai_pattern_matches}/{total_calls}")
    
    # Decision logic
    if score >= 60:
        return {
            "action": "alert",
            "severity": "high",
            "description": "Abnormal AI usage behavior detected",
            "user_id": user_id,
            "score": score,
            "anomalies": anomalies,
            "metrics": {
                "total_calls": total_calls,
                "unique_endpoints": len(unique_endpoints),
                "upload_mb": upload_mb,
                "time_window": f"{time_window_hours}h"
            },
            "recommendation": "Review user activity and potentially restrict access"
        }
    elif score >= 40:
        return {
            "action": "log",
            "severity": "medium",
            "description": "Elevated AI usage detected",
            "user_id": user_id,
            "score": score,
            "anomalies": anomalies
        }
    
    return None

def get_user_requests(user_id, start_time, end_time):
    # Query Vision One data lake for user requests
    return query_http_requests(user_id=user_id, start_time=start_time, end_time=end_time)

def extract_domain(url):
    import re
    match = re.search(r'https?://([^/]+)', url)
    return match.group(1) if match else ''

def extract_endpoint(url):
    import re
    match = re.search(r'https?://[^/]+(/[^?]*)', url)
    return match.group(1) if match else '/'

def calculate_request_similarities(requests):
    # Calculate cosine similarity between request bodies
    similarities = []
    for i in range(len(requests)):
        for j in range(i+1, len(requests)):
            sim = cosine_similarity(requests[i].body, requests[j].body)
            similarities.append(sim)
    return similarities

def cosine_similarity(text1, text2):
    # Simple implementation - would use proper NLP in production
    from collections import Counter
    import math
    
    words1 = Counter(str(text1).split())
    words2 = Counter(str(text2).split())
    
    intersection = set(words1.keys()) & set(words2.keys())
    numerator = sum(words1[x] * words2[x] for x in intersection)
    
    sum1 = sum(words1[x]**2 for x in words1.keys())
    sum2 = sum(words2[x]**2 for x in words2.keys())
    denominator = math.sqrt(sum1) * math.sqrt(sum2)
    
    return numerator / denominator if denominator else 0

def get_user_baseline(user_id):
    # Get user's historical baseline (30-day avg)
    return query_user_baseline(user_id, days=30)

def get_user_department(user_id):
    return query_user_info(user_id).get('department')

def get_department_baseline(department):
    return query_department_baseline(department)

def detect_request_bursts(requests, burst_threshold=10, time_window_minutes=5):
    # Detect bursts of activity
    if len(requests) < burst_threshold:
        return 0
    
    from datetime import timedelta
    bursts = 0
    
    sorted_requests = sorted(requests, key=lambda x: x.timestamp)
    
    for i in range(len(sorted_requests) - burst_threshold + 1):
        window_start = sorted_requests[i].timestamp
        window_end = window_start + timedelta(minutes=time_window_minutes)
        
        count_in_window = sum(1 for req in sorted_requests[i:] 
                             if req.timestamp <= window_end)
        
        if count_in_window >= burst_threshold:
            bursts += 1
    
    return bursts

def has_ai_api_pattern(request):
    # Quick check for AI API indicators
    body_str = str(request.body).lower()
    return any(indicator in body_str for indicator in 
              ['model', 'prompt', 'messages', 'temperature', 'max_tokens'])
""",
            "tags": ["shadow-ai", "behavioral-analytics", "ueba"],
            "mitre_attack": ["T1078", "T1071"]
        }
        return rule
    
    def deploy_all_rules(self) -> Dict:
        """Deploy all Shadow AI detection rules"""
        results = {
            "success": [],
            "failed": [],
            "timestamp": datetime.now().isoformat()
        }
        
        rules = [
            ("API Pattern Detection", self.generate_api_pattern_detection_rule),
            ("Payload Signature Detection", self.generate_ai_payload_signature_rule),
            ("Data Exfiltration Detection", self.generate_data_exfiltration_rule),
            ("Header Fingerprinting", self.generate_header_fingerprint_rule),
            ("API Key Detection", self.generate_api_key_detection_rule),
            ("Behavioral Analytics", self.generate_behavioral_analytics_rule),
        ]
        
        for rule_name, rule_generator in rules:
            try:
                print(f"\n[+] Deploying: {rule_name}")
                rule_data = rule_generator()
                
                response = self.api.create_custom_script(rule_data)
                
                results["success"].append({
                    "name": rule_name,
                    "id": response.get("id"),
                    "status": "deployed"
                })
                print(f"[✓] Successfully deployed: {rule_name}")
                self.rules_created.append(rule_data)
                
                time.sleep(1)  # Rate limiting
                
            except Exception as e:
                results["failed"].append({
                    "name": rule_name,
                    "error": str(e)
                })
                print(f"[✗] Failed to deploy {rule_name}: {e}")
        
        return results


def main():
    """Main execution function"""
    print("=" * 70)
    print("Trend Vision One - Shadow AI Detection Rule Deployment")
    print("Region: US")
    print("=" * 70)
    
    # Configuration
    api_key = input("\nEnter your Trend Vision One API Key: ").strip()
    
    if not api_key:
        print("[!] Error: API key is required")
        return
    
    config = TrendVisionOneConfig(
        api_key=api_key,
        region="us"
    )
    
    # Initialize API client
    api_client = TrendVisionOneAPI(config)
    
    # Initialize rule generator
    rule_generator = ShadowAIRuleGenerator(api_client)
    
    print("\n[*] Starting Shadow AI rule deployment...")
    print("[*] This will create 6 advanced detection rules\n")
    
    # Deploy all rules
    results = rule_generator.deploy_all_rules()
    
    # Print summary
    print("\n" + "=" * 70)
    print("DEPLOYMENT SUMMARY")
    print("=" * 70)
    print(f"\nSuccessful: {len(results['success'])}")
    print(f"Failed: {len(results['failed'])}")
    
    if results['success']:
        print("\n[✓] Successfully Deployed Rules:")
        for rule in results['success']:
            print(f"  - {rule['name']} (ID: {rule.get('id', 'N/A')})")
    
    if results['failed']:
        print("\n[✗] Failed Deployments:")
        for rule in results['failed']:
            print(f"  - {rule['name']}: {rule['error']}")
    
    # Save deployment report
    report_file = f"shadow_ai_deployment_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"\n[*] Deployment report saved to: {report_file}")
    print("\n[*] Next Steps:")
    print("  1. Log into Trend Vision One console")
    print("  2. Navigate to XDR > Custom Detection Rules")
    print("  3. Verify all rules are active")
    print("  4. Configure alert notifications")
    print("  5. Review detection logs after 24 hours")
    print("\n" + "=" * 70)


if __name__ == "__main__":
    main()
