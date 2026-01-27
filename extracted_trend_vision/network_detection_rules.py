#!/usr/bin/env python3
"""
Trend Vision One - Shadow AI DNS & Network Detection Rules
Network-level detection for Shadow AI usage via DNS queries and traffic patterns
"""

import json
from datetime import datetime
from typing import Dict, List

class ShadowAIDNSNetworkRules:
    """Generate DNS and network-level detection rules"""
    
    def __init__(self, api_client):
        self.api = api_client
    
    def generate_dns_detection_rule(self) -> Dict:
        """DNS-based Shadow AI detection"""
        rule = {
            "name": "Shadow_AI_DNS_Detection",
            "description": "Monitors DNS queries for known and suspected AI service domains",
            "severity": "medium",
            "enabled": True,
            "rule_type": "network",
            "conditions": {
                "dns_queries": {
                    "known_ai_domains": [
                        "*.openai.com",
                        "*.anthropic.com",
                        "*.cohere.ai",
                        "*.ai21.com",
                        "*.huggingface.co",
                        "*.replicate.com",
                        "*.together.xyz",
                        "*.together.ai",
                        "*.perplexity.ai",
                        "*.character.ai",
                        "*.poe.com",
                        "*.mistral.ai",
                        "*.groq.com",
                        "*.deepmind.google.com",
                        "*.ai.google.dev",
                        "generativelanguage.googleapis.com",
                        "*.deepseek.com",
                        "*.stability.ai",
                        "*.midjourney.com",
                        "api.elevenlabs.io",
                        "*.runpod.io",
                        "*.modal.com",
                        "*.clawdbot.ai",
                        "*.clawdbot.com",
                        "api.clawdbot.ai",
                        "api.clawdbot.com"
                    ],
                    "pattern_matching": {
                        "subdomain_patterns": [
                            "api.*",
                            "inference.*",
                            "chat.*",
                            "*-api.*",
                            "ai.*",
                            "llm.*",
                            "gpt.*"
                        ],
                        "high_entropy_subdomains": True,
                        "recently_registered": {
                            "enabled": True,
                            "days_threshold": 90
                        }
                    }
                }
            },
            "actions": {
                "on_match": "alert",
                "log_query": True,
                "correlate_with_http": True,
                "enrich_with_whois": True
            },
            "script": """
# DNS Shadow AI Detection
def analyze_dns_query(dns_query):
    domain = dns_query.query_name.lower()
    risk_score = 0
    indicators = []
    
    # Known AI service domains
    known_ai_domains = [
        'openai.com', 'anthropic.com', 'cohere.ai', 'ai21.com',
        'huggingface.co', 'replicate.com', 'together.xyz', 'together.ai',
        'perplexity.ai', 'character.ai', 'poe.com', 'mistral.ai',
        'groq.com', 'deepseek.com', 'stability.ai', 'elevenlabs.io',
        'runpod.io', 'modal.com', 'deepmind.google.com',
        'clawdbot.ai', 'clawdbot.com'
    ]
    
    # Check against known domains
    for ai_domain in known_ai_domains:
        if ai_domain in domain:
            risk_score += 40
            indicators.append(f"Known AI domain: {ai_domain}")
            
            # Check if it's an API subdomain
            if any(sub in domain for sub in ['api.', 'inference.', 'chat.']):
                risk_score += 20
                indicators.append("API subdomain detected")
            
            break
    
    # Pattern-based detection
    ai_indicators_in_domain = ['api', 'inference', 'chat', 'ai', 'llm', 'gpt', 'ml', 'model']
    matched_indicators = [ind for ind in ai_indicators_in_domain if ind in domain]
    
    if matched_indicators and domain not in known_ai_domains:
        risk_score += 15
        indicators.append(f"AI-related keywords: {', '.join(matched_indicators)}")
    
    # High entropy subdomain check (possible proxy)
    subdomain = domain.split('.')[0] if '.' in domain else domain
    entropy = calculate_entropy(subdomain)
    
    if entropy > 3.5 and len(subdomain) > 15:
        risk_score += 20
        indicators.append(f"High entropy subdomain (possible proxy): {entropy:.2f}")
    
    # Check domain age
    domain_age = get_domain_age(domain)
    if domain_age and domain_age < 90:
        risk_score += 15
        indicators.append(f"Recently registered domain: {domain_age} days")
    
    # Check query frequency
    query_count = get_query_count(domain, hours=24)
    if query_count > 50:
        risk_score += 15
        indicators.append(f"High query frequency: {query_count} queries/24h")
    
    # Check if domain is on approved list
    if is_approved_domain(domain):
        return {
            "action": "log",
            "severity": "info",
            "description": f"Approved AI service access: {domain}",
            "domain": domain
        }
    
    # Decision logic
    if risk_score >= 50:
        return {
            "action": "alert",
            "severity": "high",
            "description": "Shadow AI domain detected via DNS",
            "domain": domain,
            "risk_score": risk_score,
            "indicators": indicators,
            "user": dns_query.user_id,
            "recommendation": "Investigate and correlate with HTTP traffic"
        }
    elif risk_score >= 30:
        return {
            "action": "log",
            "severity": "medium",
            "description": "Suspicious AI-related domain",
            "domain": domain,
            "risk_score": risk_score,
            "indicators": indicators
        }
    
    return None

def calculate_entropy(text):
    import math
    from collections import Counter
    
    if not text:
        return 0
    
    counter = Counter(text)
    length = len(text)
    entropy = -sum((count/length) * math.log2(count/length) for count in counter.values())
    return entropy

def get_domain_age(domain):
    # Query WHOIS or domain reputation service
    return query_domain_age(domain)

def get_query_count(domain, hours=24):
    # Query DNS logs
    return query_dns_count(domain, hours)

def is_approved_domain(domain):
    approved = get_approved_domains()
    return any(approved_domain in domain for approved_domain in approved)

def get_approved_domains():
    # Load from configuration
    return []  # Configure with approved AI services
""",
            "tags": ["shadow-ai", "dns", "network"],
            "mitre_attack": ["T1071.004"]  # DNS Application Layer Protocol
        }
        return rule
    
    def generate_cloud_proxy_detection_rule(self) -> Dict:
        """Detect cloud function proxies to AI services"""
        rule = {
            "name": "AI_Proxy_Wrapper_Detection",
            "description": "Detects usage of cloud functions and proxies to access AI services",
            "severity": "high",
            "enabled": True,
            "rule_type": "network",
            "script": """
# AI Proxy and Wrapper Detection
def detect_ai_proxy(network_flow):
    proxy_indicators = []
    confidence = 0
    
    destination = network_flow.destination
    
    # Known cloud compute platforms that could proxy AI requests
    cloud_platforms = {
        'AWS Lambda': [
            'lambda.amazonaws.com',
            'execute-api.amazonaws.com'
        ],
        'Azure Functions': [
            'azurewebsites.net',
            'azure-api.net'
        ],
        'Google Cloud Functions': [
            'cloudfunctions.net',
            'run.app'
        ],
        'Cloudflare Workers': [
            'workers.dev',
            'workers.cloudflare.com'
        ],
        'Vercel': [
            'vercel.app',
            'vercel.dev'
        ],
        'Netlify': [
            'netlify.app',
            'netlify.com'
        ]
    }
    
    # Check if destination is a cloud platform
    platform_detected = None
    for platform, domains in cloud_platforms.items():
        if any(domain in destination.lower() for domain in domains):
            confidence += 20
            platform_detected = platform
            proxy_indicators.append(f"Cloud platform detected: {platform}")
            break
    
    if not platform_detected:
        return None
    
    # Analyze traffic pattern
    request_size = network_flow.bytes_sent
    response_size = network_flow.bytes_received
    
    # Large request + response pattern (typical for AI)
    if request_size > 1024 and response_size > 500:
        confidence += 15
        proxy_indicators.append(f"AI-typical payload sizes: {request_size}→{response_size} bytes")
    
    # Check response latency (AI inference time)
    latency = network_flow.response_time_ms
    if 2000 <= latency <= 30000:  # 2-30 seconds
        confidence += 20
        proxy_indicators.append(f"Latency matches AI inference: {latency}ms")
    
    # Check for correlation with known AI service IP ranges
    subsequent_connections = get_subsequent_connections(
        source=network_flow.source,
        time_window_seconds=30
    )
    
    ai_service_connections = []
    for conn in subsequent_connections:
        if is_known_ai_ip(conn.destination_ip):
            ai_service_connections.append(conn.destination_ip)
            confidence += 30
    
    if ai_service_connections:
        proxy_indicators.append(f"Egress to AI IPs: {', '.join(ai_service_connections)}")
    
    # Check for request chaining pattern
    if has_correlation_id_pattern(network_flow):
        confidence += 15
        proxy_indicators.append("Request chaining detected (correlation IDs)")
    
    # Analyze HTTP headers if available
    if network_flow.http_headers:
        headers = network_flow.http_headers
        
        # Check for pass-through headers
        passthrough_headers = ['x-forwarded-for', 'x-real-ip', 'x-api-key-forwarded']
        found_passthrough = [h for h in passthrough_headers if h in headers]
        
        if found_passthrough:
            confidence += 20
            proxy_indicators.append(f"Proxy headers: {', '.join(found_passthrough)}")
    
    # Check user behavior
    user_id = network_flow.user_id
    user_activity = get_user_activity(user_id, hours=24)
    
    # Count total cloud function calls
    cloud_function_calls = sum(1 for act in user_activity 
                               if is_cloud_platform(act.destination))
    
    if cloud_function_calls > 20:
        confidence += 15
        proxy_indicators.append(f"High cloud function usage: {cloud_function_calls}/24h")
    
    # Decision logic
    if confidence >= 60:
        return {
            "action": "alert",
            "severity": "high",
            "description": "AI proxy/wrapper detected via cloud function",
            "platform": platform_detected,
            "confidence": confidence,
            "indicators": proxy_indicators,
            "user": user_id,
            "destination": destination,
            "ai_connections": ai_service_connections,
            "recommendation": "Investigate cloud function code and block if unauthorized"
        }
    elif confidence >= 40:
        return {
            "action": "log",
            "severity": "medium",
            "description": "Possible AI proxy via cloud function",
            "platform": platform_detected,
            "confidence": confidence,
            "indicators": proxy_indicators
        }
    
    return None

def get_subsequent_connections(source, time_window_seconds):
    # Query network flows from same source within time window
    return query_network_flows(source=source, time_window=time_window_seconds)

def is_known_ai_ip(ip_address):
    # Check against known AI service IP ranges
    ai_ip_ranges = get_ai_service_ip_ranges()
    return check_ip_in_ranges(ip_address, ai_ip_ranges)

def get_ai_service_ip_ranges():
    # Known AI service IP ranges (would be maintained and updated)
    return {
        'OpenAI': ['13.107.238.0/24', '20.98.192.0/18'],
        'Anthropic': ['34.120.0.0/16'],
        'Google AI': ['34.64.0.0/10', '35.186.0.0/16'],
        # Add more ranges
    }

def check_ip_in_ranges(ip, ranges):
    import ipaddress
    ip_obj = ipaddress.ip_address(ip)
    
    for service, cidrs in ranges.items():
        for cidr in cidrs:
            if ip_obj in ipaddress.ip_network(cidr):
                return True
    return False

def has_correlation_id_pattern(network_flow):
    # Check for correlation ID headers that indicate chaining
    if network_flow.http_headers:
        correlation_headers = ['x-correlation-id', 'x-request-id', 'traceparent']
        return any(h in network_flow.http_headers for h in correlation_headers)
    return False

def get_user_activity(user_id, hours):
    return query_user_network_activity(user_id, hours)

def is_cloud_platform(destination):
    cloud_keywords = ['lambda', 'cloudfunctions', 'workers', 'vercel', 'netlify', 'azure']
    return any(keyword in destination.lower() for keyword in cloud_keywords)
""",
            "tags": ["shadow-ai", "proxy-detection", "cloud-functions"],
            "mitre_attack": ["T1090", "T1071.001"]  # Proxy, Application Layer Protocol
        }
        return rule
    
    def generate_network_volume_anomaly_rule(self) -> Dict:
        """Detect unusual network traffic volumes to AI services"""
        rule = {
            "name": "Shadow_AI_Network_Volume_Anomaly",
            "description": "Detects unusual network traffic volumes that may indicate Shadow AI usage",
            "severity": "medium",
            "enabled": True,
            "rule_type": "network_analytics",
            "script": """
# Network Volume Anomaly Detection for Shadow AI
def analyze_network_volume(user_id, time_window_hours=24):
    anomalies = []
    risk_score = 0
    
    # Get user's network activity
    network_activity = get_user_network_activity(user_id, time_window_hours)
    
    # Calculate total upload volume
    total_upload_mb = sum(flow.bytes_sent for flow in network_activity) / (1024 * 1024)
    
    # Calculate total download volume
    total_download_mb = sum(flow.bytes_received for flow in network_activity) / (1024 * 1024)
    
    # Get user baseline
    baseline = get_user_network_baseline(user_id)
    
    # Check upload anomaly
    if baseline:
        upload_ratio = total_upload_mb / baseline['avg_upload_mb'] if baseline['avg_upload_mb'] > 0 else 0
        
        if upload_ratio > 3:
            risk_score += 25
            anomalies.append(f"Upload volume 3x above baseline: {total_upload_mb:.2f} MB")
        
        if upload_ratio > 5:
            risk_score += 25
            anomalies.append(f"Critical upload spike: {upload_ratio:.1f}x baseline")
    
    # Check for sustained high volume
    if total_upload_mb > 100:
        risk_score += 20
        anomalies.append(f"High absolute upload volume: {total_upload_mb:.2f} MB")
    
    # Analyze destination diversity
    unique_destinations = set(flow.destination for flow in network_activity)
    
    if len(unique_destinations) > 10:
        risk_score += 15
        anomalies.append(f"High destination diversity: {len(unique_destinations)} endpoints")
    
    # Check for HTTPS traffic to unknown destinations
    unknown_https_volume = 0
    for flow in network_activity:
        if flow.port == 443 and not is_known_corporate_destination(flow.destination):
            unknown_https_volume += flow.bytes_sent
    
    unknown_https_mb = unknown_https_volume / (1024 * 1024)
    if unknown_https_mb > 50:
        risk_score += 20
        anomalies.append(f"High HTTPS volume to unknown destinations: {unknown_https_mb:.2f} MB")
    
    # Check upload/download ratio (AI typically has high upload, moderate download)
    if total_upload_mb > 10 and total_download_mb > 1:
        ratio = total_upload_mb / total_download_mb
        
        if 5 < ratio < 50:  # Typical AI API ratio
            risk_score += 15
            anomalies.append(f"Upload/download ratio typical of AI: {ratio:.1f}:1")
    
    # Time-of-day analysis
    hourly_distribution = analyze_hourly_distribution(network_activity)
    if has_unusual_time_pattern(hourly_distribution):
        risk_score += 10
        anomalies.append("Unusual time-of-day pattern detected")
    
    # Check for burst patterns
    bursts = detect_traffic_bursts(network_activity)
    if bursts > 3:
        risk_score += 15
        anomalies.append(f"Multiple traffic bursts: {bursts}")
    
    # Decision logic
    if risk_score >= 50:
        return {
            "action": "alert",
            "severity": "high",
            "description": "Network volume anomaly suggests Shadow AI usage",
            "user_id": user_id,
            "risk_score": risk_score,
            "anomalies": anomalies,
            "metrics": {
                "upload_mb": total_upload_mb,
                "download_mb": total_download_mb,
                "unique_destinations": len(unique_destinations),
                "time_window_hours": time_window_hours
            },
            "recommendation": "Investigate network destinations and user activity"
        }
    elif risk_score >= 30:
        return {
            "action": "log",
            "severity": "medium",
            "description": "Elevated network volume detected",
            "user_id": user_id,
            "risk_score": risk_score,
            "anomalies": anomalies
        }
    
    return None

def get_user_network_activity(user_id, hours):
    return query_network_flows(user_id=user_id, hours=hours)

def get_user_network_baseline(user_id):
    # Get 30-day baseline
    return query_user_baseline(user_id, metric='network', days=30)

def is_known_corporate_destination(destination):
    # Check against corporate whitelist
    corporate_domains = get_corporate_approved_domains()
    return any(domain in destination for domain in corporate_domains)

def analyze_hourly_distribution(network_activity):
    hourly_counts = {}
    for flow in network_activity:
        hour = flow.timestamp.hour
        hourly_counts[hour] = hourly_counts.get(hour, 0) + 1
    return hourly_counts

def has_unusual_time_pattern(hourly_distribution):
    # Check if activity concentrated in unusual hours
    unusual_hours = [h for h in range(0, 6)] + [h for h in range(22, 24)]
    unusual_activity = sum(hourly_distribution.get(h, 0) for h in unusual_hours)
    total_activity = sum(hourly_distribution.values())
    
    return unusual_activity > total_activity * 0.3

def detect_traffic_bursts(network_activity, burst_threshold_mb=10, time_window_minutes=5):
    from datetime import timedelta
    
    bursts = 0
    sorted_flows = sorted(network_activity, key=lambda x: x.timestamp)
    
    i = 0
    while i < len(sorted_flows):
        window_start = sorted_flows[i].timestamp
        window_end = window_start + timedelta(minutes=time_window_minutes)
        
        volume = 0
        j = i
        while j < len(sorted_flows) and sorted_flows[j].timestamp <= window_end:
            volume += sorted_flows[j].bytes_sent
            j += 1
        
        volume_mb = volume / (1024 * 1024)
        if volume_mb > burst_threshold_mb:
            bursts += 1
            i = j
        else:
            i += 1
    
    return bursts
""",
            "tags": ["shadow-ai", "network-anomaly", "volume-analysis"],
            "mitre_attack": ["T1071", "T1567"]
        }
        return rule
    
    def deploy_network_rules(self):
        """Deploy all network-level detection rules"""
        print("\n[*] Deploying Network-Level Shadow AI Detection Rules...")
        
        rules = [
            ("DNS Detection", self.generate_dns_detection_rule),
            ("Proxy/Wrapper Detection", self.generate_cloud_proxy_detection_rule),
            ("Network Volume Anomaly", self.generate_network_volume_anomaly_rule),
        ]
        
        results = {"success": [], "failed": []}
        
        for rule_name, rule_generator in rules:
            try:
                print(f"\n[+] Deploying: {rule_name}")
                rule_data = rule_generator()
                
                response = self.api.create_network_rule(rule_data)
                
                results["success"].append({
                    "name": rule_name,
                    "id": response.get("id"),
                    "type": "network"
                })
                print(f"[✓] Successfully deployed: {rule_name}")
                
            except Exception as e:
                results["failed"].append({
                    "name": rule_name,
                    "error": str(e)
                })
                print(f"[✗] Failed to deploy {rule_name}: {e}")
        
        return results


if __name__ == "__main__":
    print("This module should be imported by the main deployment script")
    print("Run: python trend_vision_one_shadow_ai.py")
