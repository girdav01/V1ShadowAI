#!/usr/bin/env python3
"""
Trend Vision One - Shadow AI DLP (Data Loss Prevention) Rules
Specialized DLP rules to prevent sensitive data exfiltration to AI services
"""

import json
from typing import Dict, List

class ShadowAIDLPRules:
    """Generate DLP rules for Shadow AI protection"""
    
    def __init__(self, api_client):
        self.api = api_client
    
    def generate_source_code_protection_rule(self) -> Dict:
        """Protect source code from being sent to AI"""
        rule = {
            "name": "Shadow_AI_Source_Code_Protection",
            "description": "Prevents source code from being uploaded to unauthorized AI services",
            "severity": "critical",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "source_code_indicators": [
                    {
                        "pattern_type": "regex",
                        "pattern": r"(def\s+\w+\s*\(|class\s+\w+\s*[:(]|function\s+\w+\s*\()",
                        "description": "Function/class definitions"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(import\s+\w+|from\s+\w+\s+import|require\s*\(|#include\s*<)",
                        "description": "Import statements"
                    },
                    {
                        "pattern_type": "keyword",
                        "keywords": ["```python", "```javascript", "```java", "```cpp", "```go", "```rust"],
                        "description": "Code blocks in markdown"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)",
                        "description": "SQL queries"
                    }
                ],
                "file_extensions": [
                    ".py", ".js", ".java", ".cpp", ".c", ".h", ".go", ".rs",
                    ".ts", ".jsx", ".tsx", ".php", ".rb", ".swift", ".kt",
                    ".cs", ".sql", ".sh", ".bash"
                ]
            },
            "context_requirements": {
                "minimum_code_lines": 5,
                "minimum_functions": 2
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "log_full_content": True,
                "notify_user": True
            },
            "exceptions": {
                "approved_ai_services": [],
                "public_code_snippets": False
            }
        }
        return rule
    
    def generate_credentials_protection_rule(self) -> Dict:
        """Protect credentials and secrets"""
        rule = {
            "name": "Shadow_AI_Credentials_Protection",
            "description": "Blocks credentials, API keys, and secrets from being sent to AI",
            "severity": "critical",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "credentials": [
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"]?[\w@#$%^&*()]+['\"]?",
                        "description": "Password assignments"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(api[_-]?key|apikey|api[_-]?secret)\s*[=:]\s*['\"]?[\w-]{20,}['\"]?",
                        "description": "API keys"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*[=:]\s*['\"]?[\w.-]{20,}['\"]?",
                        "description": "Access tokens"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(secret[_-]?key|private[_-]?key)\s*[=:]\s*['\"]?[\w-]{20,}['\"]?",
                        "description": "Secret keys"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----",
                        "description": "Private key headers"
                    }
                ],
                "aws_credentials": [
                    {
                        "pattern_type": "regex",
                        "pattern": r"AKIA[0-9A-Z]{16}",
                        "description": "AWS Access Key ID"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)aws[_-]?secret[_-]?access[_-]?key",
                        "description": "AWS Secret Key"
                    }
                ],
                "database_credentials": [
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(mongodb|mysql|postgresql|mssql):\/\/[\w:@.-]+",
                        "description": "Database connection strings"
                    }
                ]
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "alert_severity": "critical",
                "require_incident_report": True,
                "capture_full_session": True
            }
        }
        return rule
    
    def generate_pii_protection_rule(self) -> Dict:
        """Protect PII and sensitive personal data"""
        rule = {
            "name": "Shadow_AI_PII_Protection",
            "description": "Prevents PII from being sent to unauthorized AI services",
            "severity": "high",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "email_addresses": {
                    "pattern_type": "regex",
                    "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
                    "threshold": 5,
                    "description": "Multiple email addresses"
                },
                "phone_numbers": {
                    "pattern_type": "regex",
                    "pattern": r"(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}",
                    "threshold": 3,
                    "description": "Phone numbers"
                },
                "ssn": {
                    "pattern_type": "regex",
                    "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
                    "threshold": 1,
                    "description": "Social Security Numbers"
                },
                "credit_cards": {
                    "pattern_type": "regex",
                    "pattern": r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
                    "threshold": 1,
                    "description": "Credit card numbers"
                },
                "drivers_license": {
                    "pattern_type": "regex",
                    "pattern": r"\b[A-Z]{1,2}\d{5,8}\b",
                    "threshold": 2,
                    "description": "Driver's license numbers"
                },
                "medical_records": {
                    "pattern_type": "keyword",
                    "keywords": ["medical record", "patient id", "diagnosis", "prescription"],
                    "threshold": 3,
                    "description": "Medical information"
                }
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "alert_compliance_team": True,
                "log_pii_type": True
            },
            "compliance": {
                "gdpr": True,
                "hipaa": True,
                "ccpa": True
            }
        }
        return rule
    
    def generate_financial_data_protection_rule(self) -> Dict:
        """Protect financial data and business intelligence"""
        rule = {
            "name": "Shadow_AI_Financial_Data_Protection",
            "description": "Prevents financial data from being sent to AI services",
            "severity": "high",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "financial_keywords": {
                    "pattern_type": "keyword_combination",
                    "keywords": [
                        ["revenue", "million", "quarterly"],
                        ["profit", "loss", "margin"],
                        ["earnings", "forecast", "guidance"],
                        ["acquisition", "price", "valuation"],
                        ["budget", "allocation", "fiscal"],
                        ["salary", "compensation", "bonus"]
                    ],
                    "threshold": 2,
                    "description": "Financial terms combination"
                },
                "financial_figures": {
                    "pattern_type": "regex",
                    "pattern": r"\$\d{1,3}(,\d{3})*(\.\d{2})?[MBK]?",
                    "threshold": 5,
                    "description": "Multiple financial amounts"
                },
                "account_numbers": {
                    "pattern_type": "regex",
                    "pattern": r"\b\d{8,17}\b",
                    "context_keywords": ["account", "routing", "bank"],
                    "description": "Bank account numbers"
                },
                "confidential_markers": {
                    "pattern_type": "keyword",
                    "keywords": [
                        "confidential", "proprietary", "trade secret",
                        "internal only", "restricted", "privileged"
                    ],
                    "description": "Confidentiality markers"
                }
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "alert_legal_team": True,
                "classification": "financial"
            }
        }
        return rule
    
    def generate_customer_data_protection_rule(self) -> Dict:
        """Protect customer and client data"""
        rule = {
            "name": "Shadow_AI_Customer_Data_Protection",
            "description": "Prevents customer data from being sent to AI services",
            "severity": "high",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "customer_identifiers": [
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(customer[_-]?id|client[_-]?id|account[_-]?id)\s*[=:]\s*[\w-]{5,}",
                        "threshold": 3,
                        "description": "Customer IDs"
                    },
                    {
                        "pattern_type": "regex",
                        "pattern": r"(?i)(cust|client)\d{4,10}",
                        "threshold": 5,
                        "description": "Customer number patterns"
                    }
                ],
                "customer_lists": {
                    "pattern_type": "structured_data",
                    "indicators": ["name", "email", "address", "phone"],
                    "min_records": 10,
                    "description": "Customer database exports"
                },
                "crm_exports": {
                    "pattern_type": "keyword",
                    "keywords": ["salesforce", "hubspot", "crm export", "contact list"],
                    "context": "large_dataset",
                    "description": "CRM data exports"
                }
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "classification": "customer_data"
            }
        }
        return rule
    
    def generate_intellectual_property_rule(self) -> Dict:
        """Protect intellectual property"""
        rule = {
            "name": "Shadow_AI_IP_Protection",
            "description": "Prevents intellectual property from being sent to AI",
            "severity": "critical",
            "enabled": True,
            "rule_type": "dlp",
            "data_patterns": {
                "patent_information": {
                    "pattern_type": "keyword_combination",
                    "keywords": [
                        ["patent", "application", "invention"],
                        ["patent", "pending", "filed"],
                        ["intellectual property", "proprietary", "technology"]
                    ],
                    "description": "Patent-related content"
                },
                "trade_secrets": {
                    "pattern_type": "keyword",
                    "keywords": [
                        "trade secret", "proprietary formula", "confidential process",
                        "manufacturing process", "secret recipe"
                    ],
                    "description": "Trade secret markers"
                },
                "technical_specifications": {
                    "pattern_type": "keyword_combination",
                    "keywords": [
                        ["specification", "technical", "design"],
                        ["architecture", "system", "proprietary"],
                        ["blueprint", "schematic", "diagram"]
                    ],
                    "threshold": 2,
                    "description": "Technical specifications"
                },
                "research_data": {
                    "pattern_type": "keyword",
                    "keywords": [
                        "unpublished research", "experimental results",
                        "research and development", "r&d project"
                    ],
                    "description": "Research data"
                }
            },
            "actions": {
                "on_match": "block",
                "alert_security_team": True,
                "alert_legal_team": True,
                "alert_ip_team": True,
                "classification": "intellectual_property",
                "severity": "critical"
            }
        }
        return rule
    
    def deploy_dlp_rules(self):
        """Deploy all DLP rules"""
        print("\n[*] Deploying DLP Rules for Shadow AI Protection...")
        
        rules = [
            ("Source Code Protection", self.generate_source_code_protection_rule),
            ("Credentials Protection", self.generate_credentials_protection_rule),
            ("PII Protection", self.generate_pii_protection_rule),
            ("Financial Data Protection", self.generate_financial_data_protection_rule),
            ("Customer Data Protection", self.generate_customer_data_protection_rule),
            ("Intellectual Property Protection", self.generate_intellectual_property_rule),
        ]
        
        results = {"success": [], "failed": []}
        
        for rule_name, rule_generator in rules:
            try:
                print(f"\n[+] Deploying: {rule_name}")
                rule_data = rule_generator()
                
                response = self.api.create_dlp_rule(rule_data)
                
                results["success"].append({
                    "name": rule_name,
                    "id": response.get("id"),
                    "type": "dlp"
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
