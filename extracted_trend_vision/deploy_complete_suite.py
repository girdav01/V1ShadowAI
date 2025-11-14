#!/usr/bin/env python3
"""
Trend Vision One - Complete Shadow AI Detection Deployment
Comprehensive deployment script that deploys all Shadow AI detection rules
"""

import sys
import json
import time
from datetime import datetime
from trend_vision_one_shadow_ai import (
    TrendVisionOneConfig, 
    TrendVisionOneAPI, 
    ShadowAIRuleGenerator
)
from network_detection_rules import ShadowAIDNSNetworkRules
from dlp_rules import ShadowAIDLPRules


class ComprehensiveShadowAIDeployment:
    """Deploy complete Shadow AI detection suite"""
    
    def __init__(self, api_key: str, region: str = "us"):
        self.config = TrendVisionOneConfig(api_key=api_key, region=region)
        self.api = TrendVisionOneAPI(self.config)
        
        # Initialize all rule generators
        self.application_rules = ShadowAIRuleGenerator(self.api)
        self.network_rules = ShadowAIDNSNetworkRules(self.api)
        self.dlp_rules = ShadowAIDLPRules(self.api)
        
        self.deployment_summary = {
            "timestamp": datetime.now().isoformat(),
            "region": region,
            "application_layer": {"success": [], "failed": []},
            "network_layer": {"success": [], "failed": []},
            "dlp_layer": {"success": [], "failed": []},
            "total_rules_deployed": 0,
            "total_rules_failed": 0
        }
    
    def display_banner(self):
        """Display deployment banner"""
        print("\n" + "=" * 80)
        print(" " * 20 + "TREND VISION ONE")
        print(" " * 15 + "Shadow AI Detection Suite")
        print(" " * 15 + "Comprehensive Deployment")
        print("=" * 80)
        print(f"\nRegion: {self.config.region.upper()}")
        print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("\n" + "=" * 80 + "\n")
    
    def display_deployment_plan(self):
        """Display what will be deployed"""
        print("📋 DEPLOYMENT PLAN\n")
        
        print("Layer 1: Application-Level Detection (6 rules)")
        print("  ├── API Traffic Pattern Detection")
        print("  ├── AI Payload Signature Detection")
        print("  ├── Data Exfiltration Detection")
        print("  ├── Header Fingerprinting")
        print("  ├── API Key Detection")
        print("  └── Behavioral Analytics")
        
        print("\nLayer 2: Network-Level Detection (3 rules)")
        print("  ├── DNS Shadow AI Detection")
        print("  ├── Proxy/Wrapper Detection")
        print("  └── Network Volume Anomaly")
        
        print("\nLayer 3: Data Loss Prevention (6 rules)")
        print("  ├── Source Code Protection")
        print("  ├── Credentials Protection")
        print("  ├── PII Protection")
        print("  ├── Financial Data Protection")
        print("  ├── Customer Data Protection")
        print("  └── Intellectual Property Protection")
        
        print("\n" + "-" * 80)
        print("Total Rules to Deploy: 15")
        print("-" * 80 + "\n")
    
    def confirm_deployment(self) -> bool:
        """Ask user to confirm deployment"""
        print("⚠️  IMPORTANT NOTICE:")
        print("   - These rules will actively monitor and potentially block traffic")
        print("   - Initial deployment will be in ALERT mode for tuning")
        print("   - Review all alerts for 48-72 hours before enabling BLOCK mode")
        print("   - Ensure you have a whitelist of approved AI services configured\n")
        
        response = input("Do you want to proceed with deployment? (yes/no): ").lower().strip()
        return response in ['yes', 'y']
    
    def deploy_application_layer(self):
        """Deploy application-level detection rules"""
        print("\n" + "=" * 80)
        print("📡 DEPLOYING APPLICATION-LAYER RULES")
        print("=" * 80 + "\n")
        
        try:
            results = self.application_rules.deploy_all_rules()
            self.deployment_summary["application_layer"] = results
            self.deployment_summary["total_rules_deployed"] += len(results["success"])
            self.deployment_summary["total_rules_failed"] += len(results["failed"])
        except Exception as e:
            print(f"[✗] Error deploying application layer: {e}")
            self.deployment_summary["application_layer"]["failed"].append({
                "layer": "application",
                "error": str(e)
            })
    
    def deploy_network_layer(self):
        """Deploy network-level detection rules"""
        print("\n" + "=" * 80)
        print("🌐 DEPLOYING NETWORK-LAYER RULES")
        print("=" * 80 + "\n")
        
        try:
            results = self.network_rules.deploy_network_rules()
            self.deployment_summary["network_layer"] = results
            self.deployment_summary["total_rules_deployed"] += len(results["success"])
            self.deployment_summary["total_rules_failed"] += len(results["failed"])
        except Exception as e:
            print(f"[✗] Error deploying network layer: {e}")
            self.deployment_summary["network_layer"]["failed"].append({
                "layer": "network",
                "error": str(e)
            })
    
    def deploy_dlp_layer(self):
        """Deploy DLP rules"""
        print("\n" + "=" * 80)
        print("🔒 DEPLOYING DLP RULES")
        print("=" * 80 + "\n")
        
        try:
            results = self.dlp_rules.deploy_dlp_rules()
            self.deployment_summary["dlp_layer"] = results
            self.deployment_summary["total_rules_deployed"] += len(results["success"])
            self.deployment_summary["total_rules_failed"] += len(results["failed"])
        except Exception as e:
            print(f"[✗] Error deploying DLP layer: {e}")
            self.deployment_summary["dlp_layer"]["failed"].append({
                "layer": "dlp",
                "error": str(e)
            })
    
    def generate_deployment_report(self):
        """Generate comprehensive deployment report"""
        print("\n" + "=" * 80)
        print("📊 DEPLOYMENT SUMMARY")
        print("=" * 80 + "\n")
        
        # Overall statistics
        print(f"✅ Total Rules Deployed: {self.deployment_summary['total_rules_deployed']}")
        print(f"❌ Total Rules Failed: {self.deployment_summary['total_rules_failed']}")
        print(f"📈 Success Rate: {self._calculate_success_rate()}%\n")
        
        # Layer-by-layer breakdown
        self._print_layer_summary("Application Layer", 
                                  self.deployment_summary["application_layer"])
        self._print_layer_summary("Network Layer", 
                                  self.deployment_summary["network_layer"])
        self._print_layer_summary("DLP Layer", 
                                  self.deployment_summary["dlp_layer"])
        
        # Save detailed report
        report_filename = f"shadow_ai_deployment_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_filename, 'w') as f:
            json.dump(self.deployment_summary, f, indent=2)
        
        print(f"\n📄 Detailed report saved: {report_filename}")
    
    def _calculate_success_rate(self) -> float:
        """Calculate overall success rate"""
        total = self.deployment_summary['total_rules_deployed'] + \
                self.deployment_summary['total_rules_failed']
        if total == 0:
            return 0.0
        return round((self.deployment_summary['total_rules_deployed'] / total) * 100, 1)
    
    def _print_layer_summary(self, layer_name: str, results: dict):
        """Print summary for a specific layer"""
        print(f"\n{layer_name}:")
        print(f"  Success: {len(results.get('success', []))}")
        print(f"  Failed: {len(results.get('failed', []))}")
        
        if results.get('success'):
            print("  Deployed Rules:")
            for rule in results['success']:
                print(f"    ✓ {rule['name']}")
        
        if results.get('failed'):
            print("  Failed Rules:")
            for rule in results['failed']:
                print(f"    ✗ {rule['name']}: {rule.get('error', 'Unknown error')}")
    
    def display_next_steps(self):
        """Display post-deployment instructions"""
        print("\n" + "=" * 80)
        print("📋 NEXT STEPS")
        print("=" * 80 + "\n")
        
        print("1. IMMEDIATE ACTIONS (Within 1 hour):")
        print("   ├── Log into Trend Vision One Console")
        print("   ├── Navigate to: XDR → Detection Rules → Custom Scripts")
        print("   ├── Verify all rules show as 'Active'")
        print("   └── Configure alert notification channels\n")
        
        print("2. MONITORING PHASE (48-72 hours):")
        print("   ├── Review all alerts generated")
        print("   ├── Identify false positives")
        print("   ├── Build whitelist of approved AI services")
        print("   ├── Fine-tune detection thresholds")
        print("   └── Document legitimate AI use cases\n")
        
        print("3. ENFORCEMENT PHASE (After tuning):")
        print("   ├── Enable BLOCK mode for high-confidence rules")
        print("   ├── Keep ALERT mode for medium-confidence rules")
        print("   ├── Set up automated response workflows")
        print("   └── Schedule weekly rule effectiveness reviews\n")
        
        print("4. CONFIGURATION REQUIRED:")
        print("   ├── Add approved AI services to whitelist")
        print("   ├── Configure corporate domain exclusions")
        print("   ├── Set up SIEM integration")
        print("   ├── Define escalation procedures")
        print("   └── Train SOC team on Shadow AI alerts\n")
        
        print("5. RECOMMENDED DASHBOARDS:")
        print("   ├── Shadow AI Detection Rate (daily/weekly)")
        print("   ├── Top Users by AI Usage")
        print("   ├── Data Exfiltration Volume")
        print("   ├── Blocked vs Alerted Events")
        print("   └── False Positive Rate\n")
    
    def create_whitelist_template(self):
        """Create a whitelist template file"""
        whitelist_template = {
            "approved_ai_services": {
                "openai": {
                    "enabled": False,
                    "domains": ["api.openai.com"],
                    "use_cases": ["Customer support", "Content generation"],
                    "departments": ["Marketing", "Product"],
                    "data_restrictions": ["No PII", "No source code", "No financial data"]
                },
                "anthropic": {
                    "enabled": False,
                    "domains": ["api.anthropic.com"],
                    "use_cases": ["Research", "Documentation"],
                    "departments": ["Engineering", "Research"],
                    "data_restrictions": ["No customer data", "No credentials"]
                },
                "github_copilot": {
                    "enabled": False,
                    "domains": ["copilot-proxy.githubusercontent.com"],
                    "use_cases": ["Code assistance"],
                    "departments": ["Engineering"],
                    "data_restrictions": ["Internal code review required"]
                }
            },
            "corporate_exclusions": {
                "internal_domains": [
                    "*.yourcompany.com",
                    "*.yourcompany.internal"
                ],
                "approved_cloud_functions": []
            },
            "risk_tolerance": {
                "block_threshold": 70,
                "alert_threshold": 40,
                "log_threshold": 20
            },
            "notification_settings": {
                "critical_alerts": ["security-team@yourcompany.com"],
                "high_alerts": ["soc@yourcompany.com"],
                "medium_alerts": ["security-monitoring@yourcompany.com"]
            }
        }
        
        whitelist_file = "shadow_ai_whitelist_template.json"
        with open(whitelist_file, 'w') as f:
            json.dump(whitelist_template, f, indent=2)
        
        print(f"\n📝 Whitelist template created: {whitelist_file}")
        print("   → Edit this file to configure approved AI services")
        print("   → Upload to Trend Vision One: Settings → Custom Configurations\n")
    
    def run_complete_deployment(self):
        """Execute complete deployment"""
        self.display_banner()
        self.display_deployment_plan()
        
        if not self.confirm_deployment():
            print("\n[!] Deployment cancelled by user")
            return False
        
        print("\n[*] Starting deployment...\n")
        time.sleep(2)
        
        # Deploy each layer
        self.deploy_application_layer()
        time.sleep(2)
        
        self.deploy_network_layer()
        time.sleep(2)
        
        self.deploy_dlp_layer()
        
        # Generate reports
        self.generate_deployment_report()
        self.create_whitelist_template()
        self.display_next_steps()
        
        print("\n" + "=" * 80)
        print("✨ DEPLOYMENT COMPLETE")
        print("=" * 80 + "\n")
        
        return True


def main():
    """Main execution"""
    print("\n🚀 Shadow AI Detection Suite Deployment Tool")
    print("    Trend Vision One (US Region)\n")
    
    # Get API credentials
    api_key = input("Enter your Trend Vision One API Key: ").strip()
    
    if not api_key:
        print("\n[!] Error: API key is required")
        sys.exit(1)
    
    # Verify region
    region = input("Confirm region (default: us): ").strip() or "us"
    
    # Initialize deployment
    deployer = ComprehensiveShadowAIDeployment(api_key, region)
    
    # Run deployment
    success = deployer.run_complete_deployment()
    
    if success:
        print("✅ All deployment tasks completed successfully!")
        print("\n💡 Pro Tip: Run the monitoring dashboard to track detections:")
        print("   python monitoring_dashboard.py")
        sys.exit(0)
    else:
        print("\n⚠️  Deployment was not completed")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Deployment interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
