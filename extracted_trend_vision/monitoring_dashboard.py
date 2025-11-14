#!/usr/bin/env python3
"""
Trend Vision One - Shadow AI Detection Monitoring Dashboard
Real-time monitoring and reporting for Shadow AI detection activities
"""

import requests
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict
import time


class ShadowAIMonitoringDashboard:
    """Monitor and report on Shadow AI detection activities"""
    
    def __init__(self, api_key: str, region: str = "us"):
        self.api_key = api_key
        self.region = region
        self.base_url = "https://api.xdr.trendmicro.com"
        
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json'
        })
    
    def get_shadow_ai_alerts(self, hours: int = 24) -> List[Dict]:
        """Retrieve Shadow AI alerts from the specified time period"""
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=hours)
        
        # Query for alerts with Shadow AI tags
        params = {
            'startDateTime': start_time.isoformat(),
            'endDateTime': end_time.isoformat(),
            'tags': 'shadow-ai',
            'orderBy': 'detectedDateTime desc',
            'top': 1000
        }
        
        try:
            response = self.session.get(
                f"{self.base_url}/v3.0/xdr/alerts",
                params=params,
                timeout=30
            )
            response.raise_for_status()
            return response.json().get('items', [])
        except Exception as e:
            print(f"[!] Error fetching alerts: {e}")
            return []
    
    def analyze_alerts(self, alerts: List[Dict]) -> Dict:
        """Analyze alerts and generate statistics"""
        stats = {
            'total_alerts': len(alerts),
            'by_severity': defaultdict(int),
            'by_rule': defaultdict(int),
            'by_user': defaultdict(int),
            'by_service': defaultdict(int),
            'by_action': defaultdict(int),
            'data_exfiltration_volume_mb': 0,
            'blocked_attempts': 0,
            'alerted_attempts': 0,
            'unique_users': set(),
            'unique_destinations': set(),
            'timeline': defaultdict(int)
        }
        
        for alert in alerts:
            # Severity
            severity = alert.get('severity', 'unknown')
            stats['by_severity'][severity] += 1
            
            # Rule
            rule_name = alert.get('ruleName', 'unknown')
            stats['by_rule'][rule_name] += 1
            
            # User
            user = alert.get('impactedEntity', {}).get('userAccount', 'unknown')
            stats['by_user'][user] += 1
            stats['unique_users'].add(user)
            
            # Action
            action = alert.get('responseAction', 'unknown')
            stats['by_action'][action] += 1
            
            if action == 'block':
                stats['blocked_attempts'] += 1
            else:
                stats['alerted_attempts'] += 1
            
            # Service detection
            description = alert.get('description', '').lower()
            for service in ['openai', 'anthropic', 'cohere', 'huggingface', 'google']:
                if service in description:
                    stats['by_service'][service] += 1
            
            # Destination
            destination = alert.get('impactedEntity', {}).get('destination', '')
            if destination:
                stats['unique_destinations'].add(destination)
            
            # Timeline (by hour)
            alert_time = datetime.fromisoformat(alert.get('detectedDateTime', ''))
            hour_key = alert_time.strftime('%Y-%m-%d %H:00')
            stats['timeline'][hour_key] += 1
            
            # Data volume
            if 'data_size' in alert:
                stats['data_exfiltration_volume_mb'] += alert.get('data_size', 0) / (1024 * 1024)
        
        # Convert sets to counts
        stats['unique_users'] = len(stats['unique_users'])
        stats['unique_destinations'] = len(stats['unique_destinations'])
        
        return stats
    
    def get_top_offenders(self, alerts: List[Dict], top_n: int = 10) -> List[Dict]:
        """Get users with most Shadow AI alerts"""
        user_stats = defaultdict(lambda: {
            'count': 0,
            'services': set(),
            'severity_breakdown': defaultdict(int),
            'last_alert': None
        })
        
        for alert in alerts:
            user = alert.get('impactedEntity', {}).get('userAccount', 'unknown')
            
            user_stats[user]['count'] += 1
            user_stats[user]['severity_breakdown'][alert.get('severity', 'unknown')] += 1
            
            # Track services
            description = alert.get('description', '').lower()
            for service in ['openai', 'anthropic', 'cohere', 'huggingface', 'google']:
                if service in description:
                    user_stats[user]['services'].add(service)
            
            # Track last alert time
            alert_time = alert.get('detectedDateTime')
            if not user_stats[user]['last_alert'] or alert_time > user_stats[user]['last_alert']:
                user_stats[user]['last_alert'] = alert_time
        
        # Convert to sorted list
        top_users = []
        for user, stats in user_stats.items():
            top_users.append({
                'user': user,
                'alert_count': stats['count'],
                'services': list(stats['services']),
                'severity_breakdown': dict(stats['severity_breakdown']),
                'last_alert': stats['last_alert']
            })
        
        return sorted(top_users, key=lambda x: x['alert_count'], reverse=True)[:top_n]
    
    def calculate_false_positive_rate(self, alerts: List[Dict]) -> float:
        """Estimate false positive rate based on dismissed alerts"""
        if not alerts:
            return 0.0
        
        dismissed = sum(1 for a in alerts if a.get('status') == 'dismissed')
        return (dismissed / len(alerts)) * 100
    
    def display_dashboard(self, hours: int = 24):
        """Display comprehensive monitoring dashboard"""
        print("\n" + "=" * 100)
        print(" " * 35 + "SHADOW AI DETECTION DASHBOARD")
        print(" " * 40 + f"Last {hours} Hours")
        print("=" * 100 + "\n")
        
        # Fetch alerts
        print(f"[*] Fetching alerts from last {hours} hours...")
        alerts = self.get_shadow_ai_alerts(hours)
        
        if not alerts:
            print("\n✅ No Shadow AI alerts detected in the specified time period")
            print("   This is good news - either there's no Shadow AI usage or rules need tuning\n")
            return
        
        # Analyze
        stats = self.analyze_alerts(alerts)
        top_users = self.get_top_offenders(alerts)
        fp_rate = self.calculate_false_positive_rate(alerts)
        
        # Display overview
        self._display_overview(stats, hours)
        
        # Display severity breakdown
        self._display_severity_breakdown(stats)
        
        # Display top detection rules
        self._display_top_rules(stats)
        
        # Display top users
        self._display_top_users(top_users)
        
        # Display AI services detected
        self._display_services(stats)
        
        # Display action breakdown
        self._display_actions(stats)
        
        # Display data exfiltration metrics
        self._display_data_metrics(stats)
        
        # Display timeline
        self._display_timeline(stats)
        
        # Display recommendations
        self._display_recommendations(stats, fp_rate)
        
        # Save report
        self._save_report(stats, top_users, hours)
    
    def _display_overview(self, stats: Dict, hours: int):
        """Display overview section"""
        print("📊 OVERVIEW")
        print("-" * 100)
        print(f"Total Alerts: {stats['total_alerts']}")
        print(f"Unique Users: {stats['unique_users']}")
        print(f"Unique Destinations: {stats['unique_destinations']}")
        print(f"Blocked Attempts: {stats['blocked_attempts']}")
        print(f"Alerted Attempts: {stats['alerted_attempts']}")
        print(f"Alert Rate: {stats['total_alerts']/hours:.1f} alerts/hour")
        print()
    
    def _display_severity_breakdown(self, stats: Dict):
        """Display severity breakdown"""
        print("🚨 SEVERITY BREAKDOWN")
        print("-" * 100)
        for severity, count in sorted(stats['by_severity'].items(), 
                                     key=lambda x: x[1], reverse=True):
            percentage = (count / stats['total_alerts']) * 100
            bar = "█" * int(percentage / 2)
            print(f"{severity.upper():15} {count:5} ({percentage:5.1f}%) {bar}")
        print()
    
    def _display_top_rules(self, stats: Dict):
        """Display most triggered rules"""
        print("📋 TOP DETECTION RULES")
        print("-" * 100)
        for i, (rule, count) in enumerate(sorted(stats['by_rule'].items(), 
                                                 key=lambda x: x[1], reverse=True)[:5], 1):
            percentage = (count / stats['total_alerts']) * 100
            print(f"{i}. {rule[:60]:60} {count:5} ({percentage:5.1f}%)")
        print()
    
    def _display_top_users(self, top_users: List[Dict]):
        """Display top users"""
        print("👤 TOP USERS BY SHADOW AI ACTIVITY")
        print("-" * 100)
        for i, user_data in enumerate(top_users[:10], 1):
            services = ', '.join(user_data['services']) if user_data['services'] else 'Unknown'
            print(f"{i}. {user_data['user'][:40]:40} | Alerts: {user_data['alert_count']:4} | "
                  f"Services: {services}")
        print()
    
    def _display_services(self, stats: Dict):
        """Display detected AI services"""
        print("🤖 DETECTED AI SERVICES")
        print("-" * 100)
        if stats['by_service']:
            for service, count in sorted(stats['by_service'].items(), 
                                        key=lambda x: x[1], reverse=True):
                percentage = (count / stats['total_alerts']) * 100
                print(f"{service.title():20} {count:5} ({percentage:5.1f}%)")
        else:
            print("No specific AI services identified in alerts")
        print()
    
    def _display_actions(self, stats: Dict):
        """Display action breakdown"""
        print("⚡ RESPONSE ACTIONS")
        print("-" * 100)
        for action, count in sorted(stats['by_action'].items(), 
                                    key=lambda x: x[1], reverse=True):
            percentage = (count / stats['total_alerts']) * 100
            print(f"{action.upper():20} {count:5} ({percentage:5.1f}%)")
        print()
    
    def _display_data_metrics(self, stats: Dict):
        """Display data exfiltration metrics"""
        print("📦 DATA EXFILTRATION METRICS")
        print("-" * 100)
        print(f"Total Data Uploaded: {stats['data_exfiltration_volume_mb']:.2f} MB")
        if stats['unique_users'] > 0:
            print(f"Avg per User: {stats['data_exfiltration_volume_mb']/stats['unique_users']:.2f} MB")
        print()
    
    def _display_timeline(self, stats: Dict):
        """Display alert timeline"""
        print("📈 ALERT TIMELINE (Last 24 Hours)")
        print("-" * 100)
        
        timeline_items = sorted(stats['timeline'].items())
        if timeline_items:
            max_count = max(count for _, count in timeline_items)
            for timestamp, count in timeline_items[-12:]:  # Show last 12 hours
                bar_length = int((count / max_count) * 40) if max_count > 0 else 0
                bar = "█" * bar_length
                print(f"{timestamp:16} {count:4} {bar}")
        print()
    
    def _display_recommendations(self, stats: Dict, fp_rate: float):
        """Display recommendations based on analysis"""
        print("💡 RECOMMENDATIONS")
        print("-" * 100)
        
        recommendations = []
        
        # High alert volume
        if stats['total_alerts'] > 100:
            recommendations.append(
                "⚠️  HIGH ALERT VOLUME: Consider tuning detection thresholds to reduce noise"
            )
        
        # High false positive rate
        if fp_rate > 20:
            recommendations.append(
                f"⚠️  HIGH FALSE POSITIVE RATE ({fp_rate:.1f}%): Review and adjust rules"
            )
        
        # Critical severity alerts
        critical_count = stats['by_severity'].get('critical', 0)
        if critical_count > 10:
            recommendations.append(
                f"🚨 {critical_count} CRITICAL ALERTS: Immediate investigation required"
            )
        
        # Repeat offenders
        if stats['unique_users'] < 10 and stats['total_alerts'] > 50:
            recommendations.append(
                "👤 FEW REPEAT OFFENDERS: Focus on user education and access restrictions"
            )
        
        # Low block rate
        block_rate = (stats['blocked_attempts'] / stats['total_alerts']) * 100 if stats['total_alerts'] > 0 else 0
        if block_rate < 10:
            recommendations.append(
                f"🔓 LOW BLOCK RATE ({block_rate:.1f}%): Consider enabling blocking for high-confidence rules"
            )
        
        if recommendations:
            for rec in recommendations:
                print(f"  • {rec}")
        else:
            print("  ✅ Detection system operating within normal parameters")
        
        print("\n")
    
    def _save_report(self, stats: Dict, top_users: List[Dict], hours: int):
        """Save detailed report to file"""
        report = {
            'timestamp': datetime.now().isoformat(),
            'time_period_hours': hours,
            'statistics': {
                'total_alerts': stats['total_alerts'],
                'unique_users': stats['unique_users'],
                'unique_destinations': stats['unique_destinations'],
                'blocked_attempts': stats['blocked_attempts'],
                'alerted_attempts': stats['alerted_attempts'],
                'by_severity': dict(stats['by_severity']),
                'by_rule': dict(stats['by_rule']),
                'by_service': dict(stats['by_service']),
                'by_action': dict(stats['by_action']),
                'data_exfiltration_mb': stats['data_exfiltration_volume_mb']
            },
            'top_users': top_users
        }
        
        filename = f"shadow_ai_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"📄 Detailed report saved: {filename}\n")
    
    def continuous_monitoring(self, interval_minutes: int = 15):
        """Run continuous monitoring"""
        print(f"\n🔄 Starting continuous monitoring (refresh every {interval_minutes} minutes)")
        print("   Press Ctrl+C to stop\n")
        
        try:
            while True:
                self.display_dashboard(hours=24)
                print(f"\n⏱️  Next refresh in {interval_minutes} minutes...")
                time.sleep(interval_minutes * 60)
                print("\n" + "=" * 100 + "\n")
        except KeyboardInterrupt:
            print("\n\n[!] Monitoring stopped by user")


def main():
    """Main execution"""
    print("\n📊 Shadow AI Detection Monitoring Dashboard")
    print("    Trend Vision One\n")
    
    api_key = input("Enter your Trend Vision One API Key: ").strip()
    
    if not api_key:
        print("[!] Error: API key is required")
        return
    
    region = input("Region (default: us): ").strip() or "us"
    
    print("\nSelect monitoring mode:")
    print("1. One-time report (last 24 hours)")
    print("2. One-time report (last 7 days)")
    print("3. Continuous monitoring (refresh every 15 minutes)")
    
    choice = input("\nEnter choice (1-3): ").strip()
    
    dashboard = ShadowAIMonitoringDashboard(api_key, region)
    
    if choice == "1":
        dashboard.display_dashboard(hours=24)
    elif choice == "2":
        dashboard.display_dashboard(hours=168)
    elif choice == "3":
        dashboard.continuous_monitoring(interval_minutes=15)
    else:
        print("[!] Invalid choice")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()
