#!/usr/bin/env python3
"""
Trend Vision One - Connection and Configuration Test
Verify API access and system readiness before full deployment
"""

import sys
import requests
from datetime import datetime

def test_api_connection(api_key: str, region: str = "us") -> bool:
    """Test basic API connectivity"""
    print("\n🔌 Testing API Connection...")
    
    base_urls = {
        "us": "https://api.xdr.trendmicro.com",
        "eu": "https://api.eu.xdr.trendmicro.com",
        "au": "https://api.au.xdr.trendmicro.com",
        "jp": "https://api.xdr.trendmicro.co.jp",
        "sg": "https://api.sg.xdr.trendmicro.com",
        "in": "https://api.in.xdr.trendmicro.com"
    }
    
    base_url = base_urls.get(region.lower(), base_urls["us"])
    
    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json'
    }
    
    try:
        # Test connectivity with health check
        response = requests.get(
            f"{base_url}/v3.0/xdr/customScripts",
            headers=headers,
            timeout=10
        )
        
        if response.status_code == 200:
            print("   ✅ API connection successful")
            print(f"   ✅ Region: {region.upper()}")
            print(f"   ✅ Endpoint: {base_url}")
            return True
        elif response.status_code == 401:
            print("   ❌ Authentication failed - Invalid API key")
            print("   💡 Verify your API key in Trend Vision One console")
            return False
        elif response.status_code == 403:
            print("   ❌ Permission denied - API key lacks XDR permissions")
            print("   💡 Generate new API key with XDR permissions")
            return False
        else:
            print(f"   ❌ Unexpected response: {response.status_code}")
            print(f"   Response: {response.text[:200]}")
            return False
            
    except requests.exceptions.ConnectionError:
        print(f"   ❌ Connection failed to {base_url}")
        print("   💡 Check your internet connection and firewall settings")
        return False
    except requests.exceptions.Timeout:
        print("   ❌ Request timed out")
        print("   💡 Check network connectivity")
        return False
    except Exception as e:
        print(f"   ❌ Error: {e}")
        return False


def test_api_permissions(api_key: str, region: str = "us") -> bool:
    """Test if API key has required permissions"""
    print("\n🔑 Testing API Permissions...")
    
    base_urls = {
        "us": "https://api.xdr.trendmicro.com",
        "eu": "https://api.eu.xdr.trendmicro.com",
        "au": "https://api.au.xdr.trendmicro.com",
        "jp": "https://api.xdr.trendmicro.co.jp",
        "sg": "https://api.sg.xdr.trendmicro.com",
        "in": "https://api.in.xdr.trendmicro.com"
    }
    
    base_url = base_urls.get(region.lower(), base_urls["us"])
    
    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json'
    }
    
    # Test required endpoints
    endpoints_to_test = [
        ("Custom Scripts", "/v3.0/xdr/customScripts"),
        ("Network Rules", "/v3.0/xdr/networkRules"),
        ("Alerts", "/v3.0/xdr/alerts")
    ]
    
    all_passed = True
    
    for name, endpoint in endpoints_to_test:
        try:
            response = requests.get(
                f"{base_url}{endpoint}",
                headers=headers,
                timeout=10,
                params={'top': 1}  # Limit results
            )
            
            if response.status_code in [200, 204]:
                print(f"   ✅ {name}: Access granted")
            elif response.status_code == 403:
                print(f"   ❌ {name}: Permission denied")
                all_passed = False
            else:
                print(f"   ⚠️  {name}: Unexpected status {response.status_code}")
                
        except Exception as e:
            print(f"   ❌ {name}: Error - {e}")
            all_passed = False
    
    return all_passed


def test_python_environment() -> bool:
    """Test Python environment and dependencies"""
    print("\n🐍 Testing Python Environment...")
    
    # Check Python version
    version = sys.version_info
    print(f"   Python Version: {version.major}.{version.minor}.{version.micro}")
    
    if version.major < 3 or (version.major == 3 and version.minor < 8):
        print("   ❌ Python 3.8+ required")
        return False
    else:
        print("   ✅ Python version OK")
    
    # Check dependencies
    try:
        import requests
        print(f"   ✅ requests: {requests.__version__}")
    except ImportError:
        print("   ❌ requests not installed")
        print("   💡 Run: pip install requests")
        return False
    
    return True


def test_network_connectivity() -> bool:
    """Test network connectivity to required endpoints"""
    print("\n🌐 Testing Network Connectivity...")
    
    endpoints = [
        ("Trend Vision One US", "https://api.xdr.trendmicro.com"),
        ("Python Package Index", "https://pypi.org"),
    ]
    
    all_passed = True
    
    for name, url in endpoints:
        try:
            response = requests.get(url, timeout=5)
            if response.status_code < 500:
                print(f"   ✅ {name}: Reachable")
            else:
                print(f"   ⚠️  {name}: Server error")
        except requests.exceptions.RequestException as e:
            print(f"   ❌ {name}: Unreachable")
            all_passed = False
    
    return all_passed


def generate_test_report(results: dict) -> str:
    """Generate test report"""
    report = f"""
╔═══════════════════════════════════════════════════════════════════════════════╗
║                      DEPLOYMENT READINESS REPORT                              ║
║                          {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}                                ║
╚═══════════════════════════════════════════════════════════════════════════════╝

Test Results:
─────────────────────────────────────────────────────────────────────────────────

1. Python Environment:        {'✅ PASS' if results['python_env'] else '❌ FAIL'}
2. Network Connectivity:      {'✅ PASS' if results['network'] else '❌ FAIL'}
3. API Connection:            {'✅ PASS' if results['api_connection'] else '❌ FAIL'}
4. API Permissions:           {'✅ PASS' if results['api_permissions'] else '❌ FAIL'}

Overall Status:               {'✅ READY FOR DEPLOYMENT' if all(results.values()) else '❌ NOT READY - ISSUES FOUND'}

"""
    
    if not all(results.values()):
        report += """
⚠️  ACTION REQUIRED:
─────────────────────────────────────────────────────────────────────────────────

Please resolve the failed tests above before proceeding with deployment.

Common Solutions:
• API Connection Failed → Verify API key is correct
• API Permissions Failed → Regenerate API key with XDR permissions
• Python Environment Failed → Update to Python 3.8+
• Network Connectivity Failed → Check firewall/proxy settings

"""
    else:
        report += """
✅ READY TO DEPLOY:
─────────────────────────────────────────────────────────────────────────────────

All tests passed! You can now proceed with deployment:

    python deploy_complete_suite.py

"""
    
    return report


def main():
    """Main test execution"""
    print("=" * 80)
    print(" " * 20 + "TREND VISION ONE - SYSTEM TEST")
    print(" " * 15 + "Shadow AI Detection Suite - Pre-Deployment")
    print("=" * 80)
    
    # Get configuration
    print("\n📝 Configuration:")
    api_key = input("Enter your Trend Vision One API Key: ").strip()
    
    if not api_key:
        print("\n❌ API key is required")
        sys.exit(1)
    
    region = input("Enter region (us/eu/au/jp/sg/in) [default: us]: ").strip() or "us"
    
    # Run tests
    results = {
        'python_env': test_python_environment(),
        'network': test_network_connectivity(),
        'api_connection': test_api_connection(api_key, region),
        'api_permissions': False
    }
    
    # Only test permissions if connection succeeded
    if results['api_connection']:
        results['api_permissions'] = test_api_permissions(api_key, region)
    
    # Generate report
    report = generate_test_report(results)
    print(report)
    
    # Save report
    report_file = f"deployment_test_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_file, 'w') as f:
        f.write(report)
    
    print(f"📄 Test report saved: {report_file}\n")
    
    # Exit with appropriate code
    if all(results.values()):
        print("✅ All tests passed! Ready for deployment.\n")
        sys.exit(0)
    else:
        print("❌ Some tests failed. Please resolve issues before deployment.\n")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Test interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] Test error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
