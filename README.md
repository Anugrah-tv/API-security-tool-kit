# API Security Testing Toolkit

A CLI-based toolkit for testing API security, covering endpoint discovery,
authentication security, rate limiting, and an OWASP API Security Top 10 checklist.

## Features

1. **API Endpoint Discovery**
   - Import OpenAPI/Swagger JSON or YAML
   - Crawl target for endpoints (authorized environments only)
   - Identify HTTP methods (GET, POST, PUT, PATCH, DELETE)
   - Display endpoint URL and parameters
   - Detect authentication requirements
   - Categorize endpoints

2. **Authentication Security Testing**
   - Missing authentication checks
   - Invalid token testing
   - Expired token testing
   - JWT security configuration checks
   - Authentication bypass indicators
   - Role-based access control (RBAC) checks
   - Authorization checks for different user roles

3. **Rate Limiting Testing**
   - Controlled request burst testing
   - HTTP 429 detection
   - Rate limit header identification
   - Endpoints without rate limits

4. **OWASP API Security Top 10 Checklist**
   - BOLA, Broken Authentication, BOPLA, Unrestricted Resource Consumption
   - BFLA, Unrestricted Access to Sensitive Business Flows, SSRF
   - Security Misconfiguration, Improper Inventory Management
   - Unsafe Consumption of APIs, HTTPS, CORS, Security headers
   - Sensitive info exposure, Input validation, Error handling

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Discover endpoints from an OpenAPI spec
python api_stk_tool.py --target https://api.example.com discover --spec openapi.json

# Discover endpoints by crawling
python api_stk_tool.py --target https://api.example.com discover --crawl

# Authentication security tests
python api_stk_tool.py --target https://api.example.com auth --token <jwt>

# Rate limiting tests
python api_stk_tool.py --target https://api.example.com ratelimit --burst-count 50

# OWASP checklist
python api_stk_tool.py --target https://api.example.com checklist --https --bola fail --auth-strength fail

# Full report
python api_stk_tool.py --target https://api.example.com --output report.json \
  discover --spec openapi.json \
  auth --token <jwt> \
  ratelimit \
  checklist --https --bola fail \
  report
```

## ⚠️ Authorization Notice

Only run discovery and testing against APIs you own or have explicit written
authorization to test. Unauthorized testing may violate laws and terms of service.
