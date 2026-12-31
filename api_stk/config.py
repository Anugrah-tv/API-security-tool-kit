DEFAULT_TIMEOUT = 10
DEFAULT_USER_AGENT = "APISecToolkit/1.0"
DEFAULT_VERIFY_SSL = False
MAX_CRAWL_DEPTH = 3
MAX_CRAWL_PAGES = 100
BURST_REQUEST_COUNT = 50
BURST_DELAY = 0.0
RATE_LIMIT_STATUS_CODE = 429
CONCURRENT_REQUESTS = 10

FINDINGS_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

OWASP_API_TOP_10 = [
    "API1:2023 Broken Object Level Authorization",
    "API2:2023 Broken Authentication",
    "API3:2023 Broken Object Property Level Authorization",
    "API4:2023 Unrestricted Resource Consumption",
    "API5:2023 Broken Function Level Authorization",
    "API6:2023 Unrestricted Access to Sensitive Business Flows",
    "API7:2023 Server-Side Request Forgery",
    "API8:2023 Security Misconfiguration",
    "API9:2023 Improper Inventory Management",
    "API10:2023 Unsafe Consumption of APIs",
]
