SQL INJECTION ATTACK SIMULATION
================================

DESCRIPTION:
Simulates SQL injection attacks where malicious SQL code is inserted into
application queries to manipulate databases or bypass authentication.

ATTACK TYPES SIMULATED:
1. Classic SQL Injection (authentication bypass)
2. UNION-based injection (data extraction)
3. Blind SQL injection (time-based)
4. Error-based injection
5. Command execution via SQL

DETECTION MECHANISM:
- Pattern matching on HTTP traffic (ports 80, 8080, 443, 8443)
- Regular expressions detect SQL meta-characters and keywords
- Patterns include: OR, UNION, SELECT, INSERT, DELETE, DROP, UPDATE
- Also detects SQL comments (--,  #, /* */)

DETECTION LOGIC (SQLInjectionDetector):
- Extracts Raw payload from TCP packets on HTTP ports
- Applies regex patterns for common SQL injection signatures
- Checks for: SQL keywords, meta-characters, comment syntax
- Case-insensitive matching

REGEX PATTERNS DETECTED:
- SQL meta-characters: ', --, #, ;
- Boolean conditions: OR, AND with quotes
- UNION statements
- SELECT/INSERT/DELETE/DROP/UPDATE keywords
- Stored procedure execution (exec sp_)

HOW TO RUN:
python tests/sql_injection/run_sql_injection.py

EXPECTED ALERT:
Alert Type: SQL_INJECTION
Details: {
  'target': '127.0.0.1',
  'port': 80,
  'pattern': 'SQL injection attempt detected',
  'payload_sample': "GET /login?username=' OR '1'='1..."
}

REAL-WORLD IMPACT:
- Data breaches and theft
- Authentication bypass
- Database manipulation/destruction
- Privilege escalation
- Remote code execution

MITIGATION:
- Parameterized queries/prepared statements
- Input validation and sanitization
- Least privilege database accounts
- Web Application Firewall (WAF)
- Regular security audits
