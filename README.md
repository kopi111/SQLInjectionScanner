# SQL Injection Vulnerability Scanner

Automated SQL injection vulnerability detection tool for web applications.

## Features
- Error-based SQL injection detection
- Boolean-based blind SQL injection detection
- Time-based blind SQL injection detection
- GET and POST parameter testing
- Multiple payload variations
- Colored terminal output
- JSON report generation

## Installation
```bash
pip install requests colorama
```

## Usage
```bash
# Scan GET parameters
python3 sql_scanner.py -u "http://example.com/page.php?id=1"

# Scan POST parameters
python3 sql_scanner.py -u "http://example.com/login.php" -m POST -d "username=admin&password=pass"

# Verbose mode with JSON output
python3 sql_scanner.py -u "http://example.com/search?q=test" -v -o report.json
```

## Detection Methods
- **Error-based**: Detects SQL errors in responses
- **Boolean-based**: Compares response differences
- **Time-based**: Measures response time delays

## Vulnerability Types Detected
- SQL syntax errors
- Database error messages
- Response size variations
- Time-based injection points

## Output
- Vulnerability type and severity
- Affected parameters
- Successful payloads
- Error signatures
- Mitigation recommendations

## Recommendations
- Use parameterized queries
- Implement input validation
- Apply principle of least privilege
- Use ORM frameworks
- Deploy Web Application Firewall

## Warning
**Only use on applications you have permission to test. Unauthorized testing is illegal!**

## License
MIT License
