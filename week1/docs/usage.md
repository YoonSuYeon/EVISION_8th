# 사용법 가이드

## 빠른 시작

### 1. 기본 스캔
```bash
python3 dsxs_improved.py -u "http://target.com/page.php?id=1"
```

### 2. 카테고리별 스캔
```bash
python3 dsxs_improved.py -u "http://target.com" --categories "basic,encoded,event_handlers"
```

### 3. 결과 저장
```bash
python3 dsxs_improved.py -u "http://target.com" --output results.json
```

## 명령줄 옵션

### 필수 옵션
- `-u, --url`: 스캔할 대상 URL

### 선택 옵션
- `--data`: POST 파라미터 스캔을 위한 POST 데이터
- `--categories`: 페이로드 카테고리의 쉼표로 구분된 목록
- `--output`: JSON 결과를 위한 출력 파일
- `--cookie`: HTTP Cookie 헤더 값
- `--user-agent`: HTTP User-Agent 헤더 값
- `--referer`: HTTP Referer 헤더 값
- `--proxy`: HTTP 프록시 주소

## 사용 예제

### 기본 GET 파라미터 스캔
```bash
# 단일 파라미터 스캔
python3 dsxs_improved.py -u "http://example.com/search.php?q=test"

# 여러 파라미터 스캔
python3 dsxs_improved.py -u "http://example.com/page.php?id=1&name=test&category=news"
```

### POST 파라미터 스캔
```bash
# POST 파라미터 스캔
python3 dsxs_improved.py -u "http://example.com/login.php" --data "username=admin&password=test"

# 폼 데이터 스캔
python3 dsxs_improved.py -u "http://example.com/contact.php" --data "name=test&email=test@example.com&message=hello"
```

### 카테고리별 스캔
```bash
# 기본 페이로드만
python3 dsxs_improved.py -u "http://example.com" --categories "basic"

# 인코딩된 페이로드
python3 dsxs_improved.py -u "http://example.com" --categories "encoded"

# 이벤트 핸들러
python3 dsxs_improved.py -u "http://example.com" --categories "event_handlers"

# WAF 우회 기법
python3 dsxs_improved.py -u "http://example.com" --categories "waf_bypass"

# 모든 카테고리
python3 dsxs_improved.py -u "http://example.com" --categories "basic,encoded,event_handlers,svg,css,javascript,html5,waf_bypass,polyglot"
```

### 고급 스캔
```bash
# 프록시 사용
python3 dsxs_improved.py -u "http://example.com" --proxy "http://127.0.0.1:8080"

# 커스텀 헤더
python3 dsxs_improved.py -u "http://example.com" --cookie "session=abc123" --user-agent "CustomUA"

# 결과 저장
python3 dsxs_improved.py -u "http://example.com" --output scan_results.json
```

## 로컬 테스트

### 테스트 서버 사용
```bash
# 터미널 1: 테스트 서버 시작
python3 test_server.py

# 터미널 2: 테스트 서버 스캔
python3 dsxs_improved.py -u "http://localhost:8080/?id=test"
```

### 테스트 서버 기능
- GET 파라미터 테스트: `http://localhost:8080/?id=test`
- POST 파라미터 테스트: 메인 페이지의 폼 사용
- 포괄적인 테스트를 위한 여러 XSS 컨텍스트

## Real-World Testing

### DVWA (Damn Vulnerable Web Application)
```bash
# Start DVWA with Docker
docker run --rm -it -p 80:80 vulnerables/web-dvwa

# Scan DVWA XSS vulnerabilities
python3 dsxs_improved.py -u "http://localhost/dvwa/vulnerabilities/xss_r/?name=test"
python3 dsxs_improved.py -u "http://localhost/dvwa/vulnerabilities/xss_s/?name=test"
```

### WebGoat
```bash
# Start WebGoat
# Download from: https://github.com/WebGoat/WebGoat

# Scan WebGoat XSS lessons
python3 dsxs_improved.py -u "http://localhost:8080/WebGoat/start.mvc#lesson/CrossSiteScripting.lesson/1"
```

### Online XSS Playgrounds
```bash
# XSS Playground
python3 dsxs_improved.py -u "https://xss.pwnfunction.com/?name=test"

# PortSwigger Web Security Academy
python3 dsxs_improved.py -u "https://portswigger.net/web-security/cross-site-scripting"
```

## Output Interpretation

### Console Output
```
Damn Small XSS Scanner (DSXS) Enhanced #v1.0.0
 by: Enhanced by AI Assistant

* scanning GET parameter 'id'
 (i) GET parameter 'id' appears to be XSS vulnerable (direct reflection, some filtering, medium confidence)
  (o) Payload: <script>alert('XSS')</script>
  (o) Category: basic

scan results: 1 vulnerabilities found
```

### JSON Output
```json
[
  {
    "parameter": "id",
    "method": "GET",
    "payload": "<script>alert('XSS')</script>",
    "context": "direct reflection",
    "filtering": "some",
    "confidence": "medium",
    "category": "basic"
  }
]
```

### Understanding Results

#### Parameter
The name of the vulnerable parameter (e.g., "id", "name", "search")

#### Method
The HTTP method used (GET or POST)

#### Payload
The XSS payload that triggered the vulnerability

#### Context
Where the payload was found:
- `direct reflection`: Payload directly reflected in response
- `inside <script> tags`: Found within JavaScript
- `inside tag, single-quotes`: Found in HTML attribute with single quotes
- `inside tag, double-quotes`: Found in HTML attribute with double quotes
- `outside of tags`: Found in HTML body outside tags

#### Filtering
Level of input filtering:
- `no`: No filtering detected
- `some`: Some filtering detected

#### Confidence
Confidence level of the detection:
- `high`: High confidence (no filtering)
- `medium`: Medium confidence (some filtering)

#### Category
The payload category that triggered the vulnerability

## Troubleshooting

### Common Issues

#### No Vulnerabilities Found
- Check if the target URL is accessible
- Verify parameters are being processed
- Try different payload categories
- Check for WAF or filtering

#### Connection Errors
- Verify the URL is correct
- Check network connectivity
- Try using a proxy if behind a firewall

#### Permission Denied
- Ensure you have permission to test the target
- Use only on applications you own or have explicit permission

### Debug Mode
The scanner includes debug output showing:
- Original and modified URLs
- Payloads being tested
- Response analysis details

## Best Practices

### 1. Start with Basic Testing
```bash
python3 dsxs_improved.py -u "http://target.com" --categories "basic"
```

### 2. Progress to Advanced Testing
```bash
python3 dsxs_improved.py -u "http://target.com" --categories "basic,encoded,event_handlers"
```

### 3. Test WAF Bypass
```bash
python3 dsxs_improved.py -u "http://target.com" --categories "waf_bypass,polyglot"
```

### 4. Save Results
```bash
python3 dsxs_improved.py -u "http://target.com" --output results.json
```

### 5. Use Appropriate Categories
- **Basic**: For initial testing
- **Encoded**: For filtered applications
- **Event Handlers**: For HTML context
- **WAF Bypass**: For protected applications
- **Polyglot**: For complex scenarios

## Security Considerations

⚠️ **Important**: Always ensure you have permission before testing any web application.

### Authorized Testing Only
- Only test applications you own
- Get explicit permission for third-party applications
- Use in controlled environments for learning

### Legal Compliance
- Be aware of local laws regarding security testing
- Follow responsible disclosure practices
- Document all testing activities

### Ethical Guidelines
- Do not cause harm or damage
- Respect privacy and data protection
- Report vulnerabilities responsibly
