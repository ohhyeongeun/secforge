# SecForge — Unified Security Vulnerability Scanner & SARIF Hub

**SecForge**는 **외부 서드파티 라이브러리 없이 순수 Go 표준 라이브러리만으로 구현한 단일 바이너리 통합 보안 취약점 점검 플랫폼**입니다.

자체 구현한 Lexer, Go AST + Taint 분석기, Dockerfile/YAML/Linux·Nginx 설정 파서를 기반으로 4대 보안 도메인을 병렬 점검하며, **SARIF 2.1.0 표준**을 통해 GitHub Actions(Code Scanning) 연동은 물론 기존 오픈소스 보안 도구(`Trivy`, `Semgrep`, `Nuclei`, `Bandit`, `CodeQL`)의 결과까지 하나의 내장 웹 대시보드로 통합합니다.

---

## 핵심 아키텍처

```
                     ┌──────────────────────────────────────┐
                     │          SecForge CLI & Core         │
                     │   Concurrent Orchestrator (Go)       │
                     └──────────────────┬───────────────────┘
          ┌────────────────┬────────────┴───────────┬────────────────┐
          ▼                ▼                        ▼                ▼
  ┌──────────────┐ ┌──────────────┐        ┌──────────────┐ ┌──────────────┐
  │ 1. SAST      │ │ 2. KISA      │        │ 3. IaC       │ │ 4. OpenAPI   │
  │ Go AST+Taint │ │ Linux / Web  │        │ Docker / K8s │ │ OWASP API    │
  │ Custom Lexer │ │ U-01 ~ U-71  │        │ Terraform    │ │ Top 10 + TLS │
  └──────┬───────┘ └──────┬───────┘        └──────┬───────┘ └──────┬───────┘
         └────────────────┴───────────┬───────────┴────────────────┘
                                      ▼
                     ┌──────────────────────────────────────┐
                     │   Unified Finding Model + SARIF Hub  │
                     │  • Export SARIF 2.1.0 (GitHub CI)    │
                     │  • Import External SARIF (Trivy 등)  │
                     └──────────────────┬───────────────────┘
                                        ▼
                     ┌──────────────────────────────────────┐
                     │  Embedded Web Dashboard (go:embed)   │
                     │  Score · Filters · Drag&Drop SARIF   │
                     └──────────────────────────────────────┘
```

---

## 4대 자체 분석 엔진 (Zero-Dependency Native Engines)

1. **SAST (`sast`) — AST & Taint-Flow 정적 분석기**
   * Go `go/parser` · `go/ast` 기반 함수 내 Taint 추적 (HTTP 입력 → SQLi, Command Injection), 약한 암호화(`MD5`/`SHA1`/`RC4`), `InsecureSkipVerify`, 하드코딩 시크릿 탐지.
   * 자체 구현 Lexer(`internal/parser/lexer.go`) 기반 Python / JS·TS 취약점(`eval`, `pickle.loads`, `yaml.load`, `subprocess(..., shell=True)`, f-string SQLi, DOM `innerHTML`) 탐지.
2. **KISA (`kisa`) — 주요정보통신기반시설 Linux/Web 컴플라이언스 점검기**
   * 자체 Config/Passwd/Nginx 파서(`internal/parser/config.go`)로 `sshd_config`(U-01, U-02, U-45, U-60), `/etc/passwd`(U-04, U-44, U-53), `login.defs`(U-46, U-47), `nginx.conf`(버전 노출, autoindex, 약한 TLS, 보안 헤더) 점검.
   * 오프라인 설정 번들(Windows/macOS/Linux 크로스 플랫폼) 및 Linux 라이브 호스트(`--live-host`) 모두 지원.
3. **IaC (`iac`) — 컨테이너 & 클라우드 설정(CIS) 점검기**
   * 자체 Dockerfile 파서, 경량 YAML 트리 파서, HCL Lexer로 `Dockerfile`, `docker-compose.yml`, Kubernetes YAML, Terraform(`.tf`)의 CIS 보안 설정 오류(`privileged`, `docker.sock` 마운트, `0.0.0.0/0` SG, Public S3, 비암호화 RDS 등) 탐지.
4. **OpenAPI (`openapi`) — OWASP API Security Top 10 점검기**
   * OpenAPI 3.0 / Swagger 2.0 명세에서 HTTP 평문 서버, 약한 인증(Basic / Query API Key), 비인증 관리자(BFLA) 및 객체 ID 엔드포인트(BOLA/IDOR), 응답 스키마 민감정보 노출, Rate Limit(429) 누락 탐지.
   * `--live-url` 옵션으로 안전한 Read-Only HTTP 보안 헤더 및 TLS 버전 점검 지원.

---

## 빠른 시작 (Quick Start)

### 1. 빌드 및 테스트
```bash
go test -v ./...
go build -o secforge ./cmd/secforge
```

### 2. 취약 테스트베드 전체 스캔 + SARIF 2.1.0 출력
```bash
./secforge scan \
  --target ./testbed \
  --engines all \
  --import-sarif ./testbed/external-sarif/trivy-sample.sarif.json \
  --sarif-out report.sarif.json
```

### 3. 통합 웹 대시보드 실행 (외부 SARIF 드래그&드롭 통합 지원)
```bash
./secforge dashboard \
  --target ./testbed \
  --import-sarif ./testbed/external-sarif/trivy-sample.sarif.json \
  --addr 127.0.0.1:8080
```
브라우저에서 `http://127.0.0.1:8080`에 접속하면 4개 자체 엔진 결과와 외부 툴(Trivy 등) SARIF 결과를 한 화면에서 필터링·검색하고 다시 SARIF 2.1.0으로 내보낼 수 있습니다.

### 4. GitHub Actions CI/CD 연동
[`.github/workflows/secforge-ci.yml`](.github/workflows/secforge-ci.yml)이 포함되어 있어 Push/PR 시 자동 스캔 후 **GitHub Repository → Security → Code scanning alerts** 탭에 취약점이 자동 등록됩니다.
