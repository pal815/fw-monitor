# FW-Monitor (사내 방화벽 차단 IP 모니터)

Windows PC에서 **별도 드라이버(Npcap 등) 설치 없이 단일 실행 파일(`fw-monitor.exe`)** 로 아웃바운드 네트워크를 수동 감시하고, 사내 방화벽·DPI·보안 장비에 의해 차단된 것으로 추정되는 IP·포트·도메인·프로세스를 실시간 GUI와 CSV 로그로 기록하는 도구입니다.

- **외부 의존성 없음**: Go 표준 라이브러리와 Windows 기본 DLL(`iphlpapi.dll`, `user32.dll`, `advapi32.dll` 등)만 사용 (`CGO_ENABLED=0`)
- **100% 읽기 전용 수동 감시**: Windows 방화벽 규칙, 감사 정책(`auditpol`), 레지스트리를 변경하지 않음
- **한글 Excel 호환 CSV**: UTF-8 BOM을 포함해 실시간 자동 저장 및 선택 내보내기 지원

---

## 다운로드 및 빠른 실행

1. [GitHub Releases](https://github.com/pal815/fw-monitor/releases)에서 최신 `fw-monitor.exe`를 내려받습니다.
2. `fw-monitor.exe`를 더블클릭해 실행합니다.
3. 시작 시 나타나는 **관리자 권한 실행** 안내에서 **예(Y)** 를 선택하면 전체 기능이 활성화됩니다.

### 실행 권한에 따른 동작 차이

| 구분 | 관리자 권한 실행 (권장) | 일반 권한 실행 (제한 모드) |
| :--- | :--- | :--- |
| 감지 방식 | Raw Socket(`SIO_RCVALL`) + DNS ETW + Windows TCP 테이블(`SYN_SENT`) | Windows TCP 테이블(`GetExtendedTcpTable`) + OS DNS 캐시 |
| 감지 가능한 차단 유형 | `SYN_DROP`, `SYN_RST`, `DPI_RST`, `ICMP_BLOCKED`, `DNS_BLOCKED` | `SYN_DROP` (연결 시도 지연/타임아웃 위주) |
| 도메인 / SNI 추출 | ETW DNS-Client + OS DNS 캐시 + `hosts` + 멀티 세그먼트 TLS SNI + QUIC v1/v2 Initial 복호화 + DNS 쿼리 어시스트 + 비동기 역조회(PTR) | OS DNS 캐시 + `hosts` + 비동기 역조회(PTR) |
| 권한 전환 | — | 상단 **`관리자 권한 재실행`** 버튼으로 언제든 승격 가능 |

---

## 감지하는 차단 유형 및 해석 기준

외부·사내 네트워크 구간의 무응답(`DROP`)은 패킷 관측만으로 방화벽 차단과 대상 서버·네트워크 장애를 100% 분리할 수 없습니다. FW-Monitor는 징후별로 원인을 구분해 기록하므로, 도메인·프로세스·포트 맥락과 함께 방화벽 예외 신청 근거 자료로 활용하시면 됩니다.

| 차단 유형 (`Reason`) | 판별 기준 | 대표적 사내 방화벽 상황 | 비고 및 한계 |
| :--- | :--- | :--- | :--- |
| `SYN_DROP` | TCP `SYN` 전송 후 `SYN-ACK` 없이 타임아웃(기본 4초, 또는 재시도 포함 3초) 경과 | 방화벽 `DROP` 정책 (패킷을 조용히 폐기) | 대상 서버 다운·경로 장애와 구분 불가 (사전 확인 권장) |
| `SYN_RST` | TCP `SYN` 전송 직후 `SYN_SENT` 상태에서 `RST` 수신 | 방화벽 `REJECT` 응답 또는 대상 서버 포트 닫힘 | 응답이 즉시 돌아오므로 타임아웃 대기 없이 기록 |
| `DPI_RST` | TCP 3-way handshake 완료 후 TLS `ClientHello`/HTTP 요청 전송 뒤 5초 이내에 서버 응답 없이 강제 `RST` 수신 | 사내 NGFW/DPI 장비의 도메인·SNI·URL 차단 | TLS SNI 또는 HTTP `Host` 헤더를 함께 기록 |
| `ICMP_BLOCKED` | `ICMP Type 3` (`Destination Unreachable`) 수신 (Code 0/1/2/3/9/10/13 등) | 라우터·방화벽의 관리자 차단(`Code 9/10/13`) 또는 도달 불가 | 응답 장비 IP와 원본 대상 IP·포트를 함께 기록 |
| `DNS_BLOCKED` | UDP 53번 포트 DNS 질의에 `REFUSED(5)`/`SERVFAIL(2)` 수신 또는 3.5초 무응답 | 사내 DNS 싱크홀·차단 정책 또는 외부 DNS(8.8.8.8 등) 차단 | 상단 **`DNS 차단 포함`** 체크박스로 표시 여부 제어 |

---

## 동작 구조

```mermaid
flowchart LR
    subgraph L1["Layer 1: Raw Socket (관리자 권한)"]
        RS["SIO_RCVALL IPv4 패킷 캡처<br/>(10초마다 활성 NIC 재탐색)"]
        Parser["순수 Go 패킷 파서<br/>(IPv4/TCP/UDP/ICMP/DNS/멀티세그먼트 TLS SNI/QUIC v1·v2/HTTP)"]
        RS --> Parser
    end

    subgraph L2["Layer 2: Windows TCP 테이블 & OS DNS (500ms / 15s)"]
        TCP["GetExtendedTcpTable<br/>(IPv4/IPv6 SYN_SENT 감시)"]
        Proc["PID -> 프로세스명/경로 조회<br/>(QueryFullProcessImageNameW)"]
        ETW["DNS-Client ETW + OS DNS 캐시 + hosts<br/>(DoH/IPv6/기존 캐시 포함)"]
        PTR["비동기 역조회 Fallback<br/>(Reverse DNS PTR)"]
        TCP --> Proc
    end

    DNS["우선순위 DNS 캐시<br/>(Exact DNS/SNI > PTR, TTL 30분)"]
    Engine["흐름 상태 머신 & 5초 중복 억제<br/>(SYN_DROP / SYN_RST / DPI_RST / ICMP / DNS)"]
    GUI["Win32 네이티브 GUI<br/>(실시간 로그 / 요약 / 필터 / 실시간 도메인 보강)"]
    CSV["UTF-8 BOM CSV 자동 저장<br/>(logs/blocked_*.csv)"]

    Parser --> DNS
    ETW --> DNS
    PTR --> DNS
    Parser --> Engine
    DNS --> Engine
    Proc --> Engine
    Engine --> GUI
    Engine --> CSV
```

---

## 화면 구성 및 방화벽 신청 활용법

### 상단 버튼
- **`모니터링 시작`** / **`중지`**: 프로그램 실행 시 자동으로 감시를 시작하며, 필요할 때 수동으로 멈추거나 재개할 수 있습니다.
- **`실시간 로그`** / **`방화벽 신청용 요약`**:
  - **실시간 로그**: 발생 시각, 차단 유형, 대상 IP, 포트, 프로토콜, 도메인/SNI, 프로세스, PID, 상세 사유를 시간순으로 표시합니다.
  - **방화벽 신청용 요약**: 동일한 `(대상 IP, 포트, 프로토콜, 차단 유형)`을 하나로 묶어 **차단 횟수**, **관련 프로세스 목록**, **최초/최근 발생 시각**을 횟수 내림차순으로 정리합니다.
- **`CSV 내보내기`**: 현재 선택된 화면(실시간 로그 또는 방화벽 신청용 요약)과 검색 필터가 적용된 결과를 원하는 경로의 CSV 파일로 저장합니다.
- **`로그 폴더 열기`**: 실행 파일과 같은 폴더의 `logs` 디렉터리를 탐색기로 엽니다.
- **`목록 지우기`**: 화면 목록과 메모리 요약 집계를 초기화합니다. (이미 디스크에 자동 저장된 CSV 파일은 삭제되지 않습니다.)

### 필터 및 편의 기능
- **검색 필터**: 차단 유형, 대상 IP, 포트, 프로토콜, 도메인/SNI, 프로세스, 상세 문자열로 즉시 필터링합니다.
- **`사설 IP 제외 (10/172.16/192.168)`**: 사내 내부 망/VLAN 간 방화벽 차단도 볼 수 있도록 **기본값은 해제**되어 있습니다. 외부 인터넷 차단만 보고 싶을 때 체크하세요.
- **`DNS 차단 포함`**: 기본 체크 상태입니다. 사내 DNS 정책 경고를 제외하고 싶을 때 해제합니다.
- **`역조회(PTR) 사용`**: 기본 체크 상태입니다. DNS/SNI 기록이 없는 IP에 대해 비동기 Reverse DNS(`PTR: ...`)로 호스트명을 보강하며, 추후 정확한 DNS/SNI가 확인되면 자동으로 정확한 도메인으로 갱신됩니다.
- **`자동 스크롤`**: 실시간 로그 추가 시 맨 아래 행으로 자동 이동합니다.
- **행 더블클릭 복사**: 목록의 아무 행이나 더블클릭하면 `IP:포트 (도메인)` 형식이 Windows 클립보드에 복사됩니다.

### Chromium 브라우저(Edge · Chrome · WebView2) 도메인/SNI 지원
최신 `msedge.exe`, `chrome.exe`, `msedgewebview2.exe` 환경에서도 도메인·SNI가 표시되도록 아래 처리를 포함했습니다.
- **멀티 세그먼트 TLS `ClientHello` 재조립**: 포스트 양자 키 교환(`X25519MLKEM768`)으로 1,500바이트를 넘어 여러 TCP 패킷으로 나뉘는 TLS 1.3 `ClientHello`를 시퀀스 번호 기준으로 재조립해 SNI를 추출합니다.
- **QUIC v1 / v2 Initial 패킷 SNI 복호화**: HTTP/3 및 브라우저 자체 DoH 연결 시 전송되는 QUIC Initial 패킷(RFC 9001 / RFC 9369)을 복호화·재조립해 SNI를 추출합니다.
- **아웃바운드 UDP 53 쿼리 어시스트**: Windows 방화벽 정책 등으로 인바운드 Raw Socket 패킷이 드롭되는 환경에서 브라우저 내장 비동기 DNS 클라이언트의 아웃바운드 질의가 포착되면 보조 조회로 IP 매핑을 보강합니다.
- **HTTP `CONNECT` 프록시 구분**: `CONNECT` 요청의 도메인은 해당 연결 이벤트에만 기록하고 프록시 서버 IP의 전역 DNS 캐시를 오염시키지 않습니다.

### Edge / Chrome 동반 확장 (전체 URL + 도메인 보강)
브라우저가 자체 **보안 DNS(DoH)** 를 사용하면서 TCP `SYN_DROP`으로 핸드셰이크 전에 막히거나 PTR 레코드가 없는 IP는 패킷만으로는 도메인·URL이 보이지 않습니다. 이를 해결하기 위해 초경량 Manifest V3 확장(`FW-Monitor Companion`)이 내장되어 있습니다.

1. `fw-monitor.exe` 상단의 **`브라우저 확장`** 버튼을 클릭하면 실행 파일 아래 `browser-ext` 폴더가 생성되고 탐색기로 열립니다.
2. Edge(`edge://extensions`) 또는 Chrome(`chrome://extensions`) 주소창으로 이동해 **개발자 모드**를 켭니다.
3. **압축 풀린 확장 로드**(또는 압축 해제된 확장 프로그램 로드)를 클릭해 `browser-ext` 폴더를 선택합니다.
4. 이후 브라우저에서 차단되는 요청은 `127.0.0.1:47891`(로컬 전용, 확장 Origin만 허용)을 통해 `BROWSER_TIMEOUT`, `BROWSER_RESET` 등 **전체 URL과 도메인**으로 즉시 기록되며, 같은 IP의 OS `SYN_DROP` 행에도 도메인이 자동 보강됩니다.
   *(※ 내장 WebView2 앱 프로세스에는 브라우저 확장이 적용되지 않습니다.)*

---

## CLI 옵션

실행 파일은 GUI 기본 모드 외에도 아래 플래그를 지원합니다.

| 옵션 | 기본값 | 설명 |
| :--- | :--- | :--- |
| `--no-uac-prompt` | `false` | 시작 시 관리자 권한 재실행 안내 메시지 박스를 띄우지 않고 바로 실행 |
| `--timeout` | `4` | `SYN_DROP` 판정 타임아웃(초, 최소 `1`) |
| `--cli` | `false` | GUI 대신 콘솔 모드로 실행 (`-H=windowsgui` 빌드에서는 콘솔이 분리되므로 콘솔 전용 빌드 시 사용) |
| `--self-test` | `false` | TCP 테이블·프로세스 조회·CSV 로거 정상 동작 여부를 비관리자 권한으로 점검 후 종료 |

---

## CSV 로그 형식

실행 중에는 `logs\blocked_YYYYMMDD_HHMMSS.csv` 파일에 실시간으로 행이 추가되며, UTF-8 BOM(`0xEF 0xBB 0xBF`)이 포함되어 한글 Excel에서 문자 깨짐 없이 바로 열립니다.

- **실시간 로그 CSV 컬럼**: `시각`, `차단유형`, `프로토콜`, `로컬IP`, `로컬포트`, `대상IP`, `대상포트`, `도메인/SNI`, `프로세스`, `PID`, `프로세스경로`, `SYN재시도`, `감지소스`, `상세`
- **요약 CSV 컬럼**: `대상IP`, `포트`, `프로토콜`, `도메인/SNI`, `차단유형`, `차단횟수`, `관련프로세스`, `최초시각`, `최근시각`, `상세`

---

## 소스 구조

```text
fw-monitor/
├── cmd/fw-monitor/
│   ├── main.go                    # 진입점, CLI 플래그(--cli, --no-uac-prompt, --self-test, --timeout)
│   ├── app.manifest               # Common Controls v6 + PerMonitorV2 DPI 매니페스트
│   └── rsrc_windows_amd64.syso    # 빌드 시 임베딩되는 Windows 리소스 파일
├── internal/
│   ├── bridge/                    # 127.0.0.1:47891 로컬 전용 브라우저 확장 HTTP 브리지
│   ├── browserext/                # 내장(go:embed) Edge/Chrome Manifest V3 동반 확장
│   ├── gui/                       # 순수 Win32 API 기반 Windows GUI 및 구조체 ABI 테스트
│   ├── logger/                    # UTF-8 BOM 실시간 CSV 로거 및 요약 CSV 내보내기
│   ├── model/                     # BlockEvent, SummaryEntry, IP 분류 유틸리티
│   ├── monitor/                   # Raw Socket + TCP 테이블 감시 엔진, DNS 캐시, 상태 머신
│   ├── packet/                    # IPv4, TCP, UDP, ICMP Type 3, DNS, TLS SNI, HTTP Host 파서
│   └── winnet/                    # Win32 토큰 권한 확인, UAC 재실행, 프로세스 조회, TCP 테이블, OS DNS 캐시, ETW DNS 구독
├── go.mod                         # Go 1.27.5 (외부 의존성 없음)
└── README.md
```

---

## 직접 빌드 및 테스트

Windows 환경에서 **Go 1.27 이상**이 설치되어 있으면 추가 C 컴파일러나 SDK 없이 빌드할 수 있습니다.

```powershell
$env:CGO_ENABLED = "0"

# 정적 검사 및 단위 테스트
go vet ./...
go test -v ./...

# Windows GUI 단일 실행 파일 빌드
go build -ldflags="-H=windowsgui -s -w" -o fw-monitor.exe ./cmd/fw-monitor
```

콘솔 출력이 필요한 `--cli` 모드를 사용하려면 `-H=windowsgui` 플래그를 빼고 빌드합니다.

```powershell
go build -ldflags="-s -w" -o fw-monitor-cli.exe ./cmd/fw-monitor
```

매니페스트(`app.manifest`)를 수정해 `.syso` 리소스를 다시 생성해야 할 때는 아래 명령을 사용합니다.

```powershell
go run github.com/akavel/rsrc@latest -manifest cmd/fw-monitor/app.manifest -arch amd64 -o cmd/fw-monitor/rsrc_windows_amd64.syso
```

---

## 보안 및 개인정보 안내

- 프로그램은 외부 서버로 어떠한 데이터나 텔레메트리도 전송하지 않습니다.
- 감시된 차단 내역과 CSV 로그는 모두 실행한 PC 내부(`logs\` 또는 사용자가 지정한 저장 경로)에만 기록됩니다.
- 패킷의 전체 본문을 저장하지 않으며, 연결 메타데이터(IP, 포트, 프로토콜, 도메인/SNI/HTTP Host)와 로컬 프로세스 정보만 추출합니다.
