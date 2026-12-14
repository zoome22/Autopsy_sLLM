# Autopsy sLLM — 브라우저 기록 대화 분석

[Autopsy](https://www.autopsy.com/) 케이스의 웹 아티팩트(방문 기록 · 검색어 · 다운로드 · 북마크 · 쿠키 · 캐시)를
LLM 과 **대화하며** 분석하는 Autopsy 플러그인입니다.

```
나   : 3월 11일 밤에 무슨 일이 있었어?
▶ search_records time_from=2024-03-11 18:00, time_to=2024-03-11 23:59
  → 일치 13건
모델 : 22:10 구글 검색 "mega 업로드 방법" → 22:20 mega.nz 에서 project_backup.zip 다운로드
       → 23:40 "ccleaner 사용법" 검색 → 23:42 ccsetup624.exe 다운로드 …
```

- **설치는 .nbm 하나.** 순수 Java 이며 별도 실행 파일 · Python 이 필요 없습니다.
- **케이스 DB 를 바로 읽습니다.** Recent Activity 인제스트가 블랙보드에 올린 결과를 씁니다. 내보내기 단계가 없습니다.
- **LLM 서버는 아무거나.** OpenAI 호환 API(`/v1/chat/completions`)면 됩니다 —
  llama.cpp `llama-server`, Ollama, LM Studio, vLLM 등. 로컬 `llama-server.exe` 는 창에서 바로 띄울 수도 있습니다.
- **기본은 이 PC 안에서 끝납니다.** 서버 주소를 `127.0.0.1` 로 두면 사건 자료가 밖으로 나가지 않습니다.

## 설계 원칙

작은 로컬 모델(4–9B)은 수만 행을 세거나 기억하지 못하고, 근거 없이 수치를 지어내기 쉽습니다. 그래서

1. **집계는 코드가 합니다.** 기간 · 상위 도메인 · 시간대/요일 분포 · 세션 · 검색어 · 다운로드 · 북마크를
   미리 계산해 지시문에 넣습니다. 모델은 원본 행을 통째로 보지 않습니다.
2. **세부는 도구로 조회합니다.** 모델이 필요할 때 부르는 결정론적 도구 세 가지:
   | 도구 | 하는 일 |
   |---|---|
   | `search_records` | 종류 · 키워드 · 도메인 · 시간 범위로 행 검색(최대 50건, 시각순/최신순) |
   | `host_activity` | 한 도메인의 아티팩트별 건수 · 첫/마지막 시각 · 예시, 방문 기록 누락 여부 |
   | `get_findings` | 룰 엔진의 안티포렌식 징후와 각 항목의 정상적 대안 설명 |
3. **근거는 먼저 붙입니다.** 질문에 날짜(“3월 11일 밤”) · 도메인(“mega.nz”) · 은폐 관련 어휘(“삭제”, “정황”)가
   있으면 해당 조회를 코드가 먼저 실행해 대화에 붙입니다. 작은 모델이 도구를 건너뛰고 답을 지어내는 것을 막습니다.
4. **결론은 내리지 않습니다.** 룰 탐지의 등급은 악성 정도가 아니라 *확인 우선순위*이며, 모든 항목에 정상적으로
   설명되는 대안을 함께 둡니다. 모델에게 이용자의 의도 · 유죄를 단정하지 말도록 지시합니다.

### 룰 탐지

| ID | 등급 | 내용 |
|---|---|---|
| HIS-002 | 하 | 안티포렌식 관련 어휘(ccleaner, bleachbit, sdelete, “흔적 삭제” 등)의 검색 · 방문 · 다운로드 |
| HIS-003 | 하 | 교차 검증 불일치 — 검색 · 다운로드 · 쿠키에는 있는데 방문 기록에 없는 도메인(광고 · 트래킹 쿠키는 제외) |

함께 보고: 최장 활동 공백, 판정 한계(Autopsy 방문 기록에는 삭제 표시가 없어 삭제 여부를 직접 판정할 수 없음).

## 요구 사항

- Autopsy 4.22 (Windows). 데이터 소스에 **Recent Activity** 인제스트 모듈을 돌려 둔 케이스
- OpenAI 호환 LLM 서버. 도구 호출(function calling)을 지원하는 모델 —
  예: Qwen3.5 9B/4B(GGUF, llama.cpp `--jinja`). 8 GB GPU 에서 Qwen3.5-9B Q4_K_M, 컨텍스트 16384 로 확인했습니다.

## 설치

1. 아래 [빌드](#빌드) 로 `org-sllm-autopsy.nbm` 을 만듭니다(릴리스가 있으면 받아도 됩니다).
2. Autopsy → **Tools › Plugins › Downloaded › Add Plugins…** → `.nbm` 선택 → Install.
3. 케이스를 열고 **Tools › sLLM 브라우저 분석**.

## 사용

1. **LLM 서버 준비** — 둘 중 하나
   - 직접 띄우기: `llama-server -m Qwen3.5-9B-Q4_K_M.gguf -c 16384 --jinja --port 8080`
     (Ollama 는 `http://127.0.0.1:11434`, LM Studio 는 `http://127.0.0.1:1234`)
   - 창에서 띄우기: **설정**에서 `llama-server.exe` 와 `.gguf` 를 지정하고 **서버 ▾ › llama-server 시작**
2. **설정**에서 서버 주소를 맞춥니다(기본 `http://127.0.0.1:8080`). **서버 ▾ › 연결 확인**으로 확인할 수 있습니다.
3. 데이터 소스를 고르고 **분석 시작** — 웹 아티팩트를 읽어 집계 · 룰 탐지를 하고 결과를 보여 줍니다.
4. 질문합니다. Enter 보내기, Shift+Enter 줄바꿈. **중지**는 답변 생성을 멈추고(그 질문은 기록에 남지 않음),
   **새 대화**는 자료는 둔 채 대화만 비웁니다.

**생각 모드**를 켜면 추론 모델(Qwen3 등)이 답하기 전에 생각하고 그 과정을 보여 줍니다. 복잡한 질문에서 나을 수
있지만 몇 배 느립니다(9B 기준 수십 초 ~ 수 분). 기본은 꺼져 있습니다.

### 설정 항목

| 항목 | 기본값 | 설명 |
|---|---|---|
| 서버 주소 | `http://127.0.0.1:8080` | OpenAI 호환 서버. `/v1` 은 붙여도 되고 안 붙여도 됩니다 |
| API 키 | (없음) | 필요한 서버만 |
| 모델 이름 | (서버의 첫 모델) | Ollama · LM Studio 처럼 여러 모델을 띄우는 서버에서 지정 |
| temperature | 0.2 | |
| llama-server.exe · 모델 · 컨텍스트 · GPU 레이어 · 추가 인자 | | 창에서 서버를 띄울 때만 사용. GPU 레이어 -1 은 llama.cpp 자동 |
| 아티팩트 종류별 최대 행 | 200000 | 아주 큰 케이스에서 메모리를 제한 |
| 지시문 파일 | (기본 지시문) | UTF-8 텍스트. `{inventory}` · `{zone}` · `{digest}` 자리표시자 사용 가능 |

시각은 Autopsy 의 표시 시간대(**Tools › Options › View**)로 집계 · 표시합니다.

> **주의** — 서버 주소를 이 PC 밖으로 두면 집계와 조회 결과(URL · 검색어 · 파일 경로 등)가 그 서버로 전송됩니다.
> 창에 경고가 표시됩니다. 쿠키 값은 읽지 않습니다.

## 빌드

NetBeans · Ant 없이 JDK 17+ 와 설치된 Autopsy 의 jar 만으로 빌드합니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1                       # 기본 위치 C:\Program Files\Autopsy-4.22.0
powershell -ExecutionPolicy Bypass -File .\build.ps1 -AutopsyDir "D:\Autopsy-4.22.0"
```

결과: `build\org-sllm-autopsy.nbm`. 의존 모듈 버전은 설치된 Autopsy 의 jar 에서 읽어 manifest 에 씁니다.

## 구조

```
src/org/sllm/autopsy/
  OpenAgentAction      Tools 메뉴 항목
  AgentTopComponent    대화 창(툴바 · 대화 기록 · 입력)
  Transcript           대화 기록 표시(간단한 마크다운)
  SllmSettings         설정(NbPreferences)
  BlackboardLoader     블랙보드 웹 아티팩트 → WebRecord
  WebRecord            한 행(종류 · 시각 · URL · 도메인 · 텍스트 · 브라우저 · 사용자)
  BrowsingDigest       집계와 교차 검증 재료
  BrowsingAnalysis     룰 탐지 · 지시문 · 도구 · 선조회
  ChatAgent            대화 기록 · 도구 호출 왕복 · 반복 감지 · 취소
  LlmClient            OpenAI 호환 스트리밍 클라이언트
  ServerLauncher       로컬 llama-server 실행 · 종료
  MiniJson             최소 JSON(외부 라이브러리 없음)
  layer.xml            메뉴 · 창 모드 등록
```

## 한계

- 답변은 모델의 해석입니다. 근거로 인용된 시각 · URL 을 Autopsy 에서 확인하세요.
- 4B 급 모델은 한자가 섞이거나 전체 집계를 특정 도메인의 값으로 옮겨 쓰는 실수가 있습니다. 7–9B 이상을 권장합니다.
- 방문 기록의 삭제 여부는 Autopsy 결과만으로 판정할 수 없습니다(삭제 행 복구는 이 도구의 범위 밖).
