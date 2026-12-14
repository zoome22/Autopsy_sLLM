# Autopsy sLLM — 브라우저 기록 대화 분석

Autopsy 케이스의 웹 기록(방문 · 검색어 · 다운로드 · 북마크 · 쿠키)을 로컬 LLM 에게 물어보는 플러그인입니다.

```
나   : 메가에서 뭐 받았고 그 전후로 뭐 했어?
🔎 기록 검색 · 기간 2024-03-11 21:50 ~ 22:56  → 일치 4건
모델 : 22:10 "mega 업로드 방법" 검색 → 22:20 mega.nz 에서 project_backup.zip 다운로드 → 22:25 mega.nz 쿠키 …
```

## 설치

| | 할 일 |
|---|---|
| 1. 플러그인 | [Releases](https://github.com/zoome22/Autopsy_sLLM/releases/latest) 에서 `org-sllm-autopsy.nbm` 을 받아 Autopsy **Tools › Plugins › Downloaded › Add Plugins** 로 설치. 소스에서는 Autopsy 를 닫고 `.\install.ps1` (JDK 17+) |
| 2. LLM | [llama.cpp 릴리스](https://github.com/ggml-org/llama.cpp/releases)의 Windows zip 을 풀고(NVIDIA 는 `cuda` 판과 `cudart`), 같은 폴더에 `.gguf` 모델을 둡니다 |
| 3. 실행 | 케이스를 열고 **Tools › sLLM 브라우저 분석** → 처음 한 번 그 폴더를 고르면 끝 |

Ollama · LM Studio 같은 서버가 이미 있으면 3에서 **이미 실행 중인 서버에 연결**을 고르고 주소를 넣습니다.
케이스에는 **Recent Activity** 인제스트가 돌아 있어야 합니다.

## 쓰기

- 창을 열면 서버 실행 → 기록 읽기 → `● 준비됨` 까지 알아서 진행하고, 룰 탐지 결과를 먼저 보여 줍니다.
- 질문을 쓰거나 예시 버튼을 누릅니다. 모델이 기록을 찾아본 내역(🔎)이 함께 표시됩니다.
- **모델**: 위 목록에서 바꾸면 그 모델로 이어서 대화합니다. 처음에는 가장 작은 `.gguf` 를 씁니다.
- **문제가 생기면**: 상태 줄이 빨개지고 원인과 **다시 시도** 버튼이 나옵니다.
- 창을 닫거나 Autopsy 를 끄면 플러그인이 띄운 서버도 꺼집니다. 자료는 이 PC 밖으로 나가지 않습니다(밖의 서버를 지정하면 경고).

## 확인한 모델

RTX 3060 Ti 8 GB · llama.cpp b10635 · Q4_K_M, 시험 질문 6개 기준.

| 모델 | 결과 | 평균 응답 |
|---|---|---|
| Qwen3.5-9B (권장) | 6/6 | 5.0초 |
| Qwen3.5-4B | 6/6 | 2.9초 |
| gemma-4-E4B-it | 6/6 | 2.7초 |
| EXAONE-3.5-7.8B-Instruct | 6/6 | 10.6초 |
| HyperCLOVAX-SEED-Omni-8B | 이 llama.cpp 가 지원하지 않음 | |

도구 호출을 못 하는 모델도 씁니다(코드가 찾은 기록을 질문에 붙여 묻습니다).

## 한계

- 답변은 모델의 해석입니다. 인용된 시각 · URL 은 Autopsy 에서 확인하세요.
- 방문 기록이 지워졌는지는 Autopsy 결과만으로 판정할 수 없습니다. 룰 탐지는 확인 우선순위일 뿐 결론이 아닙니다.
- 일부 파일만 논리 파일로 넣을 때, Chrome 은 `User Data\Local State` 도 함께 넣어야 Autopsy 가 기록을 뽑습니다.

## 개발

```powershell
.\build.ps1      # build\org-sllm-autopsy.nbm  (JDK 17+, 설치된 Autopsy 의 jar 사용. -AutopsyDir 로 위치 지정)
.\test.ps1       # Autopsy 없이 도는 자체 시험.  -Url http://127.0.0.1:8080 이면 LLM 질문 하나까지
.\install.ps1    # 빌드 결과를 %APPDATA%\autopsy 에 설치.  -Uninstall 로 제거
```

| 파일 | 하는 일 |
|---|---|
| `AgentTopComponent` | 대화 창(상태 줄 · 모델 목록 · 입력) |
| `Connector` · `ServerLauncher` | 서버 연결, llama-server 실행 · 종료 |
| `SllmSettings` · `SettingsDialog` | 설정 값 · 설정 창 |
| `BlackboardLoader` · `WebRecord` | Autopsy 블랙보드 → 기록 행 |
| `BrowsingDigest` · `BrowsingAnalysis` | 집계, 룰 탐지(HIS-002 안티포렌식 어휘 · HIS-003 교차 검증), 지시문, 도구, 선조회 |
| `ChatAgent` · `LlmClient` | 도구 호출 왕복 · 스트리밍(OpenAI 호환 API) |

설계: 집계는 코드가 하고 모델은 설명만 합니다. 질문에 날짜 · 사이트 · 은폐 어휘 · "전후" 가 있으면 코드가 근거를
먼저 찾아 붙여, 작은 모델이 답을 지어내지 않게 합니다.
