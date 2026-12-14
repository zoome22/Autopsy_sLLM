# Autopsy sLLM — 브라우저 기록 대화 분석

Autopsy 케이스의 웹 기록(방문 · 검색어 · 다운로드 · 북마크 · 쿠키)을 로컬 LLM 에게 물어보는 플러그인입니다.

```
나   : 메가에서 뭐 받았고 그 전후로 뭐 했어?
🔎 기록 검색 · 기간 2024-03-11 21:50 ~ 22:56  → 일치 4건
모델 : 22:10 "mega 업로드 방법" 검색 → 22:20 mega.nz 에서 project_backup.zip 다운로드 → 22:25 mega.nz 쿠키 …
```

## 설치

[Releases](https://github.com/zoome22/Autopsy_sLLM/releases/latest) 에서 아래 파일을 받습니다. 인터넷이 없는 분석 PC 라면
다른 PC 에서 받아 USB 로 옮기면 됩니다(설치 후에는 인터넷을 쓰지 않습니다).

| 파일 | 무엇 | 언제 |
|---|---|---|
| `org-sllm-autopsy.nbm` | 플러그인 | 항상 |
| `llama-server-b10635-win-x64-cuda.zip` (512 MB) | 모델을 돌리는 엔진(GPU) | NVIDIA 그래픽카드. 명령 프롬프트에서 `nvidia-smi` 를 쳐 오른쪽 위 `CUDA Version` 이 13.0 이상이어야 합니다(아니면 드라이버 업데이트) |
| `llama-server-b10635-win-x64-cpu.zip` (16 MB) | 모델을 돌리는 엔진(CPU) | 그래픽카드가 없거나 NVIDIA 가 아닐 때. GPU 판보다 7배쯤 느립니다 |

**1. 엔진과 모델** — 엔진 zip 을 원하는 곳에 풀고(예: `C:\sllm\engine`), 그 폴더에 모델 파일(`.gguf`)을 하나 이상 넣습니다.
모델은 [Hugging Face](https://huggingface.co/models?library=gguf) 에서 이름 + `GGUF` 로 찾아 `Q4_K_M` 파일을 받습니다.

| GPU 메모리 | 추천 모델 |
|---|---|
| 8 GB 이상 | Qwen3.5-9B (가장 정확) |
| 6 GB 안팎 · CPU 판 | Qwen3.5-4B 또는 gemma-4-E4B-it (빠름) |

**2. 플러그인** — Autopsy › **Tools › Plugins › Downloaded › Add Plugins…** → `org-sllm-autopsy.nbm` → **Install**.

**3. 첫 실행** — 케이스를 열고 **Tools › sLLM 브라우저 분석**. 처음 한 번 뜨는 창에서 **이 PC 에서 모델 실행** → 1의 폴더 →
`✓ llama-server.exe 확인 · 모델 N개` 가 보이면 **OK**. 이후로는 창을 열기만 하면 됩니다.

Ollama · LM Studio 를 이미 쓰고 있다면 엔진은 받지 않고, 3에서 **이미 실행 중인 서버에 연결**을 고릅니다.

### 안 될 때

| 증상 | 해결 |
|---|---|
| `이 폴더에 llama-server.exe 가 없습니다` | zip 을 푼 폴더가 한 단계 안쪽일 수 있습니다. `llama-server.exe` 가 바로 보이는 폴더를 고르세요 |
| 모델을 고르면 바로 빨간 오류 · DLL 오류 (CUDA 판) | `nvidia-smi` 의 CUDA Version 이 13.0 미만이면 드라이버를 업데이트하거나 CPU 판을 쓰세요 |
| `이 llama-server 버전이 이 모델 형식을 지원하지 않습니다` | 위 표의 모델을 쓰세요(새 구조의 모델은 새 llama.cpp 가 필요) |
| `GPU 메모리가 모자랍니다` | 더 작은 모델, 또는 **⚙ 연결 설정 › 고급 설정**에서 GPU 레이어 수를 줄이세요 |
| `이 데이터 소스에 웹 기록이 없습니다` | 데이터 소스에 **Recent Activity** 인제스트를 돌리세요 |
| 메뉴에 sLLM 이 없음 | Tools › Plugins › Installed 에서 sLLM Browser Agent 가 켜져 있는지 확인하고 Autopsy 를 다시 켜세요 |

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
.\build.ps1             # build\org-sllm-autopsy.nbm 만들기 (JDK 17+, 설치된 Autopsy 의 jar 사용)
.\build.ps1 -Install    # 만들고 Autopsy 에 설치 (-Uninstall 로 제거)
.\build.ps1 -Test       # Autopsy 없이 도는 자체 시험 (-Url http://127.0.0.1:8080 이면 LLM 질문까지)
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

엔진: 플러그인은 llama-server 를 별도 프로세스로 띄우고 HTTP(OpenAI 호환 API)로만 대화하므로, 엔진의 구현 언어와
무관합니다. 순수 Java 추론 엔진(jlama · llama3.java 등)은 Java 21 이상이 필요해 Autopsy 4.22 에 든 Java 17 에서
돌지 않고, GPU 를 쓰지 못해 느리며, 새 모델 구조 지원도 늦어 쓰지 않습니다.
엔진 zip 은 llama.cpp b10635 Windows 빌드(MIT, `LICENSE-llama.cpp.txt`)에서 llama-server 에 필요한 파일만 담았고,
CUDA 판에는 NVIDIA 재배포 허용 런타임(cudart · cuBLAS)이 들어 있습니다.
