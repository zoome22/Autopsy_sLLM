# Autopsy sLLM — 브라우저 기록 대화 분석

Autopsy 케이스의 웹 기록(방문 · 검색어 · 다운로드 · 북마크 · 쿠키)을 로컬 LLM 에게 물어보는 플러그인입니다.

```
나   : 메가에서 뭐 받았고 그 전후로 뭐 했어?
모델 : 22:10 "mega 업로드 방법" 검색 → 22:20 mega.nz 에서 project_backup.zip 다운로드 → 22:25 mega.nz 쿠키 …
```

## 설치

1. [Releases](https://github.com/zoome22/Autopsy_sLLM/releases/latest) 에서 `org-sllm-autopsy.nbm` 을 받아
   Autopsy **Tools › Plugins › Downloaded › Add Plugins** 로 설치
2. 케이스를 열고 **Tools › sLLM 브라우저 분석** → **연결 설정**에서 모델 폴더를 고릅니다.
   **모델 다운로드**에 공개 [Hugging Face GGUF 파일 링크](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF/blob/main/Qwen3.5-4B-Q4_K_M.gguf)를 붙여넣으면 바로 내려받을 수 있습니다.
3. 상단의 **모델** 목록에서 사용할 모델을 고릅니다.

엔진(NVIDIA 면 GPU 용 512 MB, 아니면 CPU 용 16 MB)과 RAG 모델(639 MB)은 처음 시작할 때 알아서 받습니다.
모델 폴더에 `llama-server.exe` 나 RAG 모델(`Qwen3-Embedding-*.gguf`)이 이미 있으면 그것을 쓰고 받지 않습니다.
케이스에는 **Recent Activity** 인제스트가 돌아 있어야 합니다.

**RAG**: "구직 활동 했어?" 처럼 키워드 없이 주제로 물어도 뜻이 가까운 기록(잡코리아 · 사람인 …)을 찾습니다.
케이스마다 처음 한 번 기록을 색인하며(GPU 로 초당 약 100종), 그동안에도 다른 질문은 됩니다.

**대화 기록**: 질문 · 답 · 조회한 도구 · 근거 아티팩트가 케이스 폴더의 `ModuleOutput\sLLM\conversations.db`(SQLite)에 저장됩니다.
**지난 대화…** 로 열면 근거 링크까지 다시 보이고 그 대화를 이어 갈 수 있습니다. 대화가 길어 컨텍스트가 모자라면
지난 질문의 조회 결과부터 줄이고, 오래된 질문과 답은 요약으로 접어 모델에게 계속 넘깁니다.

## 참고

- 인터넷이 없는 PC: Releases 의 `llama-server-…-cuda.zip`(또는 `cpu.zip`) 을 풀어 두고 **⚙ 연결 설정 › 고급 설정 › 엔진 폴더**로 지정,
  [`Qwen3-Embedding-0.6B-Q8_0.gguf`](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B-GGUF) 는 모델 폴더에 넣기
- RAG 끄기: **⚙ 연결 설정 › 고급 설정 › RAG**
- Ollama · LM Studio 를 쓰면: **⚙ 연결 설정 › 이미 실행 중인 서버에 연결**
- 답변은 모델의 해석입니다. 인용된 시각 · URL 은 Autopsy 에서 확인하세요.

## 개발

```powershell
.\build.ps1             # build\org-sllm-autopsy.nbm (JDK 17+, 설치된 Autopsy 필요)
.\build.ps1 -Install    # 만들고 설치 (-Uninstall 로 제거)
.\build.ps1 -Test       # 자체 시험
```

집계 · 탐지는 코드(`BrowsingAnalysis`)가 하고 모델은 설명만 합니다. RAG(`SemanticIndex`)는 후보를 찾는
보조 도구이고, 건수 · 시각은 결정론적 도구로 확인하게 합니다. 엔진은 llama.cpp 의 llama-server(MIT)를
별도 프로세스로 띄워 HTTP 로 씁니다(`EngineInstaller` · `ServerLauncher`). 순수 Java 엔진은 Java 21 이 필요해
Autopsy 의 Java 17 에서 돌지 않고 GPU 를 못 써서 쓰지 않습니다.
