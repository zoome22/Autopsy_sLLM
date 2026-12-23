# Autopsy sLLM — 케이스 아티팩트 대화 분석

Autopsy 케이스의 아티팩트(웹 기록 · 프로그램 실행 · USB · 설치 프로그램 · 최근 문서 등)를 로컬 LLM 에게 물어보는 플러그인입니다.

```
나   : 메가에서 뭐 받았고 그 전후로 뭐 했어?
모델 : 22:10 "mega 업로드 방법" 검색 → 22:20 mega.nz 에서 project_backup.zip 다운로드 → 23:45 CCLEANER64.EXE 실행 …
근거 : [Web Search] 22:10 · [Web Downloads] 22:20 · [Run Programs] 23:45   ← 누르면 Autopsy 에서 그 행으로 이동
```

## 기능

- **모든 블랙보드 아티팩트**: 웹 6종에 더해 케이스에 있는 다른 종류도 읽고, 종류 · 키워드 · 기간 · 시간대별로 조회합니다.
- **근거 아티팩트**: 답변에 쓰인 행을 답변 아래에 보여 주고, 누르면 Autopsy 트리에서 그 행을 엽니다.
- **방문 순위**: "도메인"(naver.com, 하위 도메인 합산) · "사이트 · 페이지"(URL) · 둘 다를 질문 어휘에 맞춰 보여 줍니다.
- **RAG**: "구직 활동 했어?" 처럼 키워드 없이 주제로 물어도 뜻이 가까운 기록을 찾습니다.
  케이스마다 처음 한 번 색인하며(GPU 로 초당 약 100종), 그동안에도 다른 질문은 됩니다.
- **대화 기록**: 질문 · 답 · 도구 호출 · 근거가 케이스 폴더 `ModuleOutput\sLLM\conversations.db` 에 저장되고,
  **지난 대화…** 로 열어 이어 갈 수 있습니다. 길어지면 지난 조회 결과부터 줄여 컨텍스트에 맞춥니다.
- **안티포렌식 룰**: 정리 도구 실행 · 설치 흔적, 관련 검색, 아티팩트 간 불일치를 코드가 먼저 찾아 둡니다.

## 설치

1. [Releases](https://github.com/zoome22/Autopsy_sLLM/releases/latest) 에서 `org-sllm-autopsy.nbm` 을 받아
   Autopsy **Tools › Plugins › Downloaded › Add Plugins** 로 설치
2. 케이스를 열고 **Tools › sLLM 브라우저 분석** → **⚙ 연결 설정**에서 모델 폴더를 고릅니다.
   **모델 다운로드…** 에 [Hugging Face GGUF 링크](https://huggingface.co/unsloth/Qwen3.5-4B-GGUF/blob/main/Qwen3.5-4B-Q4_K_M.gguf)를 붙여넣으면 바로 받습니다.
3. 상단 **모델** 목록에서 모델을 고릅니다.

엔진(llama-server, GPU 용 512 MB / CPU 용 16 MB)과 RAG 모델(639 MB)은 처음 시작할 때 받고, 이미 있으면 그것을 씁니다.
케이스에는 **Recent Activity** 인제스트가 돌아 있어야 합니다.

## 참고

- 인터넷이 없는 PC: Releases 의 `llama-server-…-cuda.zip`(또는 `cpu.zip`)을 풀어 **⚙ 연결 설정 › 고급 설정 › 엔진 폴더**로 지정하고,
  [`Qwen3-Embedding-0.6B-Q8_0.gguf`](https://huggingface.co/Qwen/Qwen3-Embedding-0.6B-GGUF) 를 모델 폴더에 넣기
- RAG 끄기: **⚙ 연결 설정 › 고급 설정 › RAG** / Ollama · LM Studio: **⚙ 연결 설정 › 이미 실행 중인 서버에 연결**
- 답변은 모델의 해석입니다. 시각 · URL 은 근거 아티팩트를 눌러 Autopsy 에서 확인하세요.

## 개발

```powershell
.\build.ps1             # build\org-sllm-autopsy.nbm
.\build.ps1 -Install    # 만들고 설치 (-Uninstall 로 제거)
.\build.ps1 -Test       # 자체 시험
```

Autopsy 위치 · 사용자 폴더(`autopsy.conf`) · JDK(없으면 Autopsy 의 `jre`)는 `build.ps1` 이 알아서 찾습니다.

집계 · 탐지 · 순위는 코드(`BrowsingAnalysis` · `BrowsingDigest` · `OtherArtifacts`)가 하고 모델은 설명만 합니다.
작은 모델이 도구를 건너뛰지 않도록 질문에 맞는 조회를 코드가 먼저 실행하고, 근거 연결(`Evidence`) · 컨텍스트 맞춤(`ContextFit`)도
코드가 합니다. RAG(`SemanticIndex`)는 후보를 찾는 보조 도구입니다. 엔진은 llama.cpp 의 llama-server(MIT)를 별도 프로세스로
띄워 HTTP 로 씁니다(Autopsy 의 Java 17 에서는 순수 Java 엔진이 돌지 않고 GPU 도 못 씀).
