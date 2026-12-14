# Autopsy sLLM — 브라우저 기록 대화 분석

Autopsy 케이스의 웹 기록(방문 · 검색어 · 다운로드 · 북마크 · 쿠키)을 로컬 LLM 에게 물어보는 플러그인입니다.

```
나   : 메가에서 뭐 받았고 그 전후로 뭐 했어?
모델 : 22:10 "mega 업로드 방법" 검색 → 22:20 mega.nz 에서 project_backup.zip 다운로드 → 22:25 mega.nz 쿠키 …
```

## 설치

1. [Releases](https://github.com/zoome22/Autopsy_sLLM/releases/latest) 에서 `org-sllm-autopsy.nbm` 을 받아
   Autopsy **Tools › Plugins › Downloaded › Add Plugins** 로 설치
2. 모델(`.gguf`)을 한 폴더에 받기 — 예: [Qwen3.5-4B GGUF](https://huggingface.co/models?search=Qwen3.5-4B%20GGUF) 의 `Q4_K_M` 파일
3. 케이스를 열고 **Tools › sLLM 브라우저 분석** → 처음 한 번 그 모델 폴더를 고르면 끝

모델을 돌리는 엔진은 처음 시작할 때 알아서 받습니다(NVIDIA 면 GPU 용 512 MB, 아니면 CPU 용 16 MB, 한 번만).
케이스에는 **Recent Activity** 인제스트가 돌아 있어야 합니다.

## 참고

- 인터넷이 없는 PC: Releases 의 `llama-server-…-cuda.zip`(또는 `cpu.zip`) 을 풀어 두고 **⚙ 연결 설정 › 고급 설정 › 엔진 폴더**로 지정
- Ollama · LM Studio 를 쓰면: **⚙ 연결 설정 › 이미 실행 중인 서버에 연결**
- 답변은 모델의 해석입니다. 인용된 시각 · URL 은 Autopsy 에서 확인하세요.

## 개발

```powershell
.\build.ps1             # build\org-sllm-autopsy.nbm (JDK 17+, 설치된 Autopsy 필요)
.\build.ps1 -Install    # 만들고 설치 (-Uninstall 로 제거)
.\build.ps1 -Test       # 자체 시험
```

집계 · 탐지는 코드(`BrowsingAnalysis`)가 하고 모델은 설명만 합니다. 엔진은 llama.cpp 의 llama-server(MIT)를
별도 프로세스로 띄워 HTTP 로 씁니다(`EngineInstaller` · `ServerLauncher`). 순수 Java 엔진은 Java 21 이 필요해
Autopsy 의 Java 17 에서 돌지 않고 GPU 를 못 써서 쓰지 않습니다.
