package org.sllm.autopsy;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Autopsy 없이 도는 자체 시험. 합성 기록으로 집계 · 룰 탐지 · 선조회 · 도구 · 대화 보조 함수를 확인한다.
 * <pre>
 *   .\build.ps1 -Test                                 # 오프라인 시험만
 *   .\build.ps1 -Test -Url http://127.0.0.1:8080      # 떠 있는 LLM 서버에 질문 하나까지
 * </pre>
 */
public final class SelfTest {

    private static final ZoneId KST = ZoneId.of("Asia/Seoul");
    private static int passed;
    private static int failed;

    public static void main(String[] args) throws Exception {
        BrowsingAnalysis a = new BrowsingAnalysis(sample(), KST);

        // 집계 · 룰 탐지
        String report = a.report();
        check("HIS-002 안티포렌식 어휘(ccleaner)", report.contains("HIS-002") && report.contains("ccleaner"));
        check("HIS-003 다운로드 출처가 방문 기록에 없음(mega.nz)", report.contains("HIS-003") && report.contains("mega.nz"));
        check("인벤토리", a.inventory().contains("Web History") && a.inventory().contains("Web Downloads 2건"));
        List<Integer> nums = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            nums.add(i);
        }
        check("행 고르기: 지정 없으면 처음 · 마지막 포함 고르게", BrowsingAnalysis.pickRows(nums, 5, "").equals(List.of(0, 24, 49, 74, 99)));
        check("행 고르기: desc 는 최신부터, asc 는 처음부터", BrowsingAnalysis.pickRows(nums, 3, "desc").equals(List.of(99, 98, 97))
                && BrowsingAnalysis.pickRows(nums, 3, "asc").equals(List.of(0, 1, 2)));
        String many = a.runTool("search_records", "{\"artifact\":\"history\",\"limit\":3}");
        check("다 못 보여 주면 전체 분포 요약 · 마지막 행 포함", many.contains("전체 분포: ") && many.contains("고르게 추린 3건")
                && many.contains(a.digest.time(a.records.stream().filter(r -> r.kind == WebRecord.Kind.HISTORY)
                        .mapToLong(r -> r.time).max().getAsLong())));
        BrowsingAnalysis cutCase = new BrowsingAnalysis(sample(), KST);
        cutCase.noteLoadCut("Web Cookies", 200000, 1500000);
        check("다 못 읽은 종류를 보유 자료 · 판정 한계에 알림",
                cutCase.inventory().contains("Web Cookies 1500000건 중 200000건")
                && cutCase.report().contains("고르게 추려 읽었다") && cutCase.systemPrompt(null).contains("1500000건 중"));

        // 선조회
        check("날짜 + 시간대 → 그날 밤 기록 검색",
                hasCall(a.prefetch("3월 11일 밤에 뭐 했어?"), "search_records", "2024-03-11 18:00"));
        check("사이트 이름(메가) → mega.nz 모으기",
                hasCall(a.prefetch("메가에서 뭐 받았어?"), "host_activity", "mega.nz"));
        check("전후 → 그 사이트 시간대 앞뒤 기록",
                hasCall(a.prefetch("메가에서 받고 그 전후로 뭐 했어?"), "search_records", "21:50"));
        check("은폐 어휘 → 룰 탐지 결과",
                hasCall(a.prefetch("기록 삭제 정황 있어?"), "get_findings", ""));
        check("상관없는 질문 → 선조회 없음", a.prefetch("안녕").isEmpty());

        // 도구
        String found = a.runTool("search_records", "{\"keyword\":\"ccleaner\"}");
        check("search_records 키워드", found.contains("ccsetup624.exe"));
        String host = a.runTool("host_activity", "{\"host\":\"mega.nz\"}");
        check("host_activity 가 방문 기록 누락을 알림", host.contains("project_backup.zip"));
        check("모르는 도구는 오류 문구", a.runTool("nope", "{}").contains("nope"));

        contextFit(a);
        conversations();
        compactPrompt();

        // 대화 보조
        String para = "같은 문단이 계속 반복됩니다. 이 문장은 반복 감지 시험용으로 충분히 길어야 합니다. ".repeat(12);
        check("반복 감지", ChatAgent.repetitionCut(para) > 0);
        check("반복 아님", ChatAgent.repetitionCut("짧은 답") < 0);
        check("도구 미지원 모델용 기록은 user/assistant 가 번갈아 나옴", alternates());

        // 엔진 자동 받기: nvidia-smi 출력에서 CUDA 버전 읽기
        check("nvidia-smi CUDA 13.0 → 13", EngineInstaller.cudaMajor("| NVIDIA-SMI 580.88  Driver Version: 580.88  CUDA Version: 13.0 |") == 13);
        check("새 드라이버 CUDA UMD 13.3 → 13", EngineInstaller.cudaMajor("| NVIDIA-SMI 610.88  KMD Version: 610.88  CUDA UMD Version: 13.3 |") == 13);
        check("nvidia-smi 없음 → 0", EngineInstaller.cudaMajor("'nvidia-smi' is not recognized") == 0);

        // 이미 있는 엔진은 받지 않는다: 후보 중 llama-server.exe 가 있는 첫 폴더
        java.io.File noEngine = java.nio.file.Files.createTempDirectory("sllm-a").toFile();
        java.io.File withEngine = java.nio.file.Files.createTempDirectory("sllm-b").toFile();
        new java.io.File(withEngine, EngineInstaller.SERVER_EXE).createNewFile();
        check("엔진 찾기: 없는 폴더 · 빈 값은 건너뛰고 있는 폴더", withEngine.equals(
                EngineInstaller.findExisting(null, "", noEngine.getPath(), withEngine.getPath())));
        check("엔진 찾기: 아무 데도 없으면 null(→ 받는다)", EngineInstaller.findExisting(noEngine.getPath(), "") == null);
        new java.io.File(withEngine, EngineInstaller.SERVER_EXE).delete();

        // RAG 모델도 있으면 받지 않는다: 정해진 이름 우선, 없으면 다른 양자화의 Qwen3-Embedding
        java.io.File other = new java.io.File(withEngine, "Qwen3-Embedding-0.6B-f16.gguf");
        other.createNewFile();
        check("RAG 모델 찾기: 다른 양자화도 씀", other.equals(
                EngineInstaller.findEmbeddingModel("", noEngine.getPath(), withEngine.getPath())));
        java.io.File exact = new java.io.File(noEngine, EngineInstaller.EMBED_MODEL);
        exact.createNewFile();
        check("RAG 모델 찾기: 앞 폴더의 정해진 이름이 먼저", exact.equals(
                EngineInstaller.findEmbeddingModel(noEngine.getPath(), withEngine.getPath())));
        exact.delete();
        other.delete();
        check("RAG 모델 찾기: 없으면 null(→ 받는다)", EngineInstaller.findEmbeddingModel(noEngine.getPath(), null) == null);
        withEngine.delete();
        noEngine.delete();

        modelLinks();

        // JSON
        Object back = MiniJson.parse(MiniJson.stringify(MiniJson.obj("a", "한글 \"따옴표\"\n", "n", 3, "b", true)));
        check("MiniJson 왕복", back instanceof Map && "한글 \"따옴표\"\n".equals(((Map<?, ?>) back).get("a")));

        semantic(a);
        others();
        crossRules();
        basicInfo();
        webNoise();
        ranking();
        kinds();

        if (args.length > 0 && !args[0].isEmpty()) {
            live(a, args[0]);
        }
        System.out.println();
        System.out.println(failed == 0 ? "모두 통과 (" + passed + ")" : "실패 " + failed + " / " + (passed + failed));
        System.exit(failed == 0 ? 0 : 1);
    }

    private static void modelLinks() {
        String hf = "https://huggingface.co/owner/models";
        EngineInstaller.ModelLink link = EngineInstaller.chatModelLink(hf + "/blob/main/gguf/Chat%20Q4.gguf#download");
        check("모델 다운로드: 파일 페이지를 다운로드 주소로 바꿈",
                link.fileName().equals("Chat Q4.gguf")
                && link.url().toString().equals(hf + "/resolve/main/gguf/Chat%20Q4.gguf?download=true"));
        check("모델 다운로드: 직접 다운로드 링크도 받음",
                EngineInstaller.chatModelLink(hf + "/resolve/main/gguf/Chat%20Q4.gguf?download=true").equals(link));
        check("모델 다운로드: 저장소 링크와 다른 호스트는 거절",
                rejectsModelLink(hf) && rejectsModelLink("https://example.org/owner/models/resolve/main/chat.gguf"));
        check("모델 다운로드: 파일 이름에 인코딩된 경로 구분자를 거절",
                rejectsModelLink(hf + "/resolve/main/..%2Fchat.gguf") && rejectsModelLink(hf + "/resolve/main/..%5Cchat.gguf"));
        check("모델 다운로드: RAG·분할 파일은 제외",
                rejectsModelLink(hf + "/resolve/main/example-embedding.gguf")
                && rejectsModelLink(hf + "/resolve/main/chat-00001-of-00002.gguf"));
    }

    private static boolean rejectsModelLink(String link) {
        try {
            EngineInstaller.chatModelLink(link);
            return false;
        } catch (IllegalArgumentException ex) {
            return true;
        }
    }

    /** 대화 DB: 만들기 · 저장 · 목록 · 되읽기 · 삭제 · 다시 열기. sqlite-jdbc 가 없으면 건너뜀. */
    private static void conversations() throws Exception {
        java.sql.Driver driver;
        try {
            driver = (java.sql.Driver) Class.forName("org.sqlite.JDBC").getDeclaredConstructor().newInstance();
        } catch (ClassNotFoundException ex) {
            System.out.println("  --   대화 DB 시험 건너뜀(sqlite-jdbc 없음)");
            return;
        }
        java.io.File dir = java.nio.file.Files.createTempDirectory("sllm-conv").toFile();
        java.io.File f = new java.io.File(dir, "sLLM" + java.io.File.separator + "conversations.db");
        long id;
        try (ConversationStore s = ConversationStore.open(f, driver)) {
            id = s.create(7, "image.E01", 1000);
            s.create(7, "image.E01", 1500); // 질문 없는 대화는 목록에 안 나옴
            s.add(id, new ConversationStore.Turn("메가에서 뭐 받았어?", "mega.nz 에서 project_backup.zip 을 받았습니다.",
                    List.<String[]>of(new String[]{"🔎 사이트 기록 모으기 · mega.nz", "다운로드 1건", "host_activity", "{\"host\":\"mega.nz\"}"}),
                    List.of(new Evidence.Item(101, 1710161400000L, "Web Downloads", "project_backup.zip"),
                            new Evidence.Item(-42, 1710161400000L, "OS Accounts", "kim")), "qwen", 1000, 2000));
            s.add(id, new ConversationStore.Turn("그 전후로 뭐 했어?", "21:50 에 \"ccleaner\" 를 검색했습니다.\n줄바꿈",
                    List.of(), List.of(), "qwen", 3000, 4000));
            long other = s.create(-1, "전체", 5000);
            s.add(other, new ConversationStore.Turn("전체 요약", "요약입니다", List.of(), List.of(), "", 5000, 6000));
            List<ConversationStore.Summary> l = s.list(7L);
            check("대화 DB: 데이터 소스별 목록(질문 있는 대화만)", l.size() == 1 && l.get(0).turns == 2);
            check("대화 DB: 제목은 첫 질문", "메가에서 뭐 받았어?".equals(l.get(0).title) && l.get(0).updated == 4000);
            check("대화 DB: 전체 목록은 최근 것부터", s.list(null).size() == 2 && s.list(null).get(0).dataSource == -1);
        }
        try (ConversationStore s = ConversationStore.open(f, driver)) { // 다시 열어도 남아 있음
            List<ConversationStore.Turn> t = s.turns(id);
            check("대화 DB: 다시 열어도 질문 · 답이 순서대로", t.size() == 2 && t.get(1).answer.contains("\"ccleaner\"")
                    && t.get(1).answer.endsWith("줄바꿈"));
            check("대화 DB: 도구 이름 · 인자도 저장(다시 조회용)", t.get(0).tools.get(0)[2].equals("host_activity")
                    && t.get(0).tools.get(0)[3].contains("mega.nz"));
            check("대화 DB: 도구 줄 · 근거 아티팩트 ID 도 저장", t.get(0).tools.get(0)[1].equals("다운로드 1건")
                    && t.get(0).evidence.get(0).artifactId == 101 && t.get(0).evidence.get(0).label.equals("Web Downloads"));
            check("대화 DB: OS 계정 근거(음수 ID)도 그대로", t.get(0).evidence.size() == 2
                    && t.get(0).evidence.get(1).artifactId == -42);
            s.delete(id);
            check("대화 DB: 삭제", s.list(7L).isEmpty() && s.turns(id).isEmpty());
        }
        f.delete();
        new java.io.File(dir, "sLLM").delete();
        dir.delete();
    }

    /** 컨텍스트 맞추기: 줄이는 순서 · 오류 해석 · 가짜 서버의 '컨텍스트 초과' 에서 줄여 다시 보내기. */
    private static void contextFit(BrowsingAnalysis a) throws Exception {
        List<Map<String, Object>> m = new java.util.ArrayList<>();
        m.add(MiniJson.obj("role", "system", "content", "S".repeat(100)));
        m.add(MiniJson.obj("role", "user", "content", "옛 질문"));
        m.add(MiniJson.obj("role", "assistant", "content", "옛 답".repeat(500)));
        m.add(MiniJson.obj("role", "user", "content", "지금 질문"));
        m.add(MiniJson.obj("role", "assistant", "content", null, "tool_calls", List.of(MiniJson.obj("id", "a"))));
        m.add(MiniJson.obj("role", "tool", "tool_call_id", "a", "content", "앞선 결과 줄\n".repeat(400)));
        m.add(MiniJson.obj("role", "assistant", "content", null, "tool_calls", List.of(MiniJson.obj("id", "b"))));
        m.add(MiniJson.obj("role", "tool", "tool_call_id", "b", "content", "최근 결과 줄\n".repeat(300)));
        int turn = ContextFit.fit(m, 3, 4000, 0);
        check("맞추기: 지난 질문은 버리지 않고 요약으로 접음", turn == 1 && "지금 질문".equals(m.get(1).get("content"))
                && ContextFit.memo(m.get(0)).contains("질문: 옛 질문") && ContextFit.memo(m.get(0)).contains("답: 옛 답"));
        check("맞추기: 앞선 도구 결과를 줄임", ((String) m.get(3).get("content")).contains("앞선 조회 결과라 줄임"));
        check("맞추기: 최근 결과는 그대로", !((String) m.get(5).get("content")).contains("줄임"));
        check("맞추기: 예산 안", ContextFit.size(m) <= 4000);
        ContextFit.fit(m, turn, 1200, 0);
        check("맞추기: 그래도 넘치면 최근 결과도 잘라 예산 안", ContextFit.size(m) <= 1200
                && ((String) m.get(5).get("content")).contains("뒷부분을 줄임"));
        check("맞추기: 도구 결과 짝은 남김", m.size() == 6 && "b".equals(m.get(5).get("tool_call_id")));

        // 지난 질문은 도구 결과부터 뺀다: 질문과 답은 그대로
        List<Map<String, Object>> h = new java.util.ArrayList<>();
        h.add(MiniJson.obj("role", "system", "content", "S".repeat(100)));
        h.add(MiniJson.obj("role", "user", "content", "첫 질문"));
        h.add(MiniJson.obj("role", "assistant", "content", null, "tool_calls", List.of(MiniJson.obj("id", "x"))));
        h.add(MiniJson.obj("role", "tool", "tool_call_id", "x", "content", "큰 결과\n".repeat(600)));
        h.add(MiniJson.obj("role", "assistant", "content", "첫 답: mega.nz 에서 project_backup.zip 을 받음"));
        h.add(MiniJson.obj("role", "user", "content", "두 번째 질문"));
        int t2 = ContextFit.fit(h, 5, 1000, 0);
        check("맞추기: 지난 질문의 도구 결과는 요약 한 줄 + 다시 조회 안내로, 호출 · 질문 · 답은 남김", t2 == 5 && h.size() == 6
                && "첫 질문".equals(h.get(1).get("content")) && h.get(2).get("tool_calls") != null
                && String.valueOf(h.get(3).get("content")).startsWith("큰 결과\n(지난 질문에서 받은 결과의 요약만 남김")
                && String.valueOf(h.get(4).get("content")).contains("project_backup") && ContextFit.memo(h.get(0)).isEmpty());

        int[] e = ContextFit.exceeded("HTTP 400: {\"error\":{\"code\":400,\"message\":\"the request exceeds the available "
                + "context size, try increasing it\",\"type\":\"exceed_context_size_error\",\"n_prompt_tokens\":16400,\"n_ctx\":16384}}");
        check("오류 해석: llama.cpp 컨텍스트 초과", e != null && e[0] == 16400 && e[1] == 16384);
        check("오류 해석: 글 형식", ContextFit.exceeded("HTTP 400: the request (16400 tokens) exceeds the available "
                + "context size (16384 tokens)")[0] == 16400);
        check("오류 해석: 다른 오류는 아님", ContextFit.exceeded("HTTP 500: model not found") == null);
        check("답변 몫: 16384 → 4096, 4096 → 1024", ChatAgent.replyTokens(16384) == 4096 && ChatAgent.replyTokens(4096) == 1024);

        // 가짜 서버: 프롬프트(내용 글자 + 도구 정의)가 n_ctx 를 넘으면 llama.cpp 와 같은 400 오류, 아니면 짧은 답 + usage
        String sys = a.systemPrompt(null);
        int tools = MiniJson.stringify(a.toolDefinitions()).length();
        int nCtx = sys.length() + tools + 9000;
        int[] seen = new int[3]; // 거절, 성공, 받은 프롬프트 최대
        String[] lastBody = {""};
        com.sun.net.httpserver.HttpServer srv = com.sun.net.httpserver.HttpServer.create(
                new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        srv.createContext("/v1/chat/completions", x -> {
            lastBody[0] = new String(x.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            @SuppressWarnings("unchecked")
            Map<String, Object> body = (Map<String, Object>) MiniJson.parse(lastBody[0]);
            @SuppressWarnings("unchecked")
            long n = ContextFit.size((List<Map<String, Object>>) body.get("messages"))
                    + (body.get("tools") == null ? 0 : MiniJson.stringify(body.get("tools")).length());
            byte[] out;
            if (n + ((Number) body.get("max_tokens")).longValue() > nCtx) {
                seen[0]++;
                out = ("{\"error\":{\"code\":400,\"message\":\"the request exceeds the available context size\","
                        + "\"type\":\"exceed_context_size_error\",\"n_prompt_tokens\":" + n + ",\"n_ctx\":" + nCtx + "}}")
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                x.sendResponseHeaders(400, out.length);
            } else {
                seen[1]++;
                seen[2] = (int) Math.max(seen[2], n);
                out = ("data: {\"choices\":[{\"delta\":{\"content\":\"답입니다\"}}]}\n\n"
                        + "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":" + n + "}}\n\ndata: [DONE]\n\n")
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                x.sendResponseHeaders(200, out.length);
            }
            x.getResponseBody().write(out);
            x.close();
        });
        srv.start();
        try {
            LlmClient client = new LlmClient("http://127.0.0.1:" + srv.getAddress().getPort(), "");
            // 설정의 컨텍스트가 서버보다 크게 잡힌 상황(서버가 알려 준 n_ctx 로 고쳐야 함)
            ChatAgent agent = new ChatAgent(client, a, "", sys, nCtx * 3, 0.2);
            List<String> notices = new java.util.ArrayList<>();
            ChatAgent.Listener quiet = new ChatAgent.Listener() {
                public void onReasoning(String t) { }
                public void onToken(String t) { }
                public void onTool(String n, Object ar) { }
                public void onToolResult(String n, String s) { }
                public void onNotice(String t) { notices.add(t); }
            };
            // 지난 대화 되살리기: 도구 호출(이름 · 인자) + 결과 요약 + 다시 조회 안내 + 답
            agent.restore(List.<String[]>of(new String[]{"USB 꽂은 적 있어?", "네, SanDisk 를 22:28 에 꽂았습니다."}),
                    List.of(List.<String[]>of(new String[]{"search_artifacts", "{\"type\":\"device_attached\"}", "일치 1건"})));
            List<Map<String, Object>> past = agent.history();
            check("되살리기: 질문 → 도구 호출 → 결과 요약 → 답", past.size() == 5
                    && MiniJson.stringify(past.get(2).get("tool_calls")).contains("device_attached")
                    && String.valueOf(past.get(3).get("content")).startsWith("일치 1건\n(지난 질문에서 받은 결과의 요약만 남김")
                    && String.valueOf(past.get(4).get("content")).contains("SanDisk"));
            // 인제스트 뒤 다시 읽기: 새 자료의 지시문 + 지난 기록 · 접어 둔 요약을 이어받음
            agent.history().get(0).put("content", sys + ContextFit.MEMO_HEAD + "- Q: 첫 질문 → A: 첫 답");
            ChatAgent fresh = new ChatAgent(client, a, "", "새 지시문", nCtx * 3, 0.2);
            fresh.carryOver(agent);
            List<Map<String, Object>> carried = fresh.history();
            check("다시 읽기: 지난 대화를 이어받음", carried.size() == past.size()
                    && String.valueOf(carried.get(4).get("content")).contains("SanDisk"));
            check("다시 읽기: 지시문은 새 자료의 것, 앞선 대화 요약은 유지",
                    String.valueOf(carried.get(0).get("content")).startsWith("새 지시문" + ContextFit.MEMO_HEAD)
                    && String.valueOf(carried.get(0).get("content")).endsWith("첫 답"));
            agent.reset();
            String[] qs = {"메가에서 뭐 받고 그 전후로 뭐 했어?", "기록 삭제 정황 있어?", "3월 11일 밤에 뭐 했어?",
                "ccleaner 검색 기록 보여줘", "메가에서 받은 파일 다시 정리해줘", "3월 11일 밤 기록 다시 보여줘",
                "기록 삭제 정황 다시 정리해줘", "구글에서 뭐 검색했어?"};
            int done = 0;
            for (String q : qs) {
                if (agent.ask(q, false, quiet) == ChatAgent.Outcome.DONE) {
                    done++;
                }
            }
            check("컨텍스트 초과: 서버가 거절하면 줄여서 다시 보냄 (최대 " + seen[2] + "/" + nCtx + ")", seen[0] >= 1
                    && notices.stream().anyMatch(t -> t.contains("줄여 다시")));
            check("컨텍스트 초과: 질문이 모두 답을 받음 (" + done + "/" + qs.length + ")", done == qs.length);
            check("컨텍스트 초과: 8번째 질문에도 첫 질문이 남아 있음", lastBody[0].contains("메가에서 뭐 받고"));
            check("컨텍스트 초과: 한 번 배운 뒤로는 거절 없음 (거절 " + seen[0] + "번)", seen[0] <= 2);
        } finally {
            srv.stop(0);
        }
    }

    /** 떠 있는 서버에 한 질문을 보내 근거가 답에 들어가는지 본다. */
    private static void live(BrowsingAnalysis a, String url) throws Exception {
        LlmClient client = new LlmClient(url, "");
        List<String> models = client.listModels();
        String model = models.isEmpty() ? "" : models.get(0);
        ChatAgent agent = new ChatAgent(client, a, model, a.systemPrompt(null), 16384, 0.2);
        StringBuilder answer = new StringBuilder();
        long t0 = System.currentTimeMillis();
        agent.ask("메가에서 뭐 받았고 그 전후로 뭐 했어?", false, new ChatAgent.Listener() {
            @Override
            public void onReasoning(String text) {
            }

            @Override
            public void onToken(String text) {
                answer.append(text);
            }

            @Override
            public void onTool(String name, Object args) {
                System.out.println("  · 도구 " + name + " " + args);
            }

            @Override
            public void onToolResult(String name, String summary) {
            }
        });
        System.out.printf("%n[%s · %.1f초]%n%s%n", model, (System.currentTimeMillis() - t0) / 1000.0, answer);
        check("LLM 답에 다운로드 파일 이름", answer.toString().contains("project_backup"));
    }

    // ------------------------------------------------------------ 합성 자료

    private static List<WebRecord> sample() {
        List<WebRecord> r = new ArrayList<>();
        long id = 1;
        for (int d = 1; d <= 10; d++) { // 평소 기록
            r.add(rec(WebRecord.Kind.HISTORY, at(3, d, 9, 30), "https://www.naver.com/", "NAVER", id++));
            r.add(rec(WebRecord.Kind.HISTORY, at(3, d, 14, 0), "https://github.com/", "GitHub", id++));
        }
        r.add(rec(WebRecord.Kind.HISTORY, at(3, 11, 22, 10), "https://www.google.com/search?q=mega+upload",
                "mega 업로드 방법 - Google 검색", id++));
        r.add(rec(WebRecord.Kind.SEARCH, at(3, 11, 22, 10), "https://www.google.com/", "mega 업로드 방법", id++));
        r.add(rec(WebRecord.Kind.DOWNLOAD, at(3, 11, 22, 20), "https://mega.nz/file/xyz",
                "C:\\Users\\kim\\Downloads\\project_backup.zip", id++));
        r.add(rec(WebRecord.Kind.COOKIE, at(3, 11, 22, 25), "https://mega.nz/", "sid", id++));
        r.add(rec(WebRecord.Kind.HISTORY, at(3, 11, 23, 40), "https://www.google.com/search?q=ccleaner",
                "ccleaner 사용법 - Google 검색", id++));
        r.add(rec(WebRecord.Kind.SEARCH, at(3, 11, 23, 40), "https://www.google.com/", "ccleaner 사용법", id++));
        r.add(rec(WebRecord.Kind.DOWNLOAD, at(3, 11, 23, 42), "https://download.ccleaner.com/ccsetup624.exe",
                "C:\\Users\\kim\\Downloads\\ccsetup624.exe", id++));
        return r;
    }

    /** 큰 케이스의 시스템 프롬프트: 인코딩된 주소를 풀고, 같은 파일은 한 줄로, 컨텍스트에 맞춰 목록을 줄인다. */
    private static void compactPrompt() {
        String enc = "file:///C:/Users/kim/%EC%83%88%20%ED%8F%B4%EB%8D%94/%EB%B3%B4%EA%B3%A0%EC%84%9C.docx";
        check("주소 풀기: 퍼센트 인코딩 한글", WebRecord.readable(enc).equals("file:///C:/Users/kim/새 폴더/보고서.docx"));
        check("주소 풀기: 깨진 인코딩 · + 는 그대로", WebRecord.readable("https://a.com/%ZZ").equals("https://a.com/%ZZ")
                && WebRecord.readable("https://a.com/?q=a+b").equals("https://a.com/?q=a+b")
                && WebRecord.readable("https://a.com/%FF%FE").equals("https://a.com/%FF%FE"));

        List<WebRecord> r = sample();
        long id = 1000;
        for (int i = 0; i < 9; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 12, 10, i), enc, "보고서", id++));
        }
        for (int i = 0; i < 40; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 13, 9, i), "https://site" + i + ".example" + i + ".com/p", "사이트 " + i, id++));
            r.add(rec(WebRecord.Kind.SEARCH, at(3, 13, 10, i), "https://www.google.com/", "검색어 " + i, id++));
        }
        BrowsingAnalysis a = new BrowsingAnalysis(r, KST);
        String full = a.systemPrompt(null);
        String local = full.substring(full.indexOf("[로컬 파일 열람"));
        local = local.substring(0, local.indexOf("\n\n"));
        check("집계: 같은 로컬 파일은 한 줄 + 횟수", local.contains("file:///C:/Users/kim/새 폴더/보고서.docx  9회")
                && local.indexOf("보고서.docx") == local.lastIndexOf("보고서.docx") && !full.contains("%EC"));
        check("집계: 처음 · 마지막이 같으면 시각 한 번", full.contains("example39.com  1회  (2024-03-13 09:39)"));
        check("집계: 같은 날 기간은 날짜 한 번", full.contains("google.com  2회  (2024-03-11 22:10~23:40)"));
        check("집계: 쿠키 머리말은 도메인 수", full.contains("[쿠키 — 1건 · 도메인 1개"));
        check("집계: 넉넉하면 전체 그대로", a.systemPrompt(null, Long.MAX_VALUE).equals(full) && !full.contains("상위 25개만"));
        String small = a.systemPrompt(null, 1);
        check("집계: 모자라면 목록을 줄이고 줄였다고 적음", small.length() < full.length()
                && small.contains("상위 6개만 — 나머지는 도구로 조회"));
        long mid = a.systemPrompt(null, full.length() - 1).length();
        check("집계: 한 단계만 줄여도 되면 중간 단계", mid < full.length() && mid > small.length());
        long b16 = ChatAgent.systemBudgetChars(16384, 5000);
        check("시스템 몫: 컨텍스트가 크면 더 큼", b16 > 3000 && ChatAgent.systemBudgetChars(32768, 5000) > b16
                && ChatAgent.systemBudgetChars(4096, 5000) == 0);
        check("근거: 풀어 쓴 주소로도 순위 항목을 찾음", Evidence.anchorNamed(
                "가장 많이 연 파일은 file:///c:/users/kim/새 폴더/보고서.docx 입니다", enc.toLowerCase()));
        String found = a.runTool("search_records", "{\"keyword\":\"새 폴더\"}");
        a.startTurn();
        String top = a.runTool("top_visited", "{\"unit\":\"page\"}");
        check("방문 순위: 주소를 풀어서 보여 줌", top.contains("새 폴더/보고서.docx  9회") && !top.contains("%EC"));
        check("방문 순위: 풀어 쓴 주소를 옮긴 답은 순위를 다 옮긴 것으로", a.missingRanking(
                top.replaceAll("(?m)^\\d+\\. ", "- ")) == null);
        check("도구: 풀어 쓴 주소로 찾고 풀어서 보여 줌", found.contains("새 폴더/보고서.docx") && !found.contains("%EC"));
    }

    private static WebRecord rec(WebRecord.Kind kind, long time, String url, String text, long id) {
        return new WebRecord(kind, time, url, null, text, "Chrome", "kim", "", id);
    }

    private static long at(int month, int day, int hour, int minute) {
        return LocalDateTime.of(2024, month, day, hour, minute).atZone(KST).toEpochSecond();
    }

    // ------------------------------------------------------------ 보조

    private static boolean hasCall(List<String[]> calls, String tool, String argPart) {
        for (String[] c : calls) {
            if (c[0].equals(tool) && c[1].contains(argPart)) {
                return true;
            }
        }
        return false;
    }

    /** 의미 검색: 글자 3-gram 을 해시한 가짜 임베딩으로 색인 · 검색 · 캐시 · 도구 · 선조회를 본다. */
    private static void semantic(BrowsingAnalysis a) throws Exception {
        check("쿠키는 의미 색인에서 뺌", SemanticIndex.docText(rec(WebRecord.Kind.COOKIE, 1, "https://mega.nz/", "sid", 1)) == null);
        check("검색어 문서에 종류 표시", "검색어: 도박 사이트".equals(
                SemanticIndex.docText(rec(WebRecord.Kind.SEARCH, 1, "https://google.com/", "도박 사이트", 1))));
        check("도구 목록: 색인 전에는 semantic_search 없음", !a.toolDefinitions().toString().contains("semantic_search"));

        SemanticIndex idx = new SemanticIndex(a.records);
        java.io.File cache = java.io.File.createTempFile("sllm-sem", ".bin");
        cache.delete();
        idx.build(SelfTest::fakeEmbed, cache, "fake", m -> { });
        List<SemanticIndex.Hit> hits = idx.search("ccleaner", (String) null, 5);
        check("의미 검색 1등이 ccleaner 기록", !hits.isEmpty() && idx.doc(hits.get(0).doc).contains("ccleaner"));
        check("같은 제목 · 도메인은 한 문서(naver 11일치 방문 → 1종)",
                countDocs(idx, "naver.com") == 1 && idx.rows(firstDoc(idx, "naver.com")).length > 1);

        // 큰 케이스: 글이 상한을 넘으면 적은 종류(검색어 등)는 다 남기고 많은 종류(방문)를 고르게 추림
        SemanticIndex small = new SemanticIndex(a.records, new ArrayList<>(), idx.size() - 1);
        long searches = a.records.stream().filter(r -> r.kind == WebRecord.Kind.SEARCH).map(SemanticIndex::docText)
                .filter(java.util.Objects::nonNull).distinct().count();
        int searchDocs = 0;
        for (int i = 0; i < small.size(); i++) {
            searchDocs += small.kind(i).equals("search") ? 1 : 0;
        }
        check("RAG 상한: 글 수를 지키고 전체 수를 기억", small.size() == idx.size() - 1 && small.totalDocs() == idx.size());
        check("RAG 상한: 적은 종류(검색어)는 다 남기고 많은 종류(방문)에서 뺌", searchDocs == searches);
        SemanticIndex again = new SemanticIndex(a.records);
        again.build(t -> { throw new java.io.IOException("다시 계산하면 안 됨"); }, cache, "fake", m -> { });
        check("캐시가 있으면 다시 임베딩하지 않음", again.ready());
        check("다른 모델의 캐시는 쓰지 않음", SemanticIndex.load(cache, "other").isEmpty());
        cache.delete();

        a.semantic = idx;
        check("도구 목록: 색인이 붙으면 semantic_search", a.toolDefinitions().toString().contains("semantic_search"));
        String out = a.runTool("semantic_search", "{\"query\":\"ccleaner\"}");
        check("semantic_search 결과에 건수 · 출처 안내", out.contains("ccleaner 사용법") && out.contains("전부가 아닙니다"));
        check("주제 질문 → 의미 검색 선조회", a.prefetch("파일 지우는 프로그램 썼어?").stream()
                .anyMatch(c -> c[0].equals("semantic_search")));
        check("요약 질문 → 의미 검색 안 함", a.prefetch("전체 활동을 요약해줘").isEmpty());
        check("앞 대화를 가리키면 RAG 선조회 안 함", !hasCall(a.prefetch("아까 그거 정확한 시각 다시 확인해줘"), "semantic_search", "")
                && hasCall(a.prefetch("파일 지우는 프로그램 썼어?"), "semantic_search", ""));
        check("'PC 정리 프로그램' 은 주제 질문", a.prefetch("PC 정리 프로그램 받은 적 있어?").stream()
                .anyMatch(c -> c[0].equals("semantic_search")));
        check("'검색어를 정리해줘' 는 의미 검색 대신 검색어 모아 보기",
                hasCall(a.prefetch("검색어를 정리해줘"), "search_terms", "")
                && !hasCall(a.prefetch("검색어를 정리해줘"), "semantic_search", ""));
        a.semantic = null;
    }

    /** 브라우저 밖 아티팩트: 개요 · 종류 찾기 · 검색 · 타임라인 · 룰 · 선조회 · 의미 검색. */
    private static void others() throws Exception {
        check("기타 아티팩트가 없으면 새 도구도 없음", !new BrowsingAnalysis(sample(), KST).toolDefinitions().toString()
                .contains("search_artifacts"));

        BrowsingAnalysis a = new BrowsingAnalysis(sample(), otherSample(), KST);
        check("인벤토리에 기타 종류", a.inventory().contains("기타 3종 5건"));
        String sys = a.systemPrompt(null);
        check("지시문에 종류별 개요", sys.contains("[기타 아티팩트]") && sys.contains("(prog_run) 3건")
                && !sys.contains("{others}"));
        check("직접 만든 지시문에도 개요가 붙음", a.systemPrompt("나만의 지시문 {digest}").contains("device_attached"));
        check("도구 목록에 search_artifacts · timeline", a.toolDefinitions().toString().contains("search_artifacts")
                && a.toolDefinitions().toString().contains("name=timeline"));

        String usb = a.runTool("search_artifacts", "{\"type\":\"device_attached\"}");
        check("search_artifacts 종류로 찾기(USB)", usb.contains("일치 1건") && usb.contains("SanDisk"));
        String run = a.runTool("search_artifacts", "{\"type\":\"Run Programs\",\"keyword\":\"ccleaner\"}");
        check("표시 이름 + 키워드", run.contains("일치 2건") && run.contains("CCLEANER64.EXE"));
        check("모르는 종류면 있는 종류를 알려 줌",
                a.runTool("search_artifacts", "{\"type\":\"zzz\"}").contains("prog_run"));

        String lnk = "X:\\" + new String(new char[]{0xFFC0, 0xFFE5, 0xFFC8, 0xFFEF, ' ', 0xFFC6, 0xFFC4, 0xFFC3, 0xFFE2,
            0xFFBC, 0xFFD2}) + ".PNG";
        check("깨진 ANSI 파일 이름 복원", "X:\\장흥 파출소.PNG".equals(CaseRecord.repairAnsi(lnk)));
        check("정상 이름은 그대로", "사진 편집.png".equals(CaseRecord.repairAnsi("사진 편집.png"))
                && "C:\\a.exe".equals(CaseRecord.repairAnsi("C:\\a.exe")));
        check("종류 이름을 Autopsy 이름으로", "Run Programs".equals(a.artifactLabel("prog_run"))
                && "Web History".equals(a.artifactLabel("history")) && "전체".equals(a.artifactLabel("any"))
                && "zzz".equals(a.artifactLabel("zzz")));
        String none = a.runTool("search_artifacts", "{\"type\":\"prog_run\",\"keyword\":\"사진 편집\"}");
        check("0건 조건도 Autopsy 이름", none.contains("종류 Run Programs, 키워드 사진 편집") && !none.contains("type="));
        check("결과 줄도 Autopsy 이름", a.runTool("search_records", "{\"artifact\":\"history\",\"limit\":1}")
                .contains("[Web History]"));
        check("Web History 로도 조회", a.runTool("search_records", "{\"artifact\":\"Web Downloads\"}").contains("일치 2건"));

        String tl = a.runTool("timeline", "{\"time_from\":\"2024-03-11 23:00\",\"time_to\":\"2024-03-11 23:59\"}");
        check("timeline 이 웹과 실행 기록을 함께 시각순으로",
                tl.contains("ccsetup624.exe") && tl.contains("CCLEANER64.EXE")
                && tl.indexOf("ccsetup624.exe") < tl.indexOf("CCLEANER64.EXE"));
        check("timeline 은 쿠키를 뺌", !a.runTool("timeline",
                "{\"time_from\":\"2024-03-11 22:24\",\"time_to\":\"2024-03-11 22:26\"}").contains("sid"));
        check("timeline 에 시간 없으면 오류", a.runTool("timeline", "{}").startsWith("Error"));
        check("SYS-001 안티포렌식 도구 실행", a.report().contains("SYS-001") && a.report().contains("CCLEANER64"));

        check("USB 질문 → USB 종류 선조회", hasCall(a.prefetch("USB 꽂은 적 있어?"), "search_artifacts", "device_attached"));
        check("'CCleaner 실행' → 실행 기록 + 키워드", hasCall(a.prefetch("CCleaner 실행한 적 있어?"), "search_artifacts", "ccleaner"));
        List<String[]> latest = a.prefetch("CCleaner 실행 기록 최신순으로 5개 보여줘");
        check("'최신순' → 최신부터 조회", hasCall(latest, "search_artifacts", "\"order\":\"desc\""));
        List<String[]> named = a.prefetch("news.naver.com 에서 뭐 했어?");
        check("도메인을 적으면 같은 사이트의 다른 호스트는 따로 조회 안 함", named.stream()
                .filter(c -> c[0].equals("host_activity")).count() == 1 && hasCall(named, "host_activity", "news.naver.com"));
        check("'최근 문서' 의 '최근' 만으로는 최신순 아님",
                !hasCall(a.prefetch("최근 문서랑 CCleaner 실행 기록 보여줘"), "search_artifacts", "desc"));
        check("날짜가 있으면 그 종류도 그날만", hasCall(a.prefetch("3월 11일에 실행한 프로그램"), "search_artifacts",
                "2024-03-11 00:00"));
        check("기타 아티팩트가 있으면 날짜 질문은 timeline",
                hasCall(a.prefetch("3월 11일 밤에 뭐 했어?"), "timeline", "2024-03-11 18:00"));

        // 근거 아티팩트: 도구가 보여 준 행 중 답변에 시각 + 값이 함께 나온 것
        List<Evidence.Item> ev = a.evidence("2024-03-11 21:00 에 SanDisk Cruzer 가 연결되었고, 23:45 에 CCLEANER64.EXE 를 실행했습니다.");
        check("근거: USB · 실행 기록 ID", ev.stream().anyMatch(e -> e.artifactId == 104)
                && ev.stream().anyMatch(e -> e.artifactId == 101));
        check("근거: 언급 안 한 실행(23:50)은 빠짐", ev.stream().noneMatch(e -> e.artifactId == 102));
        check("근거: 시각만 같고 값이 다르면 빠짐", a.evidence("23:45 에 메모장을 열었습니다").isEmpty());
        a.runTool("search_records", "{\"host\":\"naver.com\"}");
        List<Evidence.Item> nav = a.evidence("3월 5일 09:30 에 NAVER 에 접속했습니다.");
        check("근거: 날짜가 나오면 그 날 행만(매일 09:30 naver 중 1건)", nav.size() == 1);
        check("근거: 웹 기록도 ID 가 붙음", !nav.isEmpty() && nav.get(0).label.equals("Web History"));
        a.resetEvidence();
        check("새 대화면 근거 후보를 비움", a.evidence("3월 5일 09:30 에 NAVER").isEmpty());

        // 시각 없이도: 검색어 · 파일 이름처럼 그 행만의 값이면 근거(host_activity 처럼 시각을 안 주는 도구 결과)
        a.runTool("host_activity", "{\"host\":\"google.com\"}");
        List<Evidence.Item> terms = a.evidence("'ccleaner 사용법' 과 'mega 업로드 방법' 을 검색한 기록이 있습니다.");
        check("근거: 시각 없이 검색어로", terms.stream().filter(e -> e.label.equals("Web Search")).count() == 2);
        check("근거: 도메인만으로는 근거 아님", a.evidence("google.com 을 가장 많이 썼습니다.").isEmpty());
        check("근거: 조회 수 기록", a.shownCount() > 0);
        a.resetEvidence();

        BrowsingAnalysis onlyOther = new BrowsingAnalysis(new ArrayList<>(), otherSample(), KST);
        check("웹 기록 없이 기타 아티팩트만 있어도 동작", onlyOther.systemPrompt(null).contains("(prog_run)")
                && onlyOther.runTool("search_artifacts", "{}").contains("일치 5건"));

        SemanticIndex idx = new SemanticIndex(a.records, a.others.records);
        idx.build(SelfTest::fakeEmbed, null, "fake", m -> { });
        a.semantic = idx;
        String sem = a.runTool("semantic_search", "{\"query\":\"sandisk usb\",\"artifact\":\"other\"}");
        check("의미 검색이 기타 아티팩트도 찾음", sem.contains("SanDisk") && sem.contains("[USB Device Attached]") && !sem.contains("device_attached"));
        check("의미 검색 종류 목록에 other", a.toolDefinitions().toString().contains("other"));
        a.semantic = null;
    }

    /** 방문 순위: 도메인(naver.com) 단위와 사이트·페이지(URL) 단위, 질문 어휘로 고르기, 근거. */
    private static void ranking() {
        check("도메인: 하위 도메인은 등록 도메인으로", WebRecord.domainOf("news.naver.com").equals("naver.com")
                && WebRecord.domainOf("www.naver.com").equals("naver.com"));
        check("도메인: co.kr · github.io 는 한 단계 더", WebRecord.domainOf("shop.example.co.kr").equals("example.co.kr")
                && WebRecord.domainOf("kim.github.io").equals("kim.github.io")
                && WebRecord.domainOf("10.0.0.1").equals("10.0.0.1"));
        check("페이지 키: #조각만 뗌", WebRecord.pageOf("https://a.com/x?id=1#top").equals("https://a.com/x?id=1"));

        check("'사이트' → URL 단위", "page".equals(BrowsingAnalysis.rankRequest("가장 많이 방문한 사이트는?").get("unit")));
        check("'도메인' → 도메인 단위", "domain".equals(BrowsingAnalysis.rankRequest("제일 많이 접속한 도메인 알려줘").get("unit")));
        check("'페이지' · '링크' → URL 단위", "page".equals(BrowsingAnalysis.rankRequest("자주 들어간 페이지 링크").get("unit")));
        check("단위 말이 없으면 둘 다", "both".equals(BrowsingAnalysis.rankRequest("어디 제일 많이 들어갔어?").get("unit")));
        check("둘 다 말하면 둘 다", "both".equals(BrowsingAnalysis.rankRequest("가장 많이 방문한 사이트와 도메인").get("unit")));
        check("'상위 5개' → 5개", Long.valueOf(5).equals(((Number) BrowsingAnalysis.rankRequest("상위 5개 도메인").get("limit")).longValue()));
        check("기본은 10개(한 곳만이 아님)", ((Number) BrowsingAnalysis.rankRequest("가장 많이 방문한 사이트는?").get("limit")).intValue() == 10);
        check("검색어 · 시간대 순위는 방문 순위 아님", BrowsingAnalysis.rankRequest("가장 많이 검색한 검색어는?") == null
                && BrowsingAnalysis.rankRequest("가장 많이 방문한 시간대는?") == null
                && BrowsingAnalysis.rankRequest("메가에서 뭐 받았어?") == null);

        List<WebRecord> r = new ArrayList<>();
        long id = 500;
        for (int i = 0; i < 4; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 1 + i, 9, 0), "https://www.naver.com/", "NAVER", id++));
        }
        for (int i = 0; i < 3; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 1 + i, 10, 0), "https://news.naver.com/article/1", "뉴스 기사", id++));
        }
        for (int i = 0; i < 2; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 1 + i, 11, 0), "https://blog.naver.com/kim/123", "김의 블로그", id++));
        }
        for (int i = 0; i < 6; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 1 + i, 12, 0),
                    "https://shop.example.co.kr/item?id=1" + (i % 2 == 0 ? "" : "#review"), "상품 1", id++));
        }
        r.add(rec(WebRecord.Kind.HISTORY, at(3, 8, 12, 0), "https://shop.example.co.kr/item?id=12", "상품 12", id++));
        for (int i = 0; i < 5; i++) {
            r.add(rec(WebRecord.Kind.HISTORY, at(3, 11, 13, i), "https://cafe.daum.net/x", "다음 카페", id++));
        }
        r.add(rec(WebRecord.Kind.COOKIE, at(3, 1, 9, 0), "https://ads.example.org/", "id", id++));
        BrowsingAnalysis a = new BrowsingAnalysis(r, KST);

        String sys = a.systemPrompt(null);
        check("집계에 도메인 · URL 두 순위", sys.contains("[상위 도메인") && sys.contains("naver.com  9회")
                && sys.contains("[상위 사이트·페이지") && sys.contains("https://shop.example.co.kr/item?id=1  6회"));

        check("'사이트' 질문 → top_visited(page) 선조회",
                hasCall(a.prefetch("가장 많이 방문한 사이트는?"), "top_visited", "\"page\""));
        List<String[]> nav = a.prefetch("네이버에서 가장 많이 본 페이지는?");
        check("사이트 이름이 있으면 순위를 그 사이트로 좁히고 host_activity 는 안 부름",
                hasCall(nav, "top_visited", "naver.com") && !hasCall(nav, "host_activity", ""));
        List<String[]> day = a.prefetch("3월 11일에 가장 많이 방문한 도메인은?");
        check("날짜가 있으면 그날 순위(타임라인 대신)",
                hasCall(day, "top_visited", "2024-03-11 00:00") && hasCall(day, "top_visited", "\"domain\"")
                && !hasCall(day, "search_records", ""));

        String dom = a.runTool("top_visited", "{\"unit\":\"domain\"}");
        check("도메인 순위: 하위 도메인 합산 · 여러 개 · 많은 순",
                dom.contains("1. naver.com  9회") && dom.contains("2. example.co.kr  7회") && dom.contains("3. daum.net  5회")
                && dom.contains("news.naver.com 3") && !dom.contains("[사이트·페이지"));
        String page = a.runTool("top_visited", "{\"unit\":\"page\",\"limit\":3}");
        check("URL 순위: 링크 단위 · #조각 합침 · 제목 · 시각",
                page.contains("1. https://shop.example.co.kr/item?id=1  6회 | 상품 1 | 처음 2024-03-01 12:00")
                && page.contains("2. https://cafe.daum.net/x  5회") && page.contains("3. https://www.naver.com/  4회")
                && !page.contains("item?id=12") && !page.contains("[도메인"));
        String both = a.runTool("top_visited", "{}");
        check("단위 없으면 두 순위 모두", both.contains("[도메인") && both.contains("[사이트·페이지"));
        check("host 로 좁히기", a.runTool("top_visited", "{\"unit\":\"page\",\"host\":\"naver.com\"}").contains("고유 URL 3개"));
        check("기간으로 좁히기", a.runTool("top_visited",
                "{\"unit\":\"domain\",\"time_from\":\"2024-03-11\",\"time_to\":\"2024-03-11\"}").contains("고유 도메인 1개"));

        // 근거: 순위 항목 이름만 나와도 그 항목의 마지막 방문 행
        List<Evidence.Item> ev = a.evidence("1. naver.com 9회\n2. example.co.kr 7회");
        check("근거: 순위의 도메인 → 마지막 방문 행", ev.size() == 2 && ev.stream().allMatch(e -> e.label.equals("Web History")));
        check("근거: 다른 하위 도메인 언급은 그 도메인이 아님(news.naver.com ≠ naver.com 순위)",
                a.evidence("news.naver.com 을 봤습니다").isEmpty());
        List<Evidence.Item> pe = a.evidence("가장 많이 방문한 사이트는 https://shop.example.co.kr/item?id=1 (6회) 입니다.");
        check("근거: 순위의 URL → 그 페이지 행", pe.size() == 1 && pe.get(0).text.contains("상품 1"));
        check("근거: 더 긴 다른 URL 은 아님", a.evidence("https://shop.example.co.kr/item?id=13 를 봤습니다").isEmpty());
        check("근거: 모델이 루트 URL 을 도메인처럼 적어도", !a.evidence("www.naver.com 4회").isEmpty());
        a.resetEvidence();
        check("새 대화면 순위 근거도 비움", a.evidence("naver.com 9회").isEmpty());

        // 근거 수 = 답에 나온 순위 항목 수(처음 · 마지막 방문 두 행이 아니라 마지막 한 행), 순위 차례로
        a.runTool("top_visited", "{\"unit\":\"page\",\"limit\":3}");
        String listed = "1. https://shop.example.co.kr/item?id=1 6회 (처음 2024-03-01 12:00 · 마지막 2024-03-06 12:00)\n"
                + "2. https://cafe.daum.net/x 5회 (처음 2024-03-11 13:00 · 마지막 2024-03-11 13:04)\n"
                + "3. https://www.naver.com/ 4회 (처음 2024-03-01 09:00 · 마지막 2024-03-04 09:00)";
        List<Evidence.Item> three = a.evidence(listed);
        check("근거: 순위 3개 → 근거 3개(처음 방문 행은 안 붙음)", three.size() == 3);
        check("근거: 순위 차례로", three.size() == 3 && three.get(0).text.contains("상품 1")
                && three.get(1).text.contains("다음 카페") && three.get(2).text.contains("NAVER"));

        // 순위를 조회했는데 답에 순위 항목이 하나도 없으면 코드 집계를 붙인다
        check("순위가 빠진 답 → 덧붙일 순위", a.missingRanking(
                "'어디 제일 많이 들어갔어?'라는 질문은 'both' 기준으로 답변하면 됩니다.") != null);
        check("1위만 말한 답 → 덧붙일 순위", a.missingRanking("가장 많이 방문한 사이트는 https://shop.example.co.kr/item?id=1 입니다.") != null);
        check("순위를 다 옮긴 답은 그대로", a.missingRanking(listed) == null);
        a.startTurn();
        check("순위를 조회하지 않은 질문은 그대로", a.missingRanking("안녕하세요") == null);
        a.runTool("top_visited", "{\"unit\":\"both\",\"limit\":3}");
        String part = a.missingRanking("도메인은 naver.com 이 1위입니다.\n" + listed);
        check("다 옮긴 묶음(URL)은 빼고 빠진 묶음(도메인)만 덧붙임", part != null
                && part.contains("[도메인 단위") && !part.contains("[사이트·페이지"));
        a.startTurn();
    }

    /** "검색어를 정리해줘" 처럼 종류 전체를 묻는 질문: 선조회로 개별 행을 보여 근거 아티팩트가 붙게 한다. */
    private static void kinds() {
        BrowsingAnalysis a = new BrowsingAnalysis(sample(), KST);
        check("다운로드 목록 → 다운로드 행 선조회", hasCall(a.prefetch("다운로드 받은 파일 목록 보여줘"), "search_records", "\"download\""));
        check("북마크 정리 → 북마크 행 선조회", hasCall(a.prefetch("북마크 정리해줘"), "search_records", "\"bookmark\""));
        check("예/아니오 질문은 종류 전체를 안 가져옴", !hasCall(a.prefetch("다운로드한 적 있어?"), "search_records", "download"));
        check("가장 많이 검색한 검색어 → 검색어 모아 보기", hasCall(a.prefetch("가장 많이 검색한 검색어는?"), "search_terms", ""));
        List<String[]> day = a.prefetch("3월 11일 검색어 정리해줘");
        check("날짜가 있으면 그날 검색어만(날짜 조회 대신)",
                hasCall(day, "search_terms", "2024-03-11 00:00") && !hasCall(day, "search_records", ""));

        String terms = a.runTool("search_terms", "{}");
        check("search_terms: 고유 검색어 · 횟수 · 시각", terms.contains("고유 검색어 2개")
                && terms.contains("\"mega 업로드 방법\"  1회 | 2024-03-11 22:10 | google.com"));
        check("search_terms: 키워드로 좁히기", a.runTool("search_terms", "{\"keyword\":\"ccleaner\"}").contains("고유 검색어 1개"));
        List<Evidence.Item> ev = a.evidence("주요 검색어는 'ccleaner 사용법' 과 'mega 업로드 방법' 입니다.");
        check("근거: 답에 나온 검색어마다 한 행, 검색어 순위 차례로", ev.size() == 2
                && ev.get(0).label.equals("Web Search") && ev.get(0).text.contains("ccleaner 사용법"));
        a.resetEvidence();
    }

    /** 여러 아티팩트를 엮는 룰: USB 연결 + 다른 드라이브 열람, 받아서 실행, 정리 도구 + 웹 기록 공백. */
    private static void crossRules() {
        List<WebRecord> w = new ArrayList<>();
        long id = 900;
        for (int d = 1; d <= 10; d++) {
            w.add(rec(WebRecord.Kind.HISTORY, at(3, d, 9, 0), "https://www.naver.com/", "NAVER", id++));
        }
        for (int d = 13; d <= 15; d++) {
            w.add(rec(WebRecord.Kind.HISTORY, at(3, d, 9, 0), "https://www.naver.com/", "NAVER", id++));
        }
        w.add(rec(WebRecord.Kind.DOWNLOAD, at(3, 11, 22, 20), "https://download.bleachbit.org/BleachBit-4.6.0-setup.exe",
                "C:\\Users\\kim\\Downloads\\BleachBit-4.6.0-setup.exe", id++));
        w.add(rec(WebRecord.Kind.DOWNLOAD, at(3, 10, 10, 0), "https://example.com/report.pdf",
                "C:\\Users\\kim\\Downloads\\report.pdf", id++));
        List<CaseRecord> o = new ArrayList<>();
        o.add(other("TSK_DEVICE_ATTACHED", "USB Device Attached", at(3, 11, 21, 0), "Device Make", "SanDisk Cruzer",
                "C:/Windows/System32/config/SYSTEM", 950));
        o.add(other("TSK_RECENT_OBJECT", "Recent Documents", at(3, 11, 21, 10), "Path", "E:\\기밀\\설계.docx",
                "C:/Users/kim/NTUSER.DAT", 951));
        o.add(other("TSK_RECENT_OBJECT", "Recent Documents", at(3, 11, 21, 20), "Path", "C:\\Users\\kim\\메모.txt",
                "C:/Users/kim/NTUSER.DAT", 952));
        o.add(other("TSK_RECENT_OBJECT", "Recent Documents", at(3, 12, 15, 0), "Path", "E:\\나중.docx",
                "C:/Users/kim/NTUSER.DAT", 953));
        o.add(other("TSK_PROG_RUN", "Run Programs", at(3, 11, 22, 31), "Program Name", "BLEACHBIT-4.6.0-SETUP.EXE",
                "C:/Windows/Prefetch/BLEACHBIT-4.6.0-SETUP.EXE-11.pf", 954));
        o.add(other("TSK_PROG_RUN", "Run Programs", at(3, 11, 23, 0), "Program Name", "BLEACHBIT.EXE",
                "C:/Windows/Prefetch/BLEACHBIT.EXE-22.pf", 955));
        BrowsingAnalysis a = new BrowsingAnalysis(w, o, KST);
        String rep = a.report();
        check("SYS-002 USB 연결 후 다른 드라이브 열람", rep.contains("SYS-002") && rep.contains("E:\\기밀\\설계.docx")
                && !rep.contains("메모.txt") && !rep.contains("나중.docx"));
        check("SYS-003 받은 실행 파일을 실행(정리 도구면 중)", rep.contains("SYS-003")
                && rep.contains("BleachBit-4.6.0-setup.exe") && rep.contains("11분 뒤") && rep.contains("← 정리 도구"));
        check("SYS-004 정리 도구 실행이 웹 기록 공백 안", rep.contains("SYS-004") && rep.contains("BLEACHBIT.EXE 실행 — 웹 기록 공백"));
        a.runTool("get_findings", "{}");
        check("룰 근거 행이 근거 아티팩트로 이어짐", a.evidence("21:10 에 E:\\기밀\\설계.docx 를 열었습니다").stream()
                .anyMatch(e -> e.artifactId == 951));

        // 정리 도구를 돌리기 전의 웹 기록이 아예 없으면(다른 아티팩트는 그 전부터) '상'
        List<WebRecord> late = new ArrayList<>();
        late.add(rec(WebRecord.Kind.HISTORY, at(3, 12, 9, 0), "https://www.naver.com/", "NAVER", 990));
        List<CaseRecord> o2 = new ArrayList<>();
        o2.add(other("TSK_PROG_RUN", "Run Programs", at(3, 1, 9, 0), "Program Name", "NOTEPAD.EXE", "x.pf", 991));
        o2.add(other("TSK_PROG_RUN", "Run Programs", at(3, 11, 23, 0), "Program Name", "CCLEANER64.EXE", "y.pf", 992));
        String rep2 = new BrowsingAnalysis(late, o2, KST).report();
        check("SYS-004 실행 전 웹 기록이 없으면 '상' 으로 맨 앞", rep2.contains("[상] 정리 도구 실행과 웹 기록 공백")
                && rep2.contains("그 전의 웹 기록이 하나도 없음") && rep2.indexOf("SYS-004") < rep2.indexOf("SYS-001"));
        check("엮을 것이 없으면 룰 없음", !new BrowsingAnalysis(sample(), KST).report().contains("SYS-00"));
    }

    private static List<CaseRecord> otherSample() {
        List<CaseRecord> r = new ArrayList<>();
        r.add(other("TSK_PROG_RUN", "Run Programs", at(3, 11, 23, 45), "Program Name", "CCLEANER64.EXE",
                "C:/Windows/Prefetch/CCLEANER64.EXE-1A2B.pf", 101));
        r.add(other("TSK_PROG_RUN", "Run Programs", at(3, 11, 23, 50), "Program Name", "CCLEANER64.EXE",
                "C:/Windows/Prefetch/CCLEANER64.EXE-1A2B.pf", 102));
        r.add(other("TSK_PROG_RUN", "Run Programs", at(3, 5, 10, 0), "Program Name", "NOTEPAD.EXE",
                "C:/Windows/Prefetch/NOTEPAD.EXE-9F.pf", 103));
        r.add(other("TSK_DEVICE_ATTACHED", "USB Device Attached", at(3, 11, 21, 0), "Device Make", "SanDisk Cruzer",
                "C:/Windows/System32/config/SYSTEM", 104));
        r.add(other("TSK_INSTALLED_PROG", "Installed Programs", at(3, 11, 23, 44), "Program Name", "CCleaner 6.24",
                "C:/Windows/System32/config/SOFTWARE", 105));
        return r;
    }

    private static void basicInfo() {
        List<CaseRecord> o = new ArrayList<>();
        Map<String, String> os = new java.util.LinkedHashMap<>();
        os.put("Program Name", "Windows 10 Pro");
        os.put("Name", "KIM-PC");
        os.put("Owner", "kim");
        os.put("Temporary Files Directory", "C:\\Users\\kim\\AppData\\Local\\Temp");
        o.add(new CaseRecord("TSK_OS_INFO", "Operating System Information", at(1, 5, 10, 0), "Date/Time", os,
                new java.util.LinkedHashMap<>(), "SOFTWARE", 501));
        o.add(new CaseRecord("TSK_OS_INFO", "Operating System Information", at(1, 5, 10, 0), "Date/Time",
                new java.util.LinkedHashMap<>(os), new java.util.LinkedHashMap<>(), "SOFTWARE", 502));
        o.add(account("Administrator", "Interactive", "Disabled", 0, at(1, 5, 10, 0)));
        o.add(account("kim", "Interactive", "Active", at(3, 15, 9, 0), at(1, 5, 10, 5)));
        o.add(account("SYSTEM", "Service", "Active", 0, 0));
        Map<String, String> sv = new java.util.LinkedHashMap<>();
        sv.put("URL", "https://accounts.google.com");
        sv.put("Username", "kim.example@gmail.com");
        o.add(new CaseRecord("TSK_SERVICE_ACCOUNT", "Web Accounts", at(2, 1, 9, 0), "Date/Time", sv,
                new java.util.LinkedHashMap<>(), "Login Data", 503));
        BrowsingAnalysis a = new BrowsingAnalysis(sample(), o, KST);
        String sys = a.systemPrompt(null);
        int b = sys.indexOf("[시스템 · 계정]");
        check("지시문에 시스템 · 계정 블록(개요 앞)", b >= 0 && b < sys.indexOf("[기타 아티팩트]"));
        String block = sys.substring(b, sys.indexOf("[기타 아티팩트]"));
        check("OS 정보: 제품 · 컴퓨터 이름 · 설치 시각, 긴 경로는 빼고 중복은 한 번",
                block.contains("Windows 10 Pro") && block.contains("KIM-PC") && block.contains("2024-01-05 10:00")
                && !block.contains("AppData") && block.indexOf("OS 정보") == block.lastIndexOf("OS 정보"));
        int kim = block.indexOf("· kim");
        int admin = block.indexOf("Administrator");
        int system = block.indexOf("SYSTEM");
        check("OS 계정: 사용자 계정 먼저 · 최근 로그인 순, 서비스 계정은 뒤", block.contains("OS 계정 3개(사용자 계정 2개)")
                && kim >= 0 && kim < admin && admin < system);
        check("OS 계정 줄: RID · 마지막 로그인 · 생성 · 비활성 표시", block.contains("RID 1001")
                && block.contains("마지막 로그인 2024-03-15 09:00") && block.contains("생성 2024-01-05 10:05")
                && block.contains("Disabled"));
        check("웹 · 서비스 계정", block.contains("웹 · 서비스 계정 1개") && block.contains("kim.example@gmail.com"));
        check("PC 주인 질문 → OS 계정 선조회", hasCall(a.prefetch("이 pc 누구 거야?"), "search_artifacts", "os_account"));
        check("윈도우 설치일 질문 → OS 정보 선조회", hasCall(a.prefetch("윈도우 설치 날짜가 언제야?"), "search_artifacts",
                "os_info"));
        check("OS 계정도 근거로 잡힘(-객체 ID)",
                Evidence.match("kim 계정 마지막 로그인은 2024-03-15 09:00", new ArrayList<>(o),
                        t -> java.time.Instant.ofEpochSecond(t).atZone(KST).toLocalDateTime().toString().replace('T', ' '))
                        .stream().anyMatch(i -> i.artifactId == -1001));
        check("관련 종류가 없으면 블록 없음", !new BrowsingAnalysis(sample(), otherSample(), KST).systemPrompt(null)
                .contains("[시스템 · 계정]"));
    }

    private static CaseRecord account(String login, String type, String status, long lastLogin, long created) {
        Map<String, String> f = new java.util.LinkedHashMap<>();
        f.put("Login Name", login);
        f.put("Address", "S-1-5-21-111-222-333-" + (login.equals("kim") ? 1001 : 500));
        f.put("Type", type);
        f.put("Status", status);
        Map<String, Long> t = new java.util.LinkedHashMap<>();
        long time = lastLogin > 0 ? lastLogin : created;
        String name = lastLogin > 0 ? "Last Login" : created > 0 ? "Date Created" : "";
        if (lastLogin > 0 && created > 0) {
            t.put("Date Created", created);
        }
        return new CaseRecord("TSK_OS_ACCOUNT", "OS Accounts", time, name, f, t, "",
                login.equals("kim") ? -1001 : -1000 - login.length());
    }

    private static void webNoise() {
        WebRecord.Kind H = WebRecord.Kind.HISTORY;
        WebRecord.Kind C = WebRecord.Kind.CACHE;
        check("백그라운드 기록: 광고 도메인 방문 → 광고·추적", WebNoise.classify(rec(H, at(3, 1, 9, 0),
                "https://ad.doubleclick.net/x", "", 1)) == WebNoise.Category.AD);
        check("백그라운드 기록: 포털 하위의 로그 호스트만 광고, 포털 자체는 남김",
                WebNoise.classify(rec(H, at(3, 1, 9, 0), "https://lcs.naver.com/m", "", 1)) == WebNoise.Category.AD
                && WebNoise.classify(rec(H, at(3, 1, 9, 0), "https://news.naver.com/a", "", 1)) == null);
        check("백그라운드 기록: CDN 은 캐시에서만(방문 기록 · 쿠키는 남김)",
                WebNoise.classify(rec(C, at(3, 1, 9, 0), "https://www.gstatic.com/a.js", "", 1)) == WebNoise.Category.CDN
                && WebNoise.classify(rec(H, at(3, 1, 9, 0), "https://www.gstatic.com/a", "", 1)) == null
                && WebNoise.classify(rec(WebRecord.Kind.COOKIE, at(3, 1, 9, 0), "https://gstatic.com/", "NID", 1)) == null);
        check("백그라운드 기록: 일반 사이트 캐시의 정적 파일만", WebNoise.classify(rec(C, at(3, 1, 9, 0),
                "https://example.com/logo.png?v=2", "", 1)) == WebNoise.Category.CDN
                && WebNoise.classify(rec(C, at(3, 1, 9, 0), "https://example.com/board/view", "", 1)) == null);
        check("백그라운드 기록 아님: 다운로드 · 검색어 · 받는 파일 URL · 안티포렌식 어휘",
                WebNoise.classify(rec(WebRecord.Kind.DOWNLOAD, at(3, 1, 9, 0), "https://ad.doubleclick.net/a", "", 1)) == null
                && WebNoise.classify(rec(C, at(3, 1, 9, 0), "https://x.akamaihd.net/setup.exe", "", 1)) == null
                && WebNoise.classify(rec(H, at(3, 1, 9, 0), "https://ad.doubleclick.net/ccleaner", "", 1)) == null);

        List<WebRecord> kept = new ArrayList<>();
        for (int d = 1; d <= 10; d++) {
            kept.add(rec(H, at(3, d, 9, 0), "https://example.com/" + d, "", d));
        }
        kept.add(rec(H, at(3, 5, 9, 1), "https://example.com/tool.zip", "", 99));
        List<WebRecord> dropped = new ArrayList<>();
        List<WebRecord> thin = WebNoise.thin(kept, 4, dropped::add);
        check("상한 초과: 중요한 행은 남기고 나머지는 시각순으로 고르게, 넘친 행은 넘겨 줌",
                thin.size() == 4 && dropped.size() == 7 && thin.stream().anyMatch(r -> r.artifactId == 99)
                && thin.stream().anyMatch(r -> r.artifactId == 1) && thin.stream().anyMatch(r -> r.artifactId >= 7 && r.artifactId != 99));

        HiddenWeb hw = new HiddenWeb();
        Map<Long, WebRecord> db = new java.util.HashMap<>();
        long id = 5000;
        for (int i = 0; i < 300; i++) {
            WebRecord r = rec(H, at(3, 1 + i % 10, 10, i % 60), "https://stats.g.doubleclick.net/collect?i=" + i, "", id++);
            hw.add(r, WebNoise.Category.AD);
            db.put(r.artifactId, r);
        }
        for (int i = 0; i < 3; i++) {
            WebRecord r = rec(C, at(3, 2, 11, i), "https://ad.doubleclick.net/img" + i + ".gif", "", id++);
            hw.add(r, WebNoise.Category.AD);
            db.put(r.artifactId, r);
        }
        WebRecord img = rec(C, at(3, 3, 12, 0), "https://example.com/photo.jpg", "", id++);
        hw.add(img, WebNoise.Category.CDN);
        db.put(img.artifactId, img);
        List<HiddenWeb.Group> gs = hw.forHost("doubleclick.net");
        long[] picked = HiddenWeb.pickIds(gs, 10);
        long smallPicked = java.util.Arrays.stream(picked).filter(x -> db.get(x).kind == C).count();
        check("숨긴 행: 호스트별 묶음 · 다시 읽을 ID 는 작은 묶음부터 다 챙김",
                hw.total() == 304 && gs.size() == 2 && picked.length == 10 && smallPicked == 3);

        BrowsingAnalysis a = new BrowsingAnalysis(sample(), KST);
        int[] fetched = {0};
        a.attachHidden(hw, ids -> {
            List<WebRecord> out = new ArrayList<>();
            for (long x : ids) {
                out.add(db.get(x));
            }
            fetched[0] += ids.length;
            return out;
        });
        check("보유 자료에 숨긴 웹 기록 건수", a.inventory().contains("숨긴 웹 기록 304건") && a.inventory().contains("광고·추적 303건"));
        String act = a.runTool("host_activity", "{\"host\":\"doubleclick.net\"}");
        check("host_activity: 숨긴 도메인도 전체 건수 · 다시 읽은 예시", act.contains("Web History 300건")
                && act.contains("숨겼다가 다시 읽음") && act.contains("doubleclick.net/collect") && fetched[0] > 0);
        String sr = a.runTool("search_records", "{\"host\":\"doubleclick.net\",\"artifact\":\"cache\"}");
        check("search_records host=: 숨긴 행을 다시 읽어 합침", sr.startsWith("일치 3건") && sr.contains("다시 읽어"));
        String nohost = a.runTool("search_records", "{\"keyword\":\"photo\"}");
        check("search_records host 없음: 숨긴 행은 안 찾았다고 알림", nohost.contains("host 를 지정하면"));
        check("top_visited: 순위에서 뺀 백그라운드 기록 도메인을 밝힘", a.runTool("top_visited", "{\"unit\":\"domain\"}")
                .contains("순위에서 뺀 광고·추적 · 시스템 도메인 방문: doubleclick.net 300회"));
        check("다시 읽은 행도 근거 후보", !a.evidence("2024-03-02 11:00 에 ad.doubleclick.net/img0.gif").isEmpty()
                || a.shownCount() > 0);
    }

    private static CaseRecord other(String type, String label, long time, String field, String value, String source,
            long id) {
        Map<String, String> f = new java.util.LinkedHashMap<>();
        f.put(field, value);
        return new CaseRecord(type, label, time, "Date/Time", f, new java.util.LinkedHashMap<>(), source, id);
    }

    private static float[][] fakeEmbed(List<String> texts) {
        float[][] out = new float[texts.size()][256];
        for (int i = 0; i < texts.size(); i++) {
            String t = texts.get(i).toLowerCase(java.util.Locale.ROOT);
            for (int j = 0; j + 3 <= t.length(); j++) {
                out[i][Math.floorMod(t.substring(j, j + 3).hashCode(), 256)] += 1;
            }
        }
        return out;
    }

    private static int countDocs(SemanticIndex idx, String part) {
        int n = 0;
        for (int i = 0; i < idx.size(); i++) {
            n += idx.doc(i).startsWith("방문: ") && idx.doc(i).contains(part) ? 1 : 0;
        }
        return n;
    }

    private static int firstDoc(SemanticIndex idx, String part) {
        for (int i = 0; i < idx.size(); i++) {
            if (idx.doc(i).startsWith("방문: ") && idx.doc(i).contains(part)) {
                return i;
            }
        }
        return -1;
    }

    private static boolean alternates() {
        List<Map<String, Object>> msgs = new ArrayList<>();
        msgs.add(MiniJson.obj("role", "system", "content", "s"));
        msgs.add(MiniJson.obj("role", "user", "content", "q"));
        msgs.add(MiniJson.obj("role", "assistant", "content", null, "tool_calls", MiniJson.arr(
                MiniJson.obj("id", "c1", "type", "function",
                        "function", MiniJson.obj("name", "get_findings", "arguments", "{}")))));
        msgs.add(MiniJson.obj("role", "tool", "tool_call_id", "c1", "content", "결과"));
        msgs.add(MiniJson.obj("role", "assistant", "content", "답"));
        List<Map<String, Object>> plain = ChatAgent.plainMessages(msgs);
        String prev = "";
        for (Map<String, Object> m : plain) {
            String role = String.valueOf(m.get("role"));
            if (role.equals(prev) || "tool".equals(role)) {
                return false;
            }
            prev = role;
        }
        return String.valueOf(plain.get(1).get("content")).contains("결과");
    }

    private static void check(String name, boolean ok) {
        System.out.println((ok ? "  ok   " : "  FAIL ") + name);
        if (ok) {
            passed++;
        } else {
            failed++;
        }
    }
}
