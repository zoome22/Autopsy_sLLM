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
        check("인벤토리", a.inventory().contains("history") && a.inventory().contains("download 2건"));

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

        // 대화 보조
        String para = "같은 문단이 계속 반복됩니다. 이 문장은 반복 감지 시험용으로 충분히 길어야 합니다. ".repeat(12);
        check("반복 감지", ChatAgent.repetitionCut(para) > 0);
        check("반복 아님", ChatAgent.repetitionCut("짧은 답") < 0);
        check("도구 미지원 모델용 기록은 user/assistant 가 번갈아 나옴", alternates());

        // 엔진 자동 받기: nvidia-smi 출력에서 CUDA 버전 읽기
        check("nvidia-smi CUDA 13.0 → 13", EngineInstaller.cudaMajor("| NVIDIA-SMI 580.88  Driver Version: 580.88  CUDA Version: 13.0 |") == 13);
        check("새 드라이버 CUDA UMD 13.3 → 13", EngineInstaller.cudaMajor("| NVIDIA-SMI 610.88  KMD Version: 610.88  CUDA UMD Version: 13.3 |") == 13);
        check("nvidia-smi 없음 → 0", EngineInstaller.cudaMajor("'nvidia-smi' is not recognized") == 0);

        // JSON
        Object back = MiniJson.parse(MiniJson.stringify(MiniJson.obj("a", "한글 \"따옴표\"\n", "n", 3, "b", true)));
        check("MiniJson 왕복", back instanceof Map && "한글 \"따옴표\"\n".equals(((Map<?, ?>) back).get("a")));

        if (args.length > 0 && !args[0].isEmpty()) {
            live(a, args[0]);
        }
        System.out.println();
        System.out.println(failed == 0 ? "모두 통과 (" + passed + ")" : "실패 " + failed + " / " + (passed + failed));
        System.exit(failed == 0 ? 0 : 1);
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
