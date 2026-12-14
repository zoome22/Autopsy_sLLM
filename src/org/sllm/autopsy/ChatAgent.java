package org.sllm.autopsy;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 대화 기록을 들고 도구 호출 왕복을 도는 에이전트. 한 번에 한 질문만 처리하며
 * 호출 스레드에서 동기로 돈다(UI 는 백그라운드 스레드에서 부른다).
 */
final class ChatAgent {

    interface Listener {
        void onReasoning(String text);

        void onToken(String text);

        void onTool(String name, Object args);

        void onToolResult(String name, String summary);

        /** 사용자에게 알릴 일(예: 이 모델은 도구 호출을 못 해 선조회만 씀). */
        default void onNotice(String text) {
        }
    }

    enum Outcome { DONE, CANCELLED }

    private static final int MAX_TOOL_ROUNDS = 8;
    private static final int MAX_TOKENS = 4096;
    private static final int LOOP_NEEDLE = 160;

    private final LlmClient client;
    private final BrowsingAnalysis data;
    private volatile String model;
    private final String system;
    private final long historyBudgetChars;
    private final double temperature;
    private final List<Map<String, Object>> messages = new ArrayList<>();
    /** 도구 호출을 거절한 모델. 이 모델에는 도구 없이, 조회 결과를 글로 붙여 보낸다. */
    private final java.util.Set<String> noToolModels = new java.util.HashSet<>();

    /**
     * @param contextTokens 서버 컨텍스트 크기. 대화 기록 예산을 정한다.
     */
    ChatAgent(LlmClient client, BrowsingAnalysis data, String model, String system,
            int contextTokens, double temperature) {
        this.client = client;
        this.data = data;
        this.model = model;
        this.system = system;
        this.temperature = temperature;
        // 한국어는 대략 1글자 ≈ 1토큰. 답변 · 도구 결과 몫(3000)을 남긴다.
        long budget = (long) contextTokens - 3000 - system.length();
        this.historyBudgetChars = Math.max(4000, budget);
        reset();
    }

    /** 집계만으로 컨텍스트를 거의 다 쓰는지. */
    boolean systemTooLarge(int contextTokens) {
        return (long) contextTokens - 3000 - system.length() < 4000;
    }

    /** 대화 중에 모델을 바꾼다. 기록은 그대로 이어진다. */
    void setModel(String m) {
        model = m == null ? "" : m;
    }

    String model() {
        return model;
    }

    synchronized void reset() {
        messages.clear();
        messages.add(MiniJson.obj("role", "system", "content", system));
    }

    /** 질문 하나를 처리한다. 실패 · 취소한 턴은 기록에서 되돌린다. thinking=false 면 생각 단계를 끈다. */
    @SuppressWarnings("unchecked")
    synchronized Outcome ask(String question, boolean thinking, Listener l) throws IOException {
        trimHistory();
        int mark = messages.size();
        messages.add(MiniJson.obj("role", "user", "content", question));
        client.resetCancel();
        try {
            prefetch(question, l);
            for (int round = 0; round <= MAX_TOOL_ROUNDS; round++) {
                String m = model;
                // 마지막 차례는 도구 없이: 지금까지 찾은 기록으로 답을 마무리하게 한다.
                boolean lastRound = round == MAX_TOOL_ROUNDS;
                boolean useTools = !noToolModels.contains(m) && !lastRound;
                if (lastRound) {
                    l.onNotice("조회를 " + MAX_TOOL_ROUNDS + "번 했습니다. 지금까지 찾은 기록으로 답합니다.");
                }
                Map<String, Object> body = MiniJson.obj("messages",
                        useTools ? messages : lastRound ? withFinalNudge(plainMessages(messages)) : plainMessages(messages),
                        "stream", true, "temperature", temperature);
                if (useTools) {
                    body.put("tools", data.toolDefinitions());
                }
                if (!m.isEmpty()) {
                    body.put("model", m);
                }
                // 추론 모델(Qwen3 등)의 생각 단계. 끄면 몇 배 빠르다. 모르는 서버는 무시한다.
                body.put("chat_template_kwargs", MiniJson.obj("enable_thinking", thinking));
                body.put("max_tokens", MAX_TOKENS);
                boolean[] looped = {false};
                StringBuilder text = new StringBuilder();
                List<String[]> calls = new ArrayList<>(); // id, name, arguments
                try {
                client.streamChat(MiniJson.stringify(body), chunk -> {
                    Object choices = chunk.get("choices");
                    if (!(choices instanceof List) || ((List<Object>) choices).isEmpty()) {
                        return;
                    }
                    Object c0 = ((List<Object>) choices).get(0);
                    if (!(c0 instanceof Map)) {
                        return;
                    }
                    Object deltaObj = ((Map<String, Object>) c0).get("delta");
                    if (!(deltaObj instanceof Map)) {
                        return;
                    }
                    Map<String, Object> delta = (Map<String, Object>) deltaObj;
                    // llama.cpp: reasoning_content, Ollama 등: reasoning
                    for (String k : new String[]{"reasoning_content", "reasoning"}) {
                        if (delta.get(k) instanceof String && !((String) delta.get(k)).isEmpty()) {
                            l.onReasoning((String) delta.get(k));
                        }
                    }
                    if (delta.get("content") instanceof String && !looped[0]) {
                        String t = (String) delta.get("content");
                        text.append(t);
                        l.onToken(t);
                        int cut = repetitionCut(text);
                        if (cut >= 0) {
                            // 작은 모델이 같은 단락을 끝없이 되풀이하는 경우. 첫 반복까지만 남긴다.
                            looped[0] = true;
                            text.setLength(cut);
                            client.stopStream();
                        }
                    }
                    if (delta.get("tool_calls") instanceof List) {
                        for (Object item : (List<Object>) delta.get("tool_calls")) {
                            if (!(item instanceof Map)) {
                                continue;
                            }
                            Map<String, Object> tc = (Map<String, Object>) item;
                            int idx = tc.get("index") instanceof Number ? ((Number) tc.get("index")).intValue() : calls.size();
                            while (calls.size() <= idx) {
                                calls.add(new String[]{"", "", ""});
                            }
                            String[] call = calls.get(idx);
                            if (tc.get("id") instanceof String) {
                                call[0] = (String) tc.get("id");
                            }
                            if (tc.get("function") instanceof Map) {
                                Map<String, Object> fn = (Map<String, Object>) tc.get("function");
                                if (fn.get("name") instanceof String) {
                                    call[1] += (String) fn.get("name");
                                }
                                if (fn.get("arguments") instanceof String) {
                                    call[2] += (String) fn.get("arguments");
                                } else if (fn.get("arguments") instanceof Map) {
                                    call[2] += MiniJson.stringify(fn.get("arguments"));
                                }
                            }
                        }
                    }
                });
                } catch (IOException ex) {
                    if (useTools && text.length() == 0 && calls.isEmpty() && rejectsTools(ex)) {
                        // 도구를 지원하지 않는 모델 · 템플릿. 이 모델에는 도구 없이 다시 묻는다.
                        noToolModels.add(m);
                        l.onNotice("이 모델은 도구 호출을 지원하지 않아, 코드가 미리 찾은 기록과 집계만으로 답합니다.");
                        round--;
                        continue;
                    }
                    throw ex;
                }
                if (client.isCancelled()) {
                    truncate(mark);
                    return Outcome.CANCELLED;
                }
                if (looped[0]) {
                    l.onToken("\n\n(같은 내용이 되풀이되어 생성을 멈췄습니다)");
                }
                if (calls.isEmpty() || looped[0] || lastRound) {
                    messages.add(MiniJson.obj("role", "assistant", "content", text.toString()));
                    return Outcome.DONE;
                }
                List<Object> callList = new ArrayList<>();
                for (int i = 0; i < calls.size(); i++) {
                    String[] c = calls.get(i);
                    if (c[0].isEmpty()) {
                        c[0] = "call_" + round + "_" + i;
                    }
                    callList.add(MiniJson.obj("id", c[0], "type", "function",
                            "function", MiniJson.obj("name", c[1], "arguments", c[2].isEmpty() ? "{}" : c[2])));
                }
                messages.add(MiniJson.obj("role", "assistant", "content", text.length() == 0 ? null : text.toString(),
                        "tool_calls", callList));
                for (String[] c : calls) {
                    Object args;
                    try {
                        args = c[2].trim().isEmpty() ? MiniJson.obj() : MiniJson.parse(c[2]);
                    } catch (RuntimeException ex) {
                        args = c[2];
                    }
                    l.onTool(c[1], args);
                    String result = data.runTool(c[1], c[2]);
                    l.onToolResult(c[1], firstLine(result));
                    messages.add(MiniJson.obj("role", "tool", "tool_call_id", c[0], "content", result));
                }
            }
            throw new IOException("도구 호출이 " + MAX_TOOL_ROUNDS + "번을 넘었습니다");
        } catch (IOException | RuntimeException ex) {
            truncate(mark);
            throw ex;
        }
    }

    /**
     * 도구 없이 마무리할 때 붙이는 지시. plainMessages 결과(사본)에만 붙이며, 마지막이 사용자
     * 메시지면 그 뒤에 이어 써서 역할이 번갈아야 하는 템플릿도 통과하게 한다.
     */
    private static List<Map<String, Object>> withFinalNudge(List<Map<String, Object>> plain) {
        String nudge = "더 조회하지 말고, 위에서 이미 찾은 기록만으로 지금 질문에 답하세요. "
                + "찾지 못한 부분은 찾지 못했다고 쓰세요.";
        Map<String, Object> last = plain.isEmpty() ? null : plain.get(plain.size() - 1);
        if (last != null && "user".equals(last.get("role"))) {
            last.put("content", last.get("content") + "\n\n" + nudge);
        } else {
            plain.add(MiniJson.obj("role", "user", "content", nudge));
        }
        return plain;
    }

    private static boolean rejectsTools(IOException ex) {
        String msg = String.valueOf(ex.getMessage()).toLowerCase(java.util.Locale.ROOT);
        return msg.startsWith("http 4") || msg.startsWith("http 5")
                ? msg.contains("tool") || msg.contains("function") || msg.contains("template")
                : false;
    }

    /**
     * 도구를 모르는 모델용 기록: 도구 호출 메시지는 빼고, 도구 결과는 앞의 사용자 질문 뒤에
     * 글로 붙인다(역할이 user/assistant 로 번갈아야 하는 템플릿도 통과한다).
     */
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> plainMessages(List<Map<String, Object>> in) {
        List<Map<String, Object>> out = new ArrayList<>();
        Map<String, String> names = new java.util.HashMap<>();
        for (Map<String, Object> msg : in) {
            Object role = msg.get("role");
            if ("assistant".equals(role) && msg.get("tool_calls") instanceof List) {
                for (Object c : (List<Object>) msg.get("tool_calls")) {
                    if (c instanceof Map && ((Map<String, Object>) c).get("function") instanceof Map) {
                        Map<String, Object> fn = (Map<String, Object>) ((Map<String, Object>) c).get("function");
                        names.put(String.valueOf(((Map<String, Object>) c).get("id")), String.valueOf(fn.get("name")));
                    }
                }
                Object content = msg.get("content");
                if (content instanceof String && !((String) content).trim().isEmpty()) {
                    out.add(MiniJson.obj("role", "assistant", "content", content));
                }
            } else if ("tool".equals(role)) {
                Map<String, Object> lastUser = null;
                for (int i = out.size() - 1; i >= 0; i--) {
                    if ("user".equals(out.get(i).get("role"))) {
                        lastUser = out.get(i);
                        break;
                    }
                }
                String block = "\n\n[코드가 조회한 기록 — " + names.getOrDefault(String.valueOf(msg.get("tool_call_id")), "조회")
                        + "]\n" + msg.get("content");
                if (lastUser != null) {
                    lastUser.put("content", lastUser.get("content") + block);
                }
            } else {
                out.add(new java.util.LinkedHashMap<>(msg));
            }
        }
        // 연속된 assistant 는 합친다
        List<Map<String, Object>> merged = new ArrayList<>();
        for (Map<String, Object> msg : out) {
            Map<String, Object> prev = merged.isEmpty() ? null : merged.get(merged.size() - 1);
            if (prev != null && "assistant".equals(prev.get("role")) && "assistant".equals(msg.get("role"))) {
                prev.put("content", prev.get("content") + "\n" + msg.get("content"));
            } else {
                merged.add(msg);
            }
        }
        return merged;
    }

    /** 질문에서 알아낸 조회를 모델이 직접 부른 것처럼 기록에 넣는다. */
    private void prefetch(String question, Listener l) {
        List<String[]> calls = data.prefetch(question);
        if (calls.isEmpty()) {
            return;
        }
        List<Object> callList = new ArrayList<>();
        for (int i = 0; i < calls.size(); i++) {
            callList.add(MiniJson.obj("id", "pre_" + i, "type", "function",
                    "function", MiniJson.obj("name", calls.get(i)[0], "arguments", calls.get(i)[1])));
        }
        messages.add(MiniJson.obj("role", "assistant", "content", null, "tool_calls", callList));
        for (int i = 0; i < calls.size(); i++) {
            String[] c = calls.get(i);
            l.onTool(c[0], MiniJson.parse(c[1]));
            String result = data.runTool(c[0], c[1]);
            l.onToolResult(c[0], firstLine(result));
            messages.add(MiniJson.obj("role", "tool", "tool_call_id", "pre_" + i, "content", result));
        }
    }

    /**
     * 끝부분 LOOP_NEEDLE 글자가 앞에서 이미 나왔으면 반복으로 본다. 반환값은 남길 길이
     * (처음 나온 곳의 끝), 반복이 아니면 -1.
     */
    static int repetitionCut(CharSequence text) {
        int n = text.length();
        if (n < LOOP_NEEDLE * 3) {
            return -1;
        }
        String s = text.toString();
        String needle = s.substring(n - LOOP_NEEDLE);
        if (needle.trim().length() < LOOP_NEEDLE / 2) {
            return -1; // 공백 · 표 구분선 위주
        }
        int first = s.indexOf(needle);
        return first >= 0 && first < n - LOOP_NEEDLE ? first + LOOP_NEEDLE : -1;
    }

    void cancel() {
        client.cancel();
    }

    private void truncate(int n) {
        while (messages.size() > n) {
            messages.remove(messages.size() - 1);
        }
    }

    private static long sizeOf(Map<String, Object> m) {
        long n = 0;
        if (m.get("content") instanceof String) {
            n += ((String) m.get("content")).length();
        }
        if (m.get("tool_calls") != null) {
            n += MiniJson.stringify(m.get("tool_calls")).length();
        }
        return n;
    }

    /** 오래된 턴부터 버린다. user 메시지 경계에서만 잘라 도구 호출 · 결과 짝을 지킨다. */
    private void trimHistory() {
        long total = 0;
        for (int i = 1; i < messages.size(); i++) {
            total += sizeOf(messages.get(i));
        }
        while (total > historyBudgetChars) {
            int nextUser = -1;
            for (int i = 2; i < messages.size(); i++) {
                if ("user".equals(messages.get(i).get("role"))) {
                    nextUser = i;
                    break;
                }
            }
            if (nextUser < 0) {
                break;
            }
            for (int i = 1; i < nextUser; i++) {
                total -= sizeOf(messages.get(1));
                messages.remove(1);
            }
        }
    }

    private static String firstLine(String s) {
        String t = s.trim();
        int nl = t.indexOf('\n');
        return nl < 0 ? t : t.substring(0, nl);
    }
}
