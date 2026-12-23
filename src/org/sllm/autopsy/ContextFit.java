package org.sllm.autopsy;

import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 요청이 모델 컨텍스트에 들어가게 대화 기록을 줄인다. 글자 수로 재고(토큰 환산은 호출자가), 순서대로 줄인다.
 * <ol>
 * <li>지난 질문(턴)을 오래된 것부터 통째로 버린다.</li>
 * <li>이번 질문에서 앞서 받은 도구 결과를 머리 몇 줄로 줄인다(가장 최근 조회는 그대로).</li>
 * <li>그래도 넘치면 가장 최근 도구 결과까지 잘라 맞춘다.</li>
 * </ol>
 * 도구 호출과 결과의 짝(tool_call_id)은 지킨다: 결과를 지우지 않고 내용만 줄인다.
 */
final class ContextFit {

    /** 줄인 도구 결과에 남기는 글자 수. */
    static final int SHRUNK_RESULT = 600;
    /** 마지막까지 남기는 도구 결과 글자 수. */
    static final int MIN_RESULT = 200;
    /** 메시지 하나의 틀(역할 · 템플릿 토큰) 몫. */
    private static final int PER_MESSAGE = 12;

    private ContextFit() {
    }

    /** 메시지 하나의 크기(글자). */
    static long size(Map<String, Object> m) {
        long n = PER_MESSAGE;
        if (m.get("content") instanceof String) {
            n += ((String) m.get("content")).length();
        }
        if (m.get("tool_calls") != null) {
            n += MiniJson.stringify(m.get("tool_calls")).length();
        }
        return n;
    }

    static long size(List<Map<String, Object>> msgs) {
        long n = 0;
        for (Map<String, Object> m : msgs) {
            n += size(m);
        }
        return n;
    }

    /**
     * msgs 를 budget(글자) 안으로 줄인다. msgs[0] 은 system, turnStart 는 이번 질문(user) 위치.
     *
     * @param extra 메시지 밖에서 드는 글자(도구 정의 등)
     * @return 줄인 뒤의 이번 질문 위치
     */
    static int fit(List<Map<String, Object>> msgs, int turnStart, long budget, long extra) {
        long total = size(msgs) + extra;
        // 1) 지난 턴을 오래된 것부터 버린다
        while (total > budget && turnStart > 1) {
            int end = 2;
            while (end < turnStart && !"user".equals(msgs.get(end).get("role"))) {
                end++;
            }
            for (int i = 1; i < end; i++) {
                total -= size(msgs.get(1));
                msgs.remove(1);
                turnStart--;
            }
        }
        if (total <= budget) {
            return turnStart;
        }
        // 2) 이번 턴의 앞선 도구 결과를 줄인다(마지막 도구 결과 묶음은 그대로)
        int lastBatch = msgs.size();
        while (lastBatch > turnStart && "tool".equals(msgs.get(lastBatch - 1).get("role"))) {
            lastBatch--;
        }
        for (int i = turnStart; i < lastBatch && total > budget; i++) {
            total -= shrink(msgs.get(i), SHRUNK_RESULT, "앞선 조회 결과라 줄임");
        }
        // 3) 그래도 넘치면 마지막 결과들을 같은 비율로 자른다
        if (total > budget) {
            long tail = 0;
            for (int i = lastBatch; i < msgs.size(); i++) {
                tail += size(msgs.get(i));
            }
            long over = total - budget;
            for (int i = lastBatch; i < msgs.size() && tail > 0; i++) {
                Map<String, Object> m = msgs.get(i);
                if (!"tool".equals(m.get("role")) || !(m.get("content") instanceof String)) {
                    continue;
                }
                int len = ((String) m.get("content")).length();
                int keep = (int) Math.max(MIN_RESULT, len - (over * size(m) / tail) - 80);
                total -= shrink(m, keep, "컨텍스트가 모자라 뒷부분을 줄임");
            }
        }
        return turnStart;
    }

    /** 도구 결과를 keep 글자 안쪽 줄 경계까지 줄이고 줄인 글자 수를 돌려준다. */
    private static long shrink(Map<String, Object> m, int keep, String why) {
        if (!"tool".equals(m.get("role")) || !(m.get("content") instanceof String)) {
            return 0;
        }
        String s = (String) m.get("content");
        if (s.length() <= keep) {
            return 0;
        }
        int cut = s.lastIndexOf('\n', keep);
        if (cut < keep / 2) {
            cut = keep;
        }
        String t = s.substring(0, cut) + "\n…(" + why + ": " + s.length() + "자 중 " + cut + "자)";
        m.put("content", t);
        return s.length() - t.length();
    }

    private static final Pattern N_PROMPT = Pattern.compile("\"n_prompt_tokens\"\\s*:\\s*(\\d+)");
    private static final Pattern N_CTX = Pattern.compile("\"n_ctx\"\\s*:\\s*(\\d+)");
    private static final Pattern TEXT_COUNTS = Pattern.compile("\\((\\d+) tokens\\)[^(]*\\((\\d+) tokens\\)");

    /**
     * 서버의 '컨텍스트 초과' 오류면 {요청 토큰, 컨텍스트}(모르면 0), 아니면 null.
     * llama.cpp: {"type":"exceed_context_size_error","n_prompt_tokens":16400,"n_ctx":16384}
     */
    static int[] exceeded(String error) {
        if (error == null) {
            return null;
        }
        String e = error.toLowerCase(java.util.Locale.ROOT);
        if (!(e.contains("exceed_context_size") || e.contains("exceeds the available context")
                || e.contains("context length") || e.contains("context size") || e.contains("context window")
                || e.contains("too many tokens") || e.contains("maximum context"))) {
            return null;
        }
        Matcher p = N_PROMPT.matcher(error);
        Matcher c = N_CTX.matcher(error);
        if (p.find() && c.find()) {
            return new int[]{Integer.parseInt(p.group(1)), Integer.parseInt(c.group(1))};
        }
        Matcher t = TEXT_COUNTS.matcher(error); // "request (16400 tokens) exceeds ... (16384 tokens)"
        if (t.find()) {
            return new int[]{Integer.parseInt(t.group(1)), Integer.parseInt(t.group(2))};
        }
        return new int[]{0, 0};
    }
}
