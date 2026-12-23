package org.sllm.autopsy;

import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 요청이 모델 컨텍스트에 들어가게 대화 기록을 줄인다. 글자 수로 재고(토큰 환산은 호출자가), 지난 대화는 버리지 않고
 * 덜 중요한 것부터 줄인다.
 * <ol>
 * <li>지난 질문의 도구 결과를 요약 한 줄로 줄인다(오래된 질문부터). 호출(이름 · 인자)은 남겨, 정확한 값이 필요하면
 * 모델이 같은 도구를 다시 부르게 한다. 찾은 내용은 그 질문의 답에도 있다.</li>
 * <li>지난 답이 길면 앞부분만 남긴다.</li>
 * <li>그래도 넘치면 가장 오래된 질문과 답을 한 줄로 접어 시스템 프롬프트 끝의 '앞선 대화 요약' 에 옮긴다.</li>
 * <li>이번 질문에서 앞서 받은 도구 결과를 머리 몇 줄로 줄인다(가장 최근 조회는 그대로).</li>
 * <li>그래도 넘치면 가장 최근 도구 결과까지 잘라 맞춘다.</li>
 * </ol>
 * 이번 질문의 도구 호출과 결과의 짝(tool_call_id)은 지킨다: 결과를 지우지 않고 내용만 줄인다.
 */
final class ContextFit {

    /** 줄인 도구 결과에 남기는 글자 수. */
    static final int SHRUNK_RESULT = 600;
    /** 마지막까지 남기는 도구 결과 글자 수. */
    static final int MIN_RESULT = 200;
    /** 메시지 하나의 틀(역할 · 템플릿 토큰) 몫. */
    private static final int PER_MESSAGE = 12;
    /** 줄인 지난 답에 남기는 글자 수. */
    static final int OLD_ANSWER = 500;
    /** 앞선 대화 요약의 최대 글자 수. 넘치면 가장 오래된 줄부터 버린다. */
    static final int MEMO_MAX = 2500;
    static final String MEMO_HEAD = "\n\n[앞선 대화 요약 — 컨텍스트가 모자라 접어 둔 지난 질문과 답. 사용자가 앞 대화를 "
            + "가리키면 참고하되, 시각 · 건수는 도구로 다시 확인하세요]\n";

    private ContextFit() {
    }

    /** 지난 질문의 도구 결과 자리에 남기는 글: 그때의 결과 요약 + 다시 조회하라는 안내. */
    static String pastResult(String summary) {
        String s = summary == null ? "" : summary.trim();
        return (s.isEmpty() ? "" : s + "\n") + "(지난 질문에서 받은 결과의 요약만 남김 — 정확한 시각 · 건수 · 값이 필요하면 같은 도구를 다시 부르세요)";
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
        // 1) 지난 질문의 도구 결과를 첫 줄(요약)만 남긴다(오래된 질문부터). 호출(이름 · 인자)은 남겨 다시 부를 수 있게
        for (int i = 1; i < turnStart && total > budget; i++) {
            Map<String, Object> m = msgs.get(i);
            if ("tool".equals(m.get("role")) && m.get("content") instanceof String) {
                String c = (String) m.get("content");
                if (c.contains("(지난 질문에서 받은 결과의 요약만 남김")) {
                    continue;
                }
                String t = pastResult(clipAt(oneLine(firstLine(c)), 200));
                if (t.length() < c.length()) {
                    m.put("content", t);
                    total -= c.length() - t.length();
                }
            }
        }
        // 2) 지난 답이 길면 앞부분만(오래된 것부터)
        for (int i = 1; i < turnStart && total > budget; i++) {
            Map<String, Object> m = msgs.get(i);
            if ("assistant".equals(m.get("role")) && m.get("content") instanceof String) {
                String a = (String) m.get("content");
                if (a.length() > OLD_ANSWER + 40) {
                    String t = clipAt(a, OLD_ANSWER) + "\n…(지난 답이라 줄임)";
                    m.put("content", t);
                    total -= a.length() - t.length();
                }
            }
        }
        // 3) 가장 오래된 질문과 답을 '앞선 대화 요약' 으로 접는다
        while (total > budget && turnStart > 1) {
            int end = 2;
            while (end < turnStart && !"user".equals(msgs.get(end).get("role"))) {
                end++;
            }
            StringBuilder line = new StringBuilder();
            java.util.Set<String> used = new java.util.LinkedHashSet<>();
            for (int i = 1; i < end; i++) {
                Map<String, Object> m = msgs.get(i);
                if (m.get("tool_calls") instanceof List) {
                    for (Object c : (List<?>) m.get("tool_calls")) {
                        Object fn = c instanceof Map ? ((Map<?, ?>) c).get("function") : null;
                        if (fn instanceof Map && ((Map<?, ?>) fn).get("name") != null) {
                            used.add(String.valueOf(((Map<?, ?>) fn).get("name")));
                        }
                    }
                }
                if (m.get("content") instanceof String) {
                    String c = oneLine((String) m.get("content"));
                    if ("user".equals(m.get("role"))) {
                        line.append("- 질문: ").append(clipAt(c, 150));
                    } else if ("assistant".equals(m.get("role")) && !c.isEmpty()) {
                        line.append(" → 답: ").append(clipAt(c, 300));
                    }
                }
            }
            if (!used.isEmpty() && line.length() > 0) {
                line.append(" (조회: ").append(String.join(", ", used)).append(")");
            }
            for (int i = 1; i < end; i++) {
                total -= size(msgs.get(1));
                msgs.remove(1);
                turnStart--;
            }
            total += addMemo(msgs.get(0), line.toString());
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
        // 6) 마지막으로 앞선 대화 요약을 오래된 줄부터 덜어 낸다
        while (total > budget) {
            long cut = dropMemoLine(msgs.get(0));
            if (cut == 0) {
                break;
            }
            total -= cut;
        }
        return turnStart;
    }

    /** 시스템 메시지 끝의 앞선 대화 요약(없으면 ""). */
    static String memo(Map<String, Object> system) {
        String s = String.valueOf(system.get("content"));
        int at = s.indexOf(MEMO_HEAD);
        return at < 0 ? "" : s.substring(at + MEMO_HEAD.length());
    }

    /** 요약에 한 줄을 더하고(넘치면 오래된 줄부터 버림) 늘어난 글자 수를 돌려준다. */
    private static long addMemo(Map<String, Object> system, String line) {
        if (line.isEmpty()) {
            return 0;
        }
        String s = String.valueOf(system.get("content"));
        int at = s.indexOf(MEMO_HEAD);
        String base = at < 0 ? s : s.substring(0, at);
        String memo = (at < 0 ? "" : s.substring(at + MEMO_HEAD.length()) + "\n") + line;
        while (memo.length() > MEMO_MAX && memo.indexOf('\n') > 0) {
            memo = memo.substring(memo.indexOf('\n') + 1);
        }
        String t = base + MEMO_HEAD + memo;
        system.put("content", t);
        return t.length() - s.length();
    }

    /** 요약의 가장 오래된 줄을 버리고 줄어든 글자 수를 돌려준다(요약이 없으면 0). */
    private static long dropMemoLine(Map<String, Object> system) {
        String s = String.valueOf(system.get("content"));
        int at = s.indexOf(MEMO_HEAD);
        if (at < 0) {
            return 0;
        }
        String memo = s.substring(at + MEMO_HEAD.length());
        int nl = memo.indexOf('\n');
        String t = nl < 0 ? s.substring(0, at) : s.substring(0, at) + MEMO_HEAD + memo.substring(nl + 1);
        system.put("content", t);
        return s.length() - t.length();
    }

    private static String firstLine(String s) {
        String t = s.trim();
        int nl = t.indexOf('\n');
        return nl < 0 ? t : t.substring(0, nl);
    }

    private static String oneLine(String s) {
        return s.replaceAll("\\s+", " ").trim();
    }

    private static String clipAt(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n) + "…";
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
