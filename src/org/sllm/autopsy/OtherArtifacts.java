package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.LongFunction;
import java.util.regex.Pattern;

/**
 * 브라우저 밖 아티팩트 한 벌: 시각순 행, 종류별 개요, 질문 속 종류 이름 찾기, 한 행 보여 주기.
 * 세는 일은 여기(코드)가 하고, 모델에는 결과만 준다.
 */
final class OtherArtifacts {

    static final class TypeStat {
        final String type;
        final String label;
        int count;
        long first;
        long last;

        TypeStat(String type, String label) {
            this.type = type;
            this.label = label;
        }
    }

    final List<CaseRecord> records;
    /** 종류별 건수 · 기간(건수 많은 순). */
    final List<TypeStat> stats;
    private final LongFunction<String> fmt;

    OtherArtifacts(List<CaseRecord> input, LongFunction<String> fmt) {
        this.fmt = fmt;
        List<CaseRecord> sorted = new ArrayList<>(input);
        sorted.sort(Comparator.comparingLong((CaseRecord r) -> r.time <= 0 ? Long.MAX_VALUE : r.time));
        this.records = Collections.unmodifiableList(sorted);
        Map<String, TypeStat> m = new LinkedHashMap<>();
        for (CaseRecord r : sorted) {
            TypeStat s = m.computeIfAbsent(r.type, k -> new TypeStat(r.type, r.label));
            s.count++;
            if (r.time > 0) {
                s.first = s.first == 0 ? r.time : Math.min(s.first, r.time);
                s.last = Math.max(s.last, r.time);
            }
        }
        List<TypeStat> st = new ArrayList<>(m.values());
        st.sort((a, b) -> Integer.compare(b.count, a.count));
        this.stats = Collections.unmodifiableList(st);
    }

    boolean isEmpty() {
        return records.isEmpty();
    }

    String inventory() {
        return "기타 " + stats.size() + "종 " + records.size() + "건";
    }

    /** 지시문에 붙일 종류별 개요(최대 40종). */
    String overview() {
        StringBuilder o = new StringBuilder();
        o.append("[기타 아티팩트] 브라우저 밖 아티팩트 ").append(stats.size()).append("종 ").append(records.size())
                .append("건. 종류 이름(괄호 안)을 search_artifacts 의 type 으로, 시간대 전체는 timeline 으로 조회합니다.\n");
        int n = 0;
        for (TypeStat s : stats) {
            if (++n > 40) {
                o.append("- … 외 ").append(stats.size() - 40).append("종\n");
                break;
            }
            o.append("- ").append(s.label).append(" (").append(CaseRecord.shortType(s.type)).append(") ")
                    .append(s.count).append("건");
            if (s.first > 0) {
                o.append(", ").append(fmt.apply(s.first)).append(" ~ ").append(fmt.apply(s.last));
            }
            o.append('\n');
        }
        return o.toString();
    }

    /**
     * type 인자에 맞는 종류 이름들. "prog_run" · "TSK_PROG_RUN" · "Run Programs" 를 다 받고, 정확히 맞는 게 없으면
     * 종류 이름 · 표시 이름에 들어 있는 것을 고른다. 빈 값이나 "any" 면 null(= 모든 종류).
     */
    Set<String> typesFor(String arg) {
        String a = arg.trim().toLowerCase(Locale.ROOT);
        if (a.isEmpty() || a.equals("any") || a.equals("all")) {
            return null;
        }
        Set<String> exact = new LinkedHashSet<>();
        Set<String> part = new LinkedHashSet<>();
        for (TypeStat s : stats) {
            String full = s.type.toLowerCase(Locale.ROOT);
            String shortT = CaseRecord.shortType(s.type);
            String label = s.label.toLowerCase(Locale.ROOT);
            if (a.equals(full) || a.equals(shortT) || a.equals(label)) {
                exact.add(s.type);
            } else if (full.contains(a) || label.contains(a)) {
                part.add(s.type);
            }
        }
        return exact.isEmpty() ? part : exact;
    }

    /** 질문에 나오는 말 → 종류 이름 일부. 케이스에 있는 종류만 고른다. */
    private static final Object[][] ALIASES = {
        {Pattern.compile("usb|유에스비|외장\\s*(하드|디스크|저장)|이동식|저장\\s*장치|장치\\s*연결|연결(한|된)\\s*장치|꽂"),
            new String[]{"device_attached"}},
        {Pattern.compile("실행|프리\\s*패치|prefetch|구동"), new String[]{"prog_run"}},
        {Pattern.compile("설치|인스톨|install"), new String[]{"installed_prog"}},
        {Pattern.compile("최근\\s*(문서|파일|항목)|열어\\s*본|열람|바로\\s*가기|lnk|점프\\s*리스트|jump\\s*list"),
            new String[]{"recent_obj"}},
        {Pattern.compile("메일|e-?mail"), new String[]{"email_msg"}},
        {Pattern.compile("메시지|문자|채팅|카톡|sms"), new String[]{"message"}},
        {Pattern.compile("통화|전화"), new String[]{"calllog"}},
        {Pattern.compile("연락처"), new String[]{"contact"}},
        {Pattern.compile("계정|로그인|account"), new String[]{"account"}},
        {Pattern.compile("와이\\s*파이|wi-?fi|무선\\s*랜|무선\\s*네트워크"), new String[]{"wifi"}},
        {Pattern.compile("원격|공유\\s*(폴더|드라이브)|네트워크\\s*드라이브|rdp"), new String[]{"remote_drive"}},
        {Pattern.compile("위치|gps|좌표"), new String[]{"gps", "location"}},
        {Pattern.compile("블루투스|bluetooth"), new String[]{"bluetooth"}},
        {Pattern.compile("휴지통|recycle"), new String[]{"recycle"}},
        {Pattern.compile("키워드\\s*(적중|히트|검색\\s*결과)|keyword\\s*hit"), new String[]{"keyword_hit"}},
        {Pattern.compile("해시|hash"), new String[]{"hashset"}},
        {Pattern.compile("암호화|encrypt"), new String[]{"encryption"}},
        {Pattern.compile("관심\\s*파일|interesting"), new String[]{"interesting"}},
    };

    /** 질문(소문자)에서 이름이 나온 종류들(케이스에 있는 것만, 최대 3종). */
    List<String> typesNamedIn(String q) {
        Set<String> out = new LinkedHashSet<>();
        for (Object[] a : ALIASES) {
            if (((Pattern) a[0]).matcher(q).find()) {
                for (String part : (String[]) a[1]) {
                    for (TypeStat s : stats) {
                        if (s.type.toLowerCase(Locale.ROOT).contains(part)) {
                            out.add(s.type);
                        }
                    }
                }
            }
        }
        for (TypeStat s : stats) {
            String label = s.label.toLowerCase(Locale.ROOT);
            if (label.length() >= 5 && q.contains(label)) {
                out.add(s.type);
            }
        }
        List<String> l = new ArrayList<>(out);
        return l.size() > 3 ? l.subList(0, 3) : l;
    }

    /** 안티포렌식 어휘를 볼 종류: 실행 · 설치 · 최근 문서처럼 이 PC 에서 실제로 쓴 흔적. */
    static boolean usageType(String type) {
        String t = type.toLowerCase(Locale.ROOT);
        return t.contains("prog") || t.contains("recent_obj") || t.contains("userassist")
                || t.contains("shell") || t.contains("app");
    }

    /** 실행 · 설치 · 최근 문서에서 안티포렌식 어휘가 걸린 행(최대 8줄). */
    List<String> antiforensicEvidence() {
        List<String> ev = new ArrayList<>();
        for (CaseRecord r : records) {
            if (!usageType(r.type)) {
                continue;
            }
            String hay = String.join(" ", r.fields.values()) + " " + r.sourceName();
            if (BrowsingDigest.containsAf(hay)) {
                ev.add((r.time > 0 ? fmt.apply(r.time) : "(시각 없음)") + " [" + r.label + "] "
                        + BrowsingAnalysis.clip(String.join(" | ", r.fields.values()), 120));
                if (ev.size() >= 8) {
                    break;
                }
            }
        }
        return ev;
    }

    /** 도구 결과의 한 줄. */
    String format(int n, CaseRecord r) {
        StringBuilder o = new StringBuilder();
        o.append(n).append(". [").append(r.label).append("] ").append(r.time > 0 ? fmt.apply(r.time) : "(시각 없음)");
        if (!r.timeName.isEmpty() && r.time > 0) {
            o.append(" (").append(r.timeName).append(')');
        }
        r.fields.forEach((k, v) -> o.append(" | ").append(k).append(": ").append(BrowsingAnalysis.clip(v, 150)));
        r.times.forEach((k, v) -> o.append(" | ").append(k).append(": ").append(fmt.apply(v)));
        if (!r.source.isEmpty()) {
            o.append(" | 원본 ").append(BrowsingAnalysis.clip(r.source, 120));
        }
        return BrowsingAnalysis.clip(o.toString(), 500) + "\n";
    }

    /** 의미 검색용 짧은 글. 값만 이어 붙인다(이름은 종류마다 같아서 뜻을 흐린다). */
    static String docText(CaseRecord r) {
        StringBuilder b = new StringBuilder(r.label).append(": ");
        int start = b.length();
        for (String v : r.fields.values()) {
            if (v.matches("[0-9.,:\\- ]+")) {
                continue; // 숫자뿐인 값(건수 · 크기 · ID)은 뜻이 없다
            }
            b.append(b.length() == start ? "" : " | ").append(v);
        }
        if (b.length() == start) {
            if (r.sourceName().isEmpty()) {
                return null;
            }
            b.append(r.sourceName());
        }
        String s = b.toString().replaceAll("\\s+", " ").trim();
        return s.length() <= 200 ? s : s.substring(0, 200);
    }
}
