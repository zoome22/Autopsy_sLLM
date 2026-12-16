package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.LongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 답변의 근거가 된 아티팩트 고르기. 이번 대화에서 도구가 모델에게 보여 준 행 중에서 고른다.
 * <ol>
 * <li>답변에 그 행의 시각(HH:mm)과 값(도메인 · 검색어 · 파일 이름 · 프로그램 이름 등)이 함께 나온 행.</li>
 * <li>시각이 없어도 그 행만 가리키는 값(검색어 · 파일 이름 · 제목 · 프로그램 이름 · 경로)이 나온 행. 같은 값은 3건까지.
 * 도메인처럼 여러 행이 함께 쓰는 값은 시각 없이는 근거로 보지 않는다.</li>
 * </ol>
 * 모델에게 출처를 달게 하지 않고 코드가 맞춰 보므로, 작은 모델이 출처 표기를 빼먹거나 지어내도 영향이 없다.
 */
final class Evidence {

    static final class Item {
        final long artifactId;
        final long time;
        final String label;
        final String text;

        Item(long artifactId, long time, String label, String text) {
            this.artifactId = artifactId;
            this.time = time;
            this.label = label;
            this.text = text;
        }
    }

    static final int MAX_ITEMS = 20;
    /** 시각 없이 같은 값으로 고르는 행의 수. */
    private static final int PER_VALUE = 3;
    private static final Pattern WORD = Pattern.compile("[a-z0-9][a-z0-9._-]{3,}");
    private static final Pattern ISO_DATE = Pattern.compile("\\d{4}-(\\d{2})-(\\d{2})");
    private static final Pattern KO_DATE = Pattern.compile("(\\d{1,2})\\s*월\\s*(\\d{1,2})\\s*일");
    /** 어디에나 나와서 행을 가려내지 못하는 낱말. */
    private static final Set<String> STOP = Set.of(
            "http", "https", "html", "www.", "chrome", "google chrome", "default", "users", "windows", "program",
            "files", "appdata", "local", "roaming", "microsoft", "true", "false", "null", "none", "search");

    private Evidence() {
    }

    /**
     * shown(WebRecord · CaseRecord) 중 답변이 가리키는 행. fmt 는 epoch 초 → "yyyy-MM-dd HH:mm".
     * 답변에 날짜가 나오면 그 날짜의 행만 고른다(날마다 같은 시각에 같은 사이트를 연 경우를 가린다).
     */
    static List<Item> match(String answer, Collection<Object> shown, LongFunction<String> fmt) {
        return match(answer, shown, java.util.Collections.emptyMap(), fmt);
    }

    /**
     * anchors: 방문 순위에 나온 항목(도메인 또는 URL, 소문자) → 그 항목의 대표 행. 답변에 그 이름이 나오면
     * 시각이 없어도 대표 행을 근거로 넣는다(순위 답은 항목 이름 자체가 답이다).
     */
    static List<Item> match(String answer, Collection<Object> shown, java.util.Map<String, WebRecord> anchors,
            LongFunction<String> fmt) {
        String a = answer.toLowerCase(Locale.ROOT);
        Set<String> dates = datesIn(a);
        List<Item> out = new ArrayList<>();
        Set<Long> seen = new LinkedHashSet<>();
        Set<String> covered = new java.util.HashSet<>(); // 시각까지 맞은 행이 이미 있는 값
        // 방문 순위 항목("naver.com 120회" · "https://cafe.naver.com/abc 15회")이 먼저, 순위 차례로.
        // 시각순 정렬 · 개수 제한에 밀려 1위 항목의 근거가 빠지지 않게 따로 모은다.
        List<Item> rankedOut = new ArrayList<>();
        for (java.util.Map.Entry<String, WebRecord> e : anchors.entrySet()) {
            WebRecord r = e.getValue();
            if (seen.contains(r.artifactId)) {
                continue;
            }
            if (anchorNamed(a, e.getKey())) {
                seen.add(r.artifactId);
                rankedOut.add(item(r, r.time > 0 ? fmt.apply(r.time) : "(시각 없음)"));
            }
        }
        for (Object o : shown) {
            long time = o instanceof WebRecord ? ((WebRecord) o).time : ((CaseRecord) o).time;
            long id = o instanceof WebRecord ? ((WebRecord) o).artifactId : ((CaseRecord) o).artifactId;
            if (time <= 0 || seen.contains(id)) {
                continue;
            }
            String stamp = fmt.apply(time); // yyyy-MM-dd HH:mm
            if (stamp.length() < 16 || !a.contains(stamp.substring(11, 16))) {
                continue;
            }
            if (!dates.isEmpty() && !dates.contains(stamp.substring(5, 10))) {
                continue;
            }
            boolean hit = false;
            for (String t : tokens(o)) {
                if (a.contains(t)) {
                    hit = true;
                    break;
                }
            }
            if (!hit) {
                continue;
            }
            seen.add(id);
            out.add(o instanceof WebRecord ? item((WebRecord) o, stamp) : item((CaseRecord) o, stamp));
            for (String t : strongTokens(o)) {
                if (a.contains(t)) {
                    covered.add(t);
                }
            }
        }
        // 시각 없이 그 행만의 값으로(예: "'한워드' 를 검색" · "setup.exe 를 받음")
        java.util.Map<String, Integer> perValue = new java.util.HashMap<>();
        for (Object o : shown) {
            long time = o instanceof WebRecord ? ((WebRecord) o).time : ((CaseRecord) o).time;
            long id = o instanceof WebRecord ? ((WebRecord) o).artifactId : ((CaseRecord) o).artifactId;
            if (seen.contains(id)) {
                continue;
            }
            for (String t : strongTokens(o)) {
                if (!a.contains(t) || covered.contains(t) || perValue.getOrDefault(t, 0) >= PER_VALUE) {
                    continue;
                }
                perValue.merge(t, 1, Integer::sum);
                seen.add(id);
                String stamp = time > 0 ? fmt.apply(time) : "(시각 없음)";
                out.add(o instanceof WebRecord ? item((WebRecord) o, stamp) : item((CaseRecord) o, stamp));
                break;
            }
        }
        out.sort((x, y) -> Long.compare(x.time, y.time));
        out.addAll(0, rankedOut);
        return out.size() > MAX_ITEMS ? new ArrayList<>(out.subList(0, MAX_ITEMS)) : out;
    }

    /**
     * 순위 항목 key 가 답(a, 소문자)에 나오는지. 도메인 · URL 은 낱말 경계를 보고(news.naver.com ≠ naver.com),
     * 검색어처럼 그 밖의 값은 3글자 이상이면 그대로 찾는다(검색어 근거와 같은 기준).
     */
    static boolean anchorNamed(String a, String key) {
        if (key.indexOf('.') >= 0 || key.contains("/")) {
            for (String k : nameVariants(key)) {
                if (mentions(a, k)) {
                    return true;
                }
            }
            return false;
        }
        return key.length() >= 3 && !STOP.contains(key) && a.contains(key);
    }

    /**
     * 순위 항목 이름이 답에 적힐 수 있는 모양들. 도메인은 그대로, URL 은 스킴 · 끝의 / · www. 를 뗀 것도
     * (모델이 "https://www.naver.com/" 을 "naver.com" 으로 옮기는 일이 잦다).
     */
    static Set<String> nameVariants(String key) {
        Set<String> v = new LinkedHashSet<>();
        v.add(key);
        int p = key.indexOf("://");
        if (p > 0) {
            String bare = key.substring(p + 3);
            v.add(bare);
            if (bare.startsWith("www.")) {
                v.add(bare.substring(4));
            }
        }
        for (String s : new ArrayList<>(v)) {
            if (s.endsWith("/") && s.length() > 1) {
                v.add(s.substring(0, s.length() - 1));
            }
        }
        v.removeIf(s -> s.length() < 4 || s.indexOf('.') < 0 && !s.contains("/"));
        return v;
    }

    /**
     * a 에 name 이 낱말로 나오는지. 앞이 영숫자 · . · - 면(news.naver.com 속의 naver.com) 아니고,
     * 뒤가 영숫자이거나 주소가 이어지면(naver.com.kr · …/abc 속의 …/ab) 아니다. 한글 조사는 이어져도 된다.
     */
    static boolean mentions(String a, String name) {
        for (int i = a.indexOf(name); i >= 0; i = a.indexOf(name, i + 1)) {
            char before = i > 0 ? a.charAt(i - 1) : ' ';
            boolean www = i >= 4 && a.startsWith("www.", i - 4) && (i == 4 || !urlChar(a.charAt(i - 5)));
            if (urlChar(before) || (before == '.' && !www) || before == '@') {
                continue;
            }
            int e = i + name.length();
            char after = e < a.length() ? a.charAt(e) : ' ';
            char next = e + 1 < a.length() ? a.charAt(e + 1) : ' ';
            if (urlChar(after)) {
                continue;
            }
            if ((after == '.' || after == '/' || after == '?' || after == '=' || after == ':') && urlChar(next)) {
                // naver.com/news 는 도메인 naver.com 을 가리키지만 URL …/ab 뒤에 c 가 이어지면 다른 페이지
                if (!(after == '/' && name.indexOf('/') < 0)) {
                    continue;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean urlChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || c == '-' || c == '_' || c == '%' || c == '~' || c == '&' || c == '+';
    }

    /** 답변에 나온 날짜들("MM-dd"). */
    private static Set<String> datesIn(String a) {
        Set<String> s = new LinkedHashSet<>();
        Matcher m = ISO_DATE.matcher(a);
        while (m.find()) {
            s.add(m.group(1) + "-" + m.group(2));
        }
        m = KO_DATE.matcher(a);
        while (m.find()) {
            s.add(String.format(Locale.ROOT, "%02d-%02d", Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2))));
        }
        return s;
    }

    /**
     * 시각 없이도 그 행을 가리킨다고 볼 수 있는 값들(소문자): 검색어 · 받은 파일 이름 · 제목 · 기타 아티팩트의 값.
     * 도메인 · 쿠키 · 캐시는 여러 행이 함께 써서 넣지 않는다.
     */
    static Set<String> strongTokens(Object o) {
        Set<String> t = new LinkedHashSet<>();
        if (o instanceof WebRecord) {
            WebRecord r = (WebRecord) o;
            String text = r.text.toLowerCase(Locale.ROOT).trim();
            switch (r.kind) {
                case SEARCH:
                    if (text.length() >= 3 && text.length() <= 60) {
                        t.add(text);
                    }
                    break;
                case DOWNLOAD: {
                    String name = text.substring(Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/')) + 1);
                    if (name.length() >= 4) {
                        t.add(name);
                    }
                    break;
                }
                case HISTORY:
                case BOOKMARK:
                    if (text.length() >= 6 && text.length() <= 80) {
                        t.add(text);
                    }
                    break;
                default:
                    break;
            }
        } else {
            for (String v : ((CaseRecord) o).fields.values()) {
                String s = v.toLowerCase(Locale.ROOT).trim();
                if (s.matches("[0-9.,:\\- ]+")) {
                    continue;
                }
                if (s.length() >= 4 && s.length() <= 60) {
                    t.add(s);
                }
                String name = s.substring(Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1);
                if (name.length() >= 4 && !name.equals(s)) {
                    t.add(name);
                }
            }
        }
        t.removeIf(STOP::contains);
        return t;
    }

    /** 그 행을 가리킨다고 볼 수 있는 값들(소문자). */
    static Set<String> tokens(Object o) {
        Set<String> t = new LinkedHashSet<>();
        if (o instanceof WebRecord) {
            WebRecord r = (WebRecord) o;
            String text = r.text.toLowerCase(Locale.ROOT).trim();
            if (r.kind == WebRecord.Kind.DOWNLOAD) {
                text = text.substring(Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/')) + 1);
            }
            if (!text.isEmpty() && text.length() <= 40) {
                t.add(text);
            }
            addWords(t, text);
            if (!r.host.isEmpty()) {
                t.add(r.host);
                String[] p = r.host.split("\\.");
                if (p.length >= 2 && p[p.length - 2].length() >= 4) {
                    t.add(p[p.length - 2]); // google.com → google
                }
            }
        } else {
            CaseRecord r = (CaseRecord) o;
            for (String v : r.fields.values()) {
                String s = v.toLowerCase(Locale.ROOT).trim();
                if (s.matches("[0-9.,:\\- ]+")) {
                    continue;
                }
                if (s.length() >= 3 && s.length() <= 60) {
                    t.add(s);
                }
                String name = s.substring(Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1);
                if (name.length() >= 3 && !name.equals(s)) {
                    t.add(name);
                }
                addWords(t, s);
            }
        }
        t.removeIf(x -> x.length() < 3 || STOP.contains(x));
        return t;
    }

    private static void addWords(Set<String> out, String s) {
        Matcher m = WORD.matcher(s);
        while (m.find()) {
            String w = m.group().replaceAll("[._-]+$", "");
            if (w.length() >= 4 && !w.matches("\\d+")) {
                out.add(w);
            }
        }
    }

    private static Item item(WebRecord r, String stamp) {
        String what = r.text.isEmpty() ? r.url : r.kind == WebRecord.Kind.DOWNLOAD
                ? r.text.substring(Math.max(r.text.lastIndexOf('\\'), r.text.lastIndexOf('/')) + 1) : r.text;
        String text = BrowsingAnalysis.clip(what, 80) + (r.host.isEmpty() ? "" : " · " + r.host);
        return new Item(r.artifactId, r.time, label(r.kind), stamp + "  " + text);
    }

    private static Item item(CaseRecord r, String stamp) {
        List<String> v = new ArrayList<>();
        for (String s : r.fields.values()) {
            if (!s.matches("[0-9.,:\\- ]+")) {
                v.add(s);
            }
        }
        return new Item(r.artifactId, r.time, r.label, stamp + "  " + BrowsingAnalysis.clip(String.join(" · ", v), 100));
    }

    private static String label(WebRecord.Kind k) {
        switch (k) {
            case HISTORY:
                return "Web History";
            case SEARCH:
                return "Web Search";
            case DOWNLOAD:
                return "Web Downloads";
            case BOOKMARK:
                return "Web Bookmarks";
            case COOKIE:
                return "Web Cookies";
            default:
                return "Web Cache";
        }
    }
}
