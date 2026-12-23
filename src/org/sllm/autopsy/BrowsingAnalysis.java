package org.sllm.autopsy;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 대화 에이전트가 쓰는 자료 한 벌: 시각순 기록, 집계, 룰 탐지, 그리고 도구.
 * 도구는 결정론적이고 결과 크기를 제한한다(작은 모델의 컨텍스트를 보호).
 */
final class BrowsingAnalysis {

    static final int TOOL_RESULT_LIMIT = 6000;
    private static final int DEFAULT_LIMIT = 20;
    private static final int MAX_LIMIT = 50;
    private static final Pattern TIME_ARG = Pattern.compile(
            "^(\\d{4})-(\\d{1,2})-(\\d{1,2})(?:[ T](\\d{1,2})(?::(\\d{2}))?(?::(\\d{2}))?)?$");

    static final class Finding {
        final String id;
        final String severity; // 상 · 중 · 하
        final String title;
        final String detail;
        final List<String> evidence;
        final String alternative;
        /** 근거가 된 행. get_findings 로 보여 주면 답변의 근거 아티팩트로 이어진다. */
        final List<Object> rows;

        Finding(String id, String severity, String title, String detail, List<String> evidence, String alternative) {
            this(id, severity, title, detail, evidence, alternative, Collections.emptyList());
        }

        Finding(String id, String severity, String title, String detail, List<String> evidence, String alternative,
                List<Object> rows) {
            this.id = id;
            this.severity = severity;
            this.title = title;
            this.detail = detail;
            this.evidence = evidence;
            this.alternative = alternative;
            this.rows = rows;
        }
    }

    final List<WebRecord> records;
    final BrowsingDigest digest;
    /** 브라우저 밖 아티팩트(프로그램 실행 · USB · 설치 · 최근 문서 · 메일 등). 비어 있으면 관련 도구도 없다. */
    final OtherArtifacts others;
    final List<Finding> findings = new ArrayList<>();
    final List<String> limits = new ArrayList<>();
    /** RAG 색인. 이 PC 실행에서 색인을 만들기 시작하면 붙는다(null 이면 도구도 없음). */
    volatile SemanticIndex semantic;
    private final ZoneId zone;
    /** 이번 대화에서 도구가 모델에게 보여 준 행(WebRecord · CaseRecord). 답변의 근거 아티팩트를 고를 때 쓴다. */
    private final Set<Object> shown = Collections.synchronizedSet(new LinkedHashSet<>());
    /**
     * top_visited 가 보여 준 순위 항목(도메인 또는 URL) → 그 항목의 마지막 방문 행. 도메인 · URL 은 보통 시각 없이는
     * 근거로 보지 않지만, 순위 답("naver.com 120회")은 그 항목 자체가 답이므로 이름만 나와도 근거로 잇는다.
     */
    private final Map<String, WebRecord> ranked = Collections.synchronizedMap(new LinkedHashMap<>());
    /** 이번 질문에서 top_visited 가 낸 결과(없으면 null). 답에 순위가 빠졌는지 볼 때 쓴다. */
    private volatile String rankHeader;
    /** 순위 묶음(도메인 · 사이트·페이지)마다 {글, 항목 키 목록}. */
    private final List<Object[]> rankSections = Collections.synchronizedList(new ArrayList<>());

    BrowsingAnalysis(List<WebRecord> input, ZoneId zone) {
        this(input, Collections.emptyList(), zone);
    }

    BrowsingAnalysis(List<WebRecord> input, List<CaseRecord> other, ZoneId zone) {
        this.zone = zone;
        List<WebRecord> sorted = new ArrayList<>(input);
        // 시각순. 시각이 없는 행은 뒤로.
        sorted.sort(Comparator.comparingLong((WebRecord r) -> r.time <= 0 ? Long.MAX_VALUE : r.time));
        this.records = Collections.unmodifiableList(sorted);
        this.digest = BrowsingDigest.compute(sorted, zone);
        this.others = new OtherArtifacts(other, digest::time);
        scan();
    }

    // ------------------------------------------------------------ 룰 탐지

    private void scan() {
        limits.add("Autopsy 방문 기록에는 삭제 표시가 없다 — 기록 삭제 여부를 직접 판정할 수 없다.");
        List<String> used = others.antiforensicEvidence();
        if (!used.isEmpty()) {
            findings.add(new Finding("SYS-001", "중", "안티포렌식 도구 실행·설치·열람 흔적",
                    "프로그램 실행 · 설치 · 최근 문서 아티팩트에 안티포렌식 관련 이름", used,
                    "정리 프로그램은 일반 사용자도 흔히 쓴다. 실행 시각을 기록 공백 · 삭제 시점과 맞춰 볼 것."));
        }
        if (!digest.antiforensicHits.isEmpty()) {
            findings.add(new Finding("HIS-002", "하", "안티포렌식 관련 어휘 검색·방문",
                    String.join(", ", digest.antiforensicHits), evidenceForTerms(),
                    "보안·포렌식 종사자나 학생이면 일상적인 검색어다. 직업 맥락을 먼저 확인할 것."));
        }
        int cross = digest.missingFromSearch.size() + digest.missingDownloadListed;
        if (cross > 0) {
            List<String> ev = new ArrayList<>();
            digest.missingFromSearch.forEach(h -> ev.add("검색 출처: " + h));
            digest.missingFromDownload.stream().limit(5).forEach(h -> ev.add("다운로드 출처: " + h));
            findings.add(new Finding("HIS-003", "하", "교차 검증 도메인 불일치",
                    "검색 " + digest.missingFromSearch.size() + "건 · 다운로드 " + digest.missingDownloadListed
                    + "건 · 쿠키 전용 " + digest.missingCookieTotal + "건", ev,
                    "다운로드 출처는 리디렉션된 CDN 주소, 쿠키는 서드파티가 대부분이라 정상적으로도 대량 발생한다."));
        }
        // 여러 아티팩트를 엮는 룰: USB 연결 + 다른 드라이브 열람, 받아서 실행, 정리 도구 + 웹 기록 공백
        for (CrossRules.Hit h : new CrossRules(records, others.records, digest::time).run()) {
            findings.add(new Finding(h.id, h.severity, h.title, h.detail, h.evidence, h.alternative, h.rows));
        }
        // 확인 우선순위(상 → 중 → 하) 차례로
        findings.sort(Comparator.comparingInt(f -> "상중하".indexOf(f.severity)));
    }

    /** 어휘가 걸린 기록의 시각 · 종류 · 값(최대 8건). */
    private List<String> evidenceForTerms() {
        List<String> ev = new ArrayList<>();
        for (WebRecord r : records) {
            if (r.kind == WebRecord.Kind.COOKIE || r.kind == WebRecord.Kind.CACHE) {
                continue;
            }
            if (BrowsingDigest.containsAf(r.url + " " + r.text)) {
                ev.add(digest.time(r.time) + " [" + r.kind.label + "] " + clip(r.text.isEmpty() ? WebRecord.readable(r.url) : r.text, 100));
                if (ev.size() >= 8) {
                    break;
                }
            }
        }
        return ev;
    }

    String report() {
        StringBuilder o = new StringBuilder();
        o.append("[안티포렌식 징후 탐지] 히트 ").append(findings.size()).append("건 · 등급은 악성 정도가 아니라 확인 우선순위\n");
        if (findings.isEmpty()) {
            o.append("  히트 0건.\n");
        }
        for (Finding f : findings) {
            o.append("\n[").append(f.severity).append("] ").append(f.title).append("  (").append(f.id).append(")\n");
            o.append("  확인  ").append(f.detail).append('\n');
            f.evidence.forEach(e -> o.append("        · ").append(e).append('\n'));
            o.append("  대안  ").append(f.alternative).append('\n');
        }
        if (!limits.isEmpty()) {
            o.append("\n[판정 한계]\n");
            limits.forEach(l -> o.append("  · ").append(l).append('\n'));
        }
        return o.toString();
    }

    /** 메모리에 올리지 않은 웹 행(백그라운드 기록 · 상한 초과). 없으면 null. */
    private volatile HiddenWeb hidden;
    private volatile HiddenWeb.Fetcher fetcher;
    /** 도메인을 지정한 조회에서 숨긴 행을 다시 읽는 최대 수. */
    static final int HIDDEN_FETCH_MAX = 2000;

    /**
     * 불러올 때 메모리에 올리지 않은 웹 행을 붙인다. 순위 · 집계 · 검색은 남긴 행으로 하고, 도메인을 지정한
     * 조회(host_activity · search_records host=)에서만 fetcher 로 다시 읽어 합친다.
     */
    void attachHidden(HiddenWeb h, HiddenWeb.Fetcher f) {
        if (h == null || h.isEmpty()) {
            return;
        }
        hidden = h;
        fetcher = f;
        limits.add("웹 기록 " + h.total() + "건(" + h.summary() + ")은 백그라운드 기록(사용자가 직접 연 게 아니라 페이지 · 브라우저 · OS 가 저절로 남긴 광고·추적 · CDN · "
                + "시스템 요청)이거나 상한 초과라 순위 · 집계 · 검색에서 뺐다. "
                + "버린 것은 아니고, 도메인을 지정해 조회하면 다시 읽는다. 백그라운드 기록 분류는 코드의 도메인 목록 기준.");
    }

    /** host 의 숨긴 묶음(kind 가 null 이면 모든 종류). 숨긴 행이 없으면 빈 목록. */
    private List<HiddenWeb.Group> hiddenFor(String host, WebRecord.Kind kind) {
        HiddenWeb h = hidden;
        List<HiddenWeb.Group> out = new ArrayList<>();
        if (h == null) {
            return out;
        }
        for (HiddenWeb.Group g : h.forHost(host)) {
            if (kind == null || g.kind == kind) {
                out.add(g);
            }
        }
        return out;
    }

    /** 숨긴 행을 최대 max 개 다시 읽는다. 못 읽으면 error[0] 에 까닭을 넣고 빈 목록. */
    private List<WebRecord> refetch(List<HiddenWeb.Group> gs, int max, String[] error) {
        HiddenWeb.Fetcher f = fetcher;
        if (gs.isEmpty() || f == null) {
            return new ArrayList<>();
        }
        try {
            List<WebRecord> rows = new ArrayList<>(f.fetch(HiddenWeb.pickIds(gs, max)));
            rows.sort(Comparator.comparingLong((WebRecord r) -> r.time <= 0 ? Long.MAX_VALUE : r.time));
            return rows;
        } catch (Exception ex) {
            error[0] = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
            return new ArrayList<>();
        }
    }

    /** 불러올 때 다 읽지 못한 종류(표시 이름 → {읽은 행, 케이스의 행}). */
    private final Map<String, long[]> loadCuts = new LinkedHashMap<>();

    /**
     * 종류 하나를 다 읽지 못하고 고르게 추렸다. 보유 자료 · 판정 한계에 적어, 모델과 사람이 건수 · 순위를
     * 전체 값으로 여기지 않게 한다.
     */
    void noteLoadCut(String label, long read, long total) {
        loadCuts.put(label, new long[]{read, total});
        limits.add(label + " " + total + "건 중 " + read + "건만 고르게 추려 읽었다 — 건수 · 순위 · 기간은 읽은 범위 기준이고, "
                + "빠진 행이 있을 수 있다(설정의 '아티팩트 종류별 최대 행' 으로 늘릴 수 있음).");
    }

    String inventory() {
        Map<WebRecord.Kind, Integer> n = new EnumMap<>(WebRecord.Kind.class);
        records.forEach(r -> n.merge(r.kind, 1, Integer::sum));
        StringBuilder b = new StringBuilder();
        n.forEach((k, v) -> b.append(b.length() == 0 ? "" : " · ").append(k.label).append(' ').append(v).append("건"));
        if (!others.isEmpty()) {
            b.append(b.length() == 0 ? "" : " · ").append(others.inventory());
        }
        HiddenWeb h = hidden;
        if (h != null) {
            b.append(" (백그라운드 기록 · 상한 초과로 숨긴 웹 기록 ").append(h.total()).append("건: ").append(h.summary())
                    .append(" — 도메인을 지정해 조회하면 다시 읽음)");
        }
        if (!loadCuts.isEmpty()) {
            b.append(" (다 읽지 못하고 추린 종류: ");
            loadCuts.forEach((k, v) -> b.append(k).append(' ').append(v[1]).append("건 중 ").append(v[0]).append("건, "));
            b.setLength(b.length() - 2);
            b.append(')');
        }
        return b.length() == 0 ? "(없음)" : b.toString();
    }

    // ------------------------------------------------------------ 근거 아티팩트

    private void show(Object r) {
        if (shown.size() < 20_000) {
            shown.add(r);
        }
    }

    /** 지금까지 도구가 보여 준 행 수(이번 질문에서 조회가 있었는지 볼 때 쓴다). */
    int shownCount() {
        return shown.size();
    }

    /** 새 대화를 시작하면 지운다. */
    void resetEvidence() {
        shown.clear();
        ranked.clear();
        startTurn();
    }

    /** 새 질문을 받을 때 부른다. */
    void startTurn() {
        rankHeader = null;
        rankSections.clear();
    }

    /**
     * 이번 질문에서 방문 순위를 조회했는데 답이 순위 항목을 다 옮기지 않았으면 답에 덧붙일 코드 집계 순위, 다 옮겼으면 null.
     * 작은 모델은 1위만 말하거나, "both 기준으로 답하면 됩니다" 처럼 답 대신 답하는 방법을 말하기도 한다.
     */
    @SuppressWarnings("unchecked")
    String missingRanking(String answer) {
        String header = rankHeader;
        if (header == null) {
            return null;
        }
        String a = answer.toLowerCase(Locale.ROOT);
        List<Object[]> sections;
        synchronized (rankSections) {
            sections = new ArrayList<>(rankSections);
        }
        StringBuilder out = new StringBuilder();
        for (Object[] sec : sections) {
            for (String k : (List<String>) sec[1]) {
                boolean named = false;
                for (String v : Evidence.nameVariants(k)) {
                    named |= Evidence.mentions(a, v);
                }
                if (!named) {
                    out.append((String) sec[0]); // 이 묶음은 다 옮기지 않았다
                    break;
                }
            }
        }
        return out.length() == 0 ? null : header + out;
    }

    /** 답변이 가리키는 아티팩트(이번 대화에서 도구가 보여 준 행 중에서). */
    List<Evidence.Item> evidence(String answer) {
        List<Object> snap;
        synchronized (shown) {
            snap = new ArrayList<>(shown);
        }
        Map<String, WebRecord> anchors;
        synchronized (ranked) {
            anchors = new LinkedHashMap<>(ranked);
        }
        return Evidence.match(answer, snap, anchors, digest::time);
    }

    // ------------------------------------------------------------ 지시문

    static final String DEFAULT_PROMPT =
            "당신은 디지털 포렌식 분석관을 돕는 케이스 아티팩트 분석 도우미입니다.\n"
            + "아래 [집계]는 사건 이미지에서 Autopsy 가 추출한 브라우저 아티팩트(방문 기록·검색어·다운로드·쿠키·북마크)를 "
            + "코드가 미리 계산한 결과입니다. 보유 자료: {inventory}. 시각은 모두 {zone} 기준입니다.\n"
            + "\n"
            + "규칙:\n"
            + "- 사실은 [집계]와 도구 결과에 있는 것만 씁니다. 수치·시각·URL·파일명을 지어내지 않습니다.\n"
            + "- [집계]는 전체 개요일 뿐 개별 행이 빠져 있습니다. 특정 날짜·시간대를 물으면 반드시 "
            + "search_records 에 time_from·time_to 를 주어(artifact 는 any) 조회한 뒤 답합니다. "
            + "특정 도메인은 host_activity, 검색어·파일명은 search_records 의 keyword 로 확인합니다.\n"
            + "- [집계]의 기간·건수는 전체에 대한 값입니다. 특정 도메인의 값처럼 옮겨 쓰지 않습니다.\n"
            + "- 많이 방문한 곳을 물으면 1위 한 곳만 말하지 말고, top_visited 결과의 순위를 1위부터 끝까지 모두 "
            + "방문 수 · 마지막 방문 시각과 함께 번호 목록으로 나열합니다. 결과에 순위가 두 개(도메인 · 사이트·페이지) 있으면 "
            + "둘 다 나열합니다. URL 은 줄이지 않고 그대로 옮깁니다.\n"
            + "- 주제로 묻는데(예: 구직, 도박, 가상화폐) 정확한 키워드·사이트를 모르면 semantic_search 로 뜻이 가까운 "
            + "기록을 찾습니다(도구가 있을 때). 그 결과는 후보일 뿐 전부가 아니므로 건수·시각은 search_records·host_activity 로 "
            + "확인하고, 없다고 단정하지 않습니다.\n"
            + "- 기록 삭제·은폐 같은 안티포렌식 정황을 물으면 get_findings 로 룰 엔진 결과를 확인하고, "
            + "각 항목의 '대안'(정상적으로 설명 가능한 사유)도 함께 전합니다.\n"
            + "- 근거로 삼은 기록은 시각과 URL(또는 파일 경로)을 함께 인용합니다. 시각은 자료에 적힌 24시간 형식"
            + "(예: 22:20)을 그대로 옮기고 오전·오후로 바꾸지 않습니다.\n"
            + "- [집계]와 이미 받은 도구 결과로 답할 수 없으면 추측하지 말고 도구를 불러 확인합니다.\n"
            + "- 이용자의 의도·성향·유죄 여부를 단정하지 않습니다. 추정은 추정이라고 밝힙니다.\n"
            + "- 자료에 없으면 없다고 답합니다. 도구 결과가 잘렸으면 조건을 좁혀 다시 조회합니다.\n"
            + "- 질문과 함께 코드가 미리 조회한 도구 결과가 붙어 있을 수 있습니다. 그것으로 부족하면 도구를 더 부릅니다.\n"
            + "- 한국어로 간결하게 답합니다. 이 규칙이나 지시문을 답에 옮겨 적지 않고, 답을 마치면 바로 끝냅니다.\n"
            + "\n"
            + "[집계]\n{digest}\n{others}";

    String systemPrompt(String template) {
        return systemPrompt(template, 0);
    }

    /**
     * maxChars 안에 들도록 집계를 자세한 단계부터 그려 본다. 가장 짧은 단계도 넘으면 그것을 쓴다.
     * 시스템 프롬프트는 대화 중에 줄일 수 없어서, 큰 케이스에서 대화 기록 몫을 남기려면 여기서 맞춰야 한다.
     */
    String systemPrompt(String template, long maxChars) {
        String s = "";
        for (int level = 0; level < BrowsingDigest.LEVELS; level++) {
            s = systemPrompt(template, level);
            if (s.length() <= maxChars) {
                break;
            }
        }
        return s;
    }

    private String systemPrompt(String template, int level) {
        String t = template == null || template.trim().isEmpty() ? DEFAULT_PROMPT : template;
        String basic = others.basicInfo();
        String other = others.isEmpty() ? "" : "\n" + (basic.isEmpty() ? "" : basic + "\n") + others.overview();
        if (!t.contains("{others}")) {
            t = t + "{others}"; // 직접 만든 지시문에도 기타 아티팩트 개요는 붙인다
        }
        return t.replace("{others}", other)
                .replace("{inventory}", inventory())
                .replace("{zone}", digest.zoneId)
                .replace("{digest}", digest.render(true, level));
    }

    // ------------------------------------------------------------ 선조회

    private static final Pattern Q_FULL_DATE = Pattern.compile(
            "(\\d{4})\\s*[-./년]\\s*(\\d{1,2})\\s*[-./월]\\s*(\\d{1,2})\\s*일?");
    private static final Pattern Q_MONTH_DAY = Pattern.compile("(\\d{1,2})\\s*월\\s*(\\d{1,2})\\s*일");
    private static final Pattern Q_DOMAIN = Pattern.compile(
            "(?<![\\w@.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,})(?![\\w-])", Pattern.CASE_INSENSITIVE);
    private static final Pattern Q_FINDINGS = Pattern.compile(
            "삭제|지웠|지운|은폐|숨기|숨긴|안티\\s*포렌식|흔적|정황|의심|수상|위장|시크릿|비밀\\s*모드|인코그니토");
    /** 전체 개요 · 인사처럼 RAG가 도움이 안 되는 질문. */
    private static final Pattern Q_OVERVIEW = Pattern.compile(
            "요약|정리\\s*해|전체|통계|가장|많이|순위|몇\\s*건|몇\\s*번|안녕|고마|감사");
    /** 앞 대화를 가리키는 말. 글자 그대로 RAG 로 찾으면 엉뚱하므로 선조회하지 않고 모델이 앞 대화의 조회를 다시 부르게 둔다. */
    private static final Pattern Q_BACKREF = Pattern.compile("아까|방금|앞에서|위에서|그거|그것|그건|그게|말한|말했던|얘기한");
    /** 최신 기록부터 보라는 말. "최근 문서" 의 "최근" 은 종류 이름이라 뺀다. */
    private static final Pattern Q_NEWEST = Pattern.compile(
            "최신|최근\\s*순|가장\\s*최근|제일\\s*최근|최근(에|에\\s*한|\\s*것|\\s*거)|마지막|늦게|latest|newest");
    private static final Pattern Q_AROUND = Pattern.compile("전후|앞뒤|전에|후에|이전|이후|직전|직후|다음에|그\\s*다음|그러고|하고\\s*나서");

    /**
     * 질문에서 날짜 · 도메인 · 은폐 관련 어휘를 찾아 미리 돌릴 도구 호출을 만든다.
     * 작은 모델은 도구를 건너뛰고 집계만 보고 답을 지어내는 일이 잦아서, 근거를
     * 코드가 먼저 찾아 붙인다. 각 항목은 {도구 이름, 인자 JSON}.
     */
    List<String[]> prefetch(String question) {
        List<String[]> out = new ArrayList<>();
        String q = question.toLowerCase(Locale.ROOT);

        // 날짜(+ 시간대 어휘)
        List<LocalDate> dates = new ArrayList<>();
        Matcher m = Q_FULL_DATE.matcher(q);
        while (m.find()) {
            try {
                dates.add(LocalDate.of(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)),
                        Integer.parseInt(m.group(3))));
            } catch (RuntimeException ex) {
                // 날짜가 아님
            }
        }
        if (dates.isEmpty()) {
            m = Q_MONTH_DAY.matcher(q);
            while (m.find()) {
                LocalDate d = resolveYear(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)));
                if (d != null) {
                    dates.add(d);
                }
            }
        }
        String[] hours = dayPart(q);
        // 기타 아티팩트가 있으면 그 시간대의 모든 종류를 한꺼번에 본다(timeline)
        String byTime = others.isEmpty() ? "search_records" : "timeline";

        // "가장 많이 방문한 사이트는?" — 방문 순위. 날짜 · 사이트 이름은 순위의 조건으로 쓰고 따로 조회하지 않는다.
        Map<String, Object> rank = rankRequest(q);
        if (rank != null) {
            if (!dates.isEmpty()) {
                rank.put("time_from", dates.get(0) + " " + hours[0]);
                rank.put("time_to", dates.get(0) + " " + hours[1]);
            }
            String site = firstNamedHost(q);
            if (!site.isEmpty()) {
                rank.put("host", site);
            }
            out.add(new String[]{"top_visited", MiniJson.stringify(rank)});
        }
        // "검색어를 정리해줘" · "다운로드 받은 거 보여줘" — 종류 전체를 묻는 질문. 집계에는 개별 행이 없어
        // 근거 아티팩트가 안 붙으므로 그 종류의 행을 코드가 먼저 조회한다(사이트가 나오면 host_activity 가 맡음).
        String kind = rank == null ? kindListed(q) : null;
        if (kind != null && firstNamedHost(q).isEmpty()) {
            Map<String, Object> k = kind.equals("search")
                    ? MiniJson.obj("limit", 20)
                    : MiniJson.obj("artifact", kind, "order", "desc", "limit", 40);
            if (!dates.isEmpty()) {
                k.put("time_from", dates.get(0) + " " + hours[0]);
                k.put("time_to", dates.get(0) + " " + hours[1]);
            }
            out.add(new String[]{kind.equals("search") ? "search_terms" : "search_records", MiniJson.stringify(k)});
        } else {
            kind = null;
        }
        boolean byKind = rank != null || kind != null;
        for (LocalDate d : byKind ? Collections.<LocalDate>emptyList() : dates.subList(0, Math.min(dates.size(), 3))) {
            out.add(new String[]{byTime, MiniJson.stringify(MiniJson.obj(
                    "time_from", d + " " + hours[0], "time_to", d + " " + hours[1], "limit", 50))});
        }

        // "USB 꽂은 적 있어?" · "CCleaner 실행했어?" — 질문에 이름이 나온 종류(+ 영문 이름이 있으면 키워드).
        // 날짜가 있으면 그날만, "최신순 · 가장 최근" 이면 최신부터(시각순 30건이면 최근 기록이 잘린다).
        boolean newest = Q_NEWEST.matcher(q).find();
        for (String type : others.typesNamedIn(q)) {
            if (out.size() >= 4) {
                break;
            }
            Map<String, Object> a = MiniJson.obj("type", CaseRecord.shortType(type), "limit", 30);
            String kw = keywordFor(q, type);
            if (!kw.isEmpty()) {
                a.put("keyword", kw);
            }
            if (!dates.isEmpty()) {
                a.put("time_from", dates.get(0) + " " + hours[0]);
                a.put("time_to", dates.get(0) + " " + hours[1]);
            }
            if (newest) {
                a.put("order", "desc");
            }
            out.add(new String[]{"search_artifacts", MiniJson.stringify(a)});
        }

        // 도메인
        Set<String> hosts = domainsIn(q);
        for (String h : hosts) {
            if (out.size() >= 4 || rank != null) {
                break;
            }
            out.add(new String[]{"host_activity", MiniJson.stringify(MiniJson.obj("host", h))});
        }

        // 사이트 이름(쿠팡, coupang 등) — 자료에 있는 도메인만
        for (String h : sitesNamedIn(q)) {
            if (out.size() >= 4 || rank != null) {
                break;
            }
            if (!hosts.contains(h)) {
                out.add(new String[]{"host_activity", MiniJson.stringify(MiniJson.obj("host", h))});
            }
        }

        // "메가에서 받고 그 전후로 뭐 했어?" — 그 사이트를 쓴 시간대 앞뒤의 모든 기록.
        // 모델이 사이트를 하나씩 바꿔 가며 찾다가 도구 횟수를 다 쓰는 일을 막는다.
        if (Q_AROUND.matcher(q).find()) {
            List<String> named = new ArrayList<>(hosts);
            for (String h : sitesNamedIn(q)) {
                if (!named.contains(h)) {
                    named.add(h);
                }
            }
            String[] window = named.isEmpty() ? null : aroundWindow(named.get(0));
            if (window != null) {
                out.add(Math.min(out.size(), 1), new String[]{byTime, MiniJson.stringify(MiniJson.obj(
                        "time_from", window[0], "time_to", window[1], "order", "asc", "limit", 50))});
            }
        }

        if (Q_FINDINGS.matcher(q).find()) {
            out.add(new String[]{"get_findings", "{}"});
        }

        // 날짜 · 사이트 · 은폐 어휘가 없는 주제 질문("구직 활동 했어?") — 뜻이 가까운 기록을 먼저 찾는다
        SemanticIndex sem = semantic;
        if (out.isEmpty() && sem != null && sem.ready() && question.trim().length() >= 4
                && !Q_OVERVIEW.matcher(q).find() && !Q_BACKREF.matcher(q).find()) {
            out.add(new String[]{"semantic_search", MiniJson.stringify(MiniJson.obj("query", question.trim()))});
        }
        return out.size() > 5 ? new ArrayList<>(out.subList(0, 5)) : out;
    }

    /** 질문에 적힌 도메인(파일 이름처럼 보이는 것은 뺀다). */
    private static Set<String> domainsIn(String q) {
        Set<String> hosts = new LinkedHashSet<>();
        Matcher m = Q_DOMAIN.matcher(q);
        while (m.find()) {
            String h = WebRecord.normalizeHost(m.group(1));
            if (!h.matches(".*\\.(exe|zip|7z|rar|pdf|docx?|xlsx?|pptx?|txt|jpg|png|dll|msi)$")) {
                hosts.add(h);
            }
        }
        return hosts;
    }

    /** 질문에 적힌 도메인, 없으면 이름이 나온 사이트(쿠팡 → coupang.com). 없으면 "". */
    private String firstNamedHost(String q) {
        Set<String> d = domainsIn(q);
        if (!d.isEmpty()) {
            return d.iterator().next();
        }
        List<String> s = sitesNamedIn(q);
        return s.isEmpty() ? "" : s.get(0);
    }

    private static final Pattern Q_RANK = Pattern.compile("가장|제일|최다|자주|많이|상위|순위|랭킹|빈도|top|most");
    /** 방문을 묻는 말. 순위 어휘만으로는 검색어 · 다운로드 순위와 구별이 안 된다. */
    private static final Pattern Q_VISIT = Pattern.compile(
            "방문|접속|들어가|들어간|들어갔|갔|간\\s*곳|가\\s*본|본\\s*곳|들른|사이트|도메인|페이지|링크|url|주소|어디|site|domain|page|link");
    /** 방문 순위가 아닌 다른 순위(검색어 · 다운로드 · 쿠키 · 시간대 …). */
    private static final Pattern Q_RANK_OTHER = Pattern.compile(
            "검색어|검색한|다운로드|다운\\s*받|받은|쿠키|북마크|즐겨\\s*찾기|캐시|시간대|요일|몇\\s*시|날짜|언제|프로그램|실행");
    private static final Pattern Q_UNIT_DOMAIN = Pattern.compile("도메인|domain");
    private static final Pattern Q_UNIT_PAGE = Pattern.compile("사이트|페이지|링크|url|주소|site|page|link");
    private static final Pattern Q_TOP_N = Pattern.compile("(?:top|상위)\\s*(\\d{1,2})|(\\d{1,2})\\s*(?:개|곳|위|군데)");

    /**
     * 방문 순위 질문이면 top_visited 인자(unit · limit), 아니면 null.
     * "도메인" 만 나오면 domain, "사이트 · 페이지 · 링크 · URL" 만 나오면 page, 둘 다이거나 둘 다 없으면 both.
     */
    static Map<String, Object> rankRequest(String q) {
        if (!Q_RANK.matcher(q).find() || !Q_VISIT.matcher(q).find() || Q_RANK_OTHER.matcher(q).find()) {
            return null;
        }
        boolean domain = Q_UNIT_DOMAIN.matcher(q).find();
        boolean page = Q_UNIT_PAGE.matcher(q).find();
        String unit = domain == page ? "both" : domain ? "domain" : "page";
        int limit = 10;
        Matcher m = Q_TOP_N.matcher(q);
        if (m.find()) {
            limit = Integer.parseInt(m.group(1) != null ? m.group(1) : m.group(2));
        }
        return MiniJson.obj("unit", unit, "limit", Math.max(1, Math.min(30, limit)));
    }

    private static final Pattern Q_KIND_SEARCH = Pattern.compile("검색어|검색\\s*기록|검색\\s*내역|검색한|검색했");
    private static final Pattern Q_KIND_DOWNLOAD = Pattern.compile("다운로드|다운\\s*받|내려\\s*받|받은\\s*파일");
    private static final Pattern Q_KIND_BOOKMARK = Pattern.compile("북마크|즐겨\\s*찾기");
    /** 종류 전체를 보여 달라는 말(정리 · 목록 · 뭐 · 많이 …). "다운로드한 적 있어?" 같은 예/아니오 질문은 뺀다. */
    private static final Pattern Q_LIST = Pattern.compile(
            "정리|요약|목록|리스트|보여|알려|뭐|무엇|어떤|어떻게|전부|모두|전체|많이|자주|순위|상위|주로|살펴|분석");

    /** "검색어를 정리해줘" → search, "다운로드 목록" → download, "북마크 보여줘" → bookmark. 아니면 null. */
    static String kindListed(String q) {
        if (!Q_LIST.matcher(q).find()) {
            return null;
        }
        if (Q_KIND_SEARCH.matcher(q).find()) {
            return "search";
        }
        if (Q_KIND_DOWNLOAD.matcher(q).find()) {
            return "download";
        }
        if (Q_KIND_BOOKMARK.matcher(q).find()) {
            return "bookmark";
        }
        return null;
    }

    private static final Pattern Q_WORD = Pattern.compile("[a-z0-9][a-z0-9._-]{2,}");

    /** 질문 속 영문 · 숫자 낱말 중 그 종류의 행에 실제로 나오는 것(예: ccleaner). 없으면 "". */
    private String keywordFor(String q, String type) {
        Matcher m = Q_WORD.matcher(q);
        while (m.find()) {
            String w = m.group();
            if (w.equals("usb") || w.equals("lnk") || w.equals("gps") || w.equals("sms") || w.equals("rdp")) {
                continue; // 종류 이름 자체
            }
            for (CaseRecord r : others.records) {
                if (r.type.equals(type) && r.contains(w)) {
                    return w;
                }
            }
        }
        return "";
    }

    /** 그 호스트 기록의 처음 · 마지막 시각 앞뒤 30분(현지 시각 "yyyy-MM-dd HH:mm"). 기록이 없으면 null. */
    private String[] aroundWindow(String host) {
        long first = Long.MAX_VALUE;
        long last = Long.MIN_VALUE;
        for (WebRecord r : records) {
            if (r.time > 0 && WebRecord.hostMatches(r.host, host)) {
                first = Math.min(first, r.time);
                last = Math.max(last, r.time);
            }
        }
        if (first == Long.MAX_VALUE) {
            return null;
        }
        DateTimeFormatter f = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
        return new String[]{
            Instant.ofEpochSecond(first - 1800).atZone(zone).format(f),
            Instant.ofEpochSecond(last + 1860).atZone(zone).format(f)};
    }

    /** 흔한 서비스의 한글 이름. 값은 도메인의 첫 이름표(coupang.com → coupang). */
    private static final String[][] SITE_ALIASES = {
        {"쿠팡", "coupang"}, {"네이버", "naver"}, {"구글", "google"}, {"유튜브", "youtube"},
        {"깃허브", "github"}, {"메가", "mega"}, {"카카오", "kakao"},
        {"페이스북", "facebook"}, {"인스타그램", "instagram"}, {"트위터", "twitter"}, {"텔레그램", "telegram"},
        {"드롭박스", "dropbox"}, {"원드라이브", "onedrive"}, {"구글 드라이브", "drive.google"},
        {"디스코드", "discord"}, {"넷플릭스", "netflix"}, {"아마존", "amazon"}, {"지메일", "mail.google"},
        {"토렌트", "torrent"}, {"위키", "wikipedia"}, {"챗지피티", "chatgpt"}, {"슬랙", "slack"},
    };

    /**
     * 질문에 이름이 나온 사이트 중 자료에 있는 도메인(방문 많은 순, 최대 3개). 질문에 도메인을 그대로 적었으면 그 부분은
     * 이름으로 보지 않는다 — "news.naver.com" 의 "naver" 로 blog.naver.com 같은 다른 호스트까지 따로 조회하지 않게.
     */
    private List<String> sitesNamedIn(String question) {
        String q = Q_DOMAIN.matcher(question).replaceAll(" ");
        Set<String> labels = new LinkedHashSet<>();
        for (String[] a : SITE_ALIASES) {
            if (q.contains(a[0])) {
                labels.add(a[1]);
            }
        }
        Map<String, Integer> visits = new HashMap<>();
        for (WebRecord r : records) {
            if (!r.host.isEmpty()) {
                visits.merge(r.host, r.kind == WebRecord.Kind.HISTORY ? 1 : 0, Integer::sum);
            }
        }
        List<String> out = new ArrayList<>();
        for (String host : visits.keySet()) {
            String[] parts = host.split("\\.");
            String label = parts.length >= 2 ? parts[parts.length - 2] : host;
            boolean named = label.length() >= 4 && q.contains(label);
            for (String l : labels) {
                named |= l.contains(".") ? host.startsWith(l) : label.equals(l);
            }
            if (named) {
                out.add(host);
            }
        }
        // 같은 사이트의 하위 도메인이 여럿이면 등록 도메인 하나로 묶는다(host_activity 가 하위까지 센다)
        out.removeIf(h -> out.stream().anyMatch(o -> !o.equals(h) && h.endsWith("." + o)));
        out.sort((x, y) -> Integer.compare(visits.get(y), visits.get(x)));
        return out.size() > 3 ? out.subList(0, 3) : out;
    }

    /** "3월 11일" 의 연도: 그 날짜에 기록이 있는 해, 없으면 마지막 기록의 해. */
    private LocalDate resolveYear(int month, int day) {
        Set<Integer> years = new TreeSet<>(Collections.reverseOrder());
        long lastTime = digest.lastTime;
        List<Long> times = new ArrayList<>();
        records.forEach(r -> times.add(r.time));
        others.records.forEach(r -> times.add(r.time));
        for (long t : times) {
            if (t > 0) {
                LocalDate d = Instant.ofEpochSecond(t).atZone(zone).toLocalDate();
                if (d.getMonthValue() == month && d.getDayOfMonth() == day) {
                    years.add(d.getYear());
                }
                lastTime = Math.max(lastTime, t);
            }
        }
        int year;
        if (!years.isEmpty()) {
            year = years.iterator().next();
        } else if (lastTime > 0) {
            year = Instant.ofEpochSecond(lastTime).atZone(zone).getYear();
        } else {
            return null;
        }
        try {
            return LocalDate.of(year, month, day);
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static String[] dayPart(String q) {
        if (q.contains("새벽")) {
            return new String[]{"00:00", "05:59"};
        }
        if (q.contains("아침") || q.contains("오전")) {
            return new String[]{"05:00", "11:59"};
        }
        if (q.contains("오후") || q.contains("낮")) {
            return new String[]{"12:00", "17:59"};
        }
        if (q.contains("저녁") || q.contains("밤")) {
            return new String[]{"18:00", "23:59"};
        }
        return new String[]{"00:00", "23:59"};
    }

    // ------------------------------------------------------------ 도구

    List<Object> toolDefinitions() {
        List<Object> kinds = MiniJson.arr("any", "history", "search", "download", "cookie", "bookmark", "cache");
        List<Object> tools = MiniJson.arr(
                tool("search_records",
                        "Search browser artifact rows (visits, search queries, downloads, cookies, bookmarks). "
                        + "Use it to verify specific sites, keywords, file downloads or time ranges before answering. "
                        + "Returns matching rows sorted by time and the total match count.",
                        MiniJson.obj(
                                "artifact", MiniJson.obj("type", "string", "enum", kinds,
                                        "description", "Artifact type to search. Default any."),
                                "keyword", MiniJson.obj("type", "string", "description",
                                        "Case-insensitive text to find in URL, title, search term, cookie name or file path."),
                                "host", MiniJson.obj("type", "string", "description",
                                        "Domain such as example.com. Subdomains also match."),
                                "time_from", MiniJson.obj("type", "string", "description",
                                        "Inclusive start, e.g. 2024-03-01 or 2024-03-01 13:00."),
                                "time_to", MiniJson.obj("type", "string", "description",
                                        "Inclusive end, e.g. 2024-03-31 or 2024-03-01 18:00."),
                                "order", MiniJson.obj("type", "string", "enum", MiniJson.arr("asc", "desc"),
                                        "description", "asc = oldest first, desc = newest first. Omit to sample evenly over the whole period (first and last rows included) when there are more matches than limit."),
                                "limit", MiniJson.obj("type", "integer", "description", "Rows to return, 1-50. Default 20.")),
                        MiniJson.arr()),
                tool("host_activity",
                        "Summarize everything recorded for one domain across all artifact types: counts, first and last "
                        + "time, sample titles, search terms and downloaded files. Also tells whether the domain is missing "
                        + "from the visit history while present elsewhere. Includes rows hidden as background traffic (ads/trackers, CDN, system updates).",
                        MiniJson.obj("host", MiniJson.obj("type", "string", "description", "Domain such as example.com.")),
                        MiniJson.arr("host")),
                tool("top_visited",
                        "Rank the most visited places from the visit history, with visit counts and first/last visit "
                        + "time. unit=domain ranks registrable domains (naver.com, subdomains summed), unit=page ranks "
                        + "sites/pages by full URL (link), unit=both returns both lists. Use domain when the user says "
                        + "'도메인', page when the user says '사이트', '페이지', '링크' or 'URL', both when unclear.",
                        MiniJson.obj(
                                "unit", MiniJson.obj("type", "string", "enum", MiniJson.arr("domain", "page", "both"),
                                        "description", "Ranking unit. Default both."),
                                "host", MiniJson.obj("type", "string", "description",
                                        "Only count visits to this domain and its subdomains, e.g. naver.com."),
                                "time_from", MiniJson.obj("type", "string", "description",
                                        "Inclusive start, e.g. 2024-03-01 or 2024-03-01 13:00."),
                                "time_to", MiniJson.obj("type", "string", "description",
                                        "Inclusive end, e.g. 2024-03-31 or 2024-03-01 18:00."),
                                "limit", MiniJson.obj("type", "integer", "description", "Entries per list, 1-30. Default 10.")),
                        MiniJson.arr()),
                tool("search_terms",
                        "List the search queries the user typed, each unique query once with how many times it was "
                        + "searched and the first/last time, most frequent first. Use it to summarize or rank search terms.",
                        MiniJson.obj(
                                "keyword", MiniJson.obj("type", "string", "description",
                                        "Only queries containing this text."),
                                "time_from", MiniJson.obj("type", "string", "description",
                                        "Inclusive start, e.g. 2024-03-01 or 2024-03-01 13:00."),
                                "time_to", MiniJson.obj("type", "string", "description",
                                        "Inclusive end, e.g. 2024-03-31 or 2024-03-01 18:00."),
                                "limit", MiniJson.obj("type", "integer", "description", "Queries to return, 1-50. Default 20.")),
                        MiniJson.arr()),
                tool("get_findings",
                        "Return the deterministic anti-forensic rule engine report (cleaner tools, cross-artifact mismatches, "
                        + "long inactivity gaps) with the alternative benign explanation of each finding.",
                        MiniJson.obj(), MiniJson.arr()));
        if (!others.isEmpty()) {
            tools.add(tool("search_artifacts",
                    "Search non-browser artifacts listed in [기타 아티팩트] (program runs, USB devices, installed "
                    + "programs, recent documents, e-mail, messages, keyword hits and any other type in the case). "
                    + "Returns matching rows sorted by time with all their attributes, the total count and the count "
                    + "per type.",
                    MiniJson.obj(
                            "type", MiniJson.obj("type", "string", "description",
                                    "Type name from [기타 아티팩트] such as prog_run or device_attached. Default any."),
                            "keyword", MiniJson.obj("type", "string", "description",
                                    "Case-insensitive text to find in any attribute value or the source file path."),
                            "time_from", MiniJson.obj("type", "string", "description",
                                    "Inclusive start, e.g. 2024-03-01 or 2024-03-01 13:00."),
                            "time_to", MiniJson.obj("type", "string", "description",
                                    "Inclusive end, e.g. 2024-03-31 or 2024-03-01 18:00."),
                            "order", MiniJson.obj("type", "string", "enum", MiniJson.arr("asc", "desc"),
                                    "description", "asc = oldest first, desc = newest first. Omit to sample evenly over the whole period (first and last rows included) when there are more matches than limit."),
                            "limit", MiniJson.obj("type", "integer", "description", "Rows to return, 1-50. Default 20.")),
                    MiniJson.arr()));
            tools.add(tool("timeline",
                    "Everything that happened in a time range across ALL artifact types (browser and non-browser), "
                    + "in time order, with the count per type. Use it for 'what happened around/at/on ...' questions. "
                    + "Cookies and cache are left out. Busy types are sampled so rare events (USB, program runs) still show.",
                    MiniJson.obj(
                            "time_from", MiniJson.obj("type", "string", "description",
                                    "Inclusive start, e.g. 2024-03-11 or 2024-03-11 22:00."),
                            "time_to", MiniJson.obj("type", "string", "description",
                                    "Inclusive end, e.g. 2024-03-11 or 2024-03-11 23:59."),
                            "limit", MiniJson.obj("type", "integer", "description", "Rows to return, 1-50. Default 40.")),
                    MiniJson.arr("time_from", "time_to")));
        }
        if (semantic != null) {
            List<Object> semKinds = MiniJson.arr("any", "history", "search", "download", "bookmark");
            if (!others.isEmpty()) {
                semKinds.add("other");
            }
            tools.add(tool("semantic_search",
                    "Find records whose meaning is close to a topic or question, even when they share no "
                    + "keyword (e.g. 'job hunting' finds jobkorea.co.kr, 'file wiping tools' finds CCleaner). "
                    + "Covers visits, search queries, downloads and bookmarks"
                    + (others.isEmpty() ? "" : ", and non-browser artifacts (artifact=other)")
                    + ". Returns candidates ranked by similarity, not a complete list: confirm counts and times with "
                    + (others.isEmpty() ? "search_records or host_activity." : "search_records, host_activity or search_artifacts."),
                    MiniJson.obj(
                            "query", MiniJson.obj("type", "string", "description",
                                    "Topic or question in natural language, any language."),
                            "artifact", MiniJson.obj("type", "string",
                                    "enum", semKinds,
                                    "description", "Artifact type. Default any."),
                            "limit", MiniJson.obj("type", "integer", "description", "Candidates to return, 1-30. Default 15.")),
                    MiniJson.arr("query")));
        }
        return tools;
    }

    private static Map<String, Object> tool(String name, String desc, Map<String, Object> props, List<Object> required) {
        Map<String, Object> params = MiniJson.obj("type", "object", "properties", props);
        if (!required.isEmpty()) {
            params.put("required", required);
        }
        return MiniJson.obj("type", "function",
                "function", MiniJson.obj("name", name, "description", desc, "parameters", params));
    }

    @SuppressWarnings("unchecked")
    String runTool(String name, String argsJson) {
        Map<String, Object> args;
        try {
            Object v = argsJson == null || argsJson.trim().isEmpty() ? null : MiniJson.parse(argsJson);
            args = v instanceof Map ? (Map<String, Object>) v : MiniJson.obj();
        } catch (RuntimeException ex) {
            args = MiniJson.obj();
        }
        switch (name) {
            case "search_records":
                return searchRecords(args);
            case "host_activity":
                return hostActivity(args);
            case "top_visited":
                return topVisited(args);
            case "search_terms":
                return searchTerms(args);
            case "get_findings":
                findings.forEach(f -> f.rows.forEach(this::show));
                return clip(report() + "\n" + digest.detectionMaterial(), TOOL_RESULT_LIMIT);
            case "semantic_search":
                return semanticSearch(args);
            case "search_artifacts":
                return others.isEmpty() ? "Error: 브라우저 밖 아티팩트가 없습니다." : searchArtifacts(args);
            case "timeline":
                return timeline(args);
            default:
                return "Error: unknown tool '" + name + "'.";
        }
    }

    private static String str(Map<String, Object> m, String k) {
        Object v = m.get(k);
        return v == null ? "" : String.valueOf(v).trim();
    }

    /** "2024-03-01" · "2024-03-01 13:00" → epoch 초. end=true 면 그 단위의 끝. 못 읽으면 null. */
    private Long parseTime(String s, boolean end) {
        if (s.isEmpty()) {
            return null;
        }
        Matcher m = TIME_ARG.matcher(s.trim());
        if (!m.matches()) {
            return null;
        }
        try {
            LocalDate d = LocalDate.of(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)),
                    Integer.parseInt(m.group(3)));
            LocalDateTime t;
            if (m.group(4) == null) {
                t = end ? d.atTime(23, 59, 59) : d.atStartOfDay();
            } else {
                int h = Integer.parseInt(m.group(4));
                if (m.group(5) == null) {
                    t = d.atTime(h, end ? 59 : 0, end ? 59 : 0);
                } else {
                    int mi = Integer.parseInt(m.group(5));
                    int se = m.group(6) == null ? (end ? 59 : 0) : Integer.parseInt(m.group(6));
                    t = d.atTime(h, mi, se);
                }
            }
            return t.atZone(zone).toEpochSecond();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private String searchRecords(Map<String, Object> args) {
        String artifact = str(args, "artifact").toLowerCase(Locale.ROOT);
        if (artifact.isEmpty()) {
            artifact = "any";
        }
        WebRecord.Kind kind = WebRecord.Kind.fromKey(artifact);
        if (!"any".equals(artifact) && kind == null) {
            artifact = "any";
        }
        String keyword = str(args, "keyword").toLowerCase(Locale.ROOT);
        String host = WebRecord.normalizeHost(str(args, "host"));
        String fromArg = str(args, "time_from");
        String toArg = str(args, "time_to");
        Long from = parseTime(fromArg, false);
        Long to = parseTime(toArg, true);
        if ((!fromArg.isEmpty() && from == null) || (!toArg.isEmpty() && to == null)) {
            return "Error: time_from / time_to 는 2024-03-01 또는 2024-03-01 13:00 형식으로 주세요.";
        }
        String order = str(args, "order").toLowerCase(Locale.ROOT);
        int limit = DEFAULT_LIMIT;
        Object l = args.get("limit");
        if (l instanceof Number) {
            limit = ((Number) l).intValue();
        }
        limit = Math.max(1, Math.min(MAX_LIMIT, limit));

        java.util.function.Predicate<WebRecord> match = r -> (kind == null || r.kind == kind)
                && WebRecord.hostMatches(r.host, host)
                && (keyword.isEmpty() || (r.url + "\n" + WebRecord.readable(r.url) + "\n" + r.text + "\n" + r.host)
                        .toLowerCase(Locale.ROOT).contains(keyword))
                && (from == null && to == null
                        || r.time > 0 && (from == null || r.time >= from) && (to == null || r.time <= to));
        List<WebRecord> hits = new ArrayList<>();
        for (WebRecord r : records) {
            if (match.test(r)) {
                hits.add(r);
            }
        }
        // 도메인을 지정했으면 백그라운드 기록으로 숨긴 그 도메인의 행도 다시 읽어 합친다
        String hiddenNote = "";
        if (!host.isEmpty()) {
            List<HiddenWeb.Group> gs = hiddenFor(host, kind);
            int hiddenTotal = gs.stream().mapToInt(g -> g.count).sum();
            if (hiddenTotal > 0) {
                String[] err = new String[1];
                List<WebRecord> back = refetch(gs, HIDDEN_FETCH_MAX, err);
                int before = hits.size();
                back.stream().filter(match).forEach(hits::add);
                hits.sort(Comparator.comparingLong((WebRecord r) -> r.time <= 0 ? Long.MAX_VALUE : r.time));
                hiddenNote = err[0] != null
                        ? "참고: 백그라운드 기록으로 숨긴 " + hiddenTotal + "건을 다시 읽지 못했습니다(" + err[0] + ").\n"
                        : "참고: 백그라운드 기록 · 상한 초과로 숨겼던 " + hiddenTotal + "건 중 " + back.size() + "건을 다시 읽어 "
                                + (hits.size() - before) + "건을 합쳤습니다.\n";
            }
        } else if (hidden != null && (kind == null ? hidden.total() : hidden.count(kind)) > 0) {
            hiddenNote = "참고: 백그라운드 기록 · 상한 초과로 숨긴 웹 기록 " + (kind == null ? hidden.total() : hidden.count(kind))
                    + "건은 이 검색에 들어가지 않았습니다. host 를 지정하면 다시 읽어 찾습니다.\n";
        }
        StringBuilder o = new StringBuilder("일치 ").append(hits.size()).append("건");
        if (hits.isEmpty()) {
            return o.append(". 조건: ").append(conditions(artifactLabel(artifact), keyword, host, fromArg, toArg))
                    .append('\n').append(hiddenNote).toString();
        }
        return clip(listRows(o, hits, order, limit, r -> r.time, this::formatRecord) + hiddenNote,
                TOOL_RESULT_LIMIT + 300);
    }

    private String formatRecord(int n, WebRecord r) {
        StringBuilder o = new StringBuilder();
        o.append(n).append(". [").append(r.kind.label).append("] ").append(r.time > 0 ? digest.time(r.time) : "(시각 없음)");
        if (!r.browser.isEmpty()) {
            o.append(" | ").append(r.browser);
        }
        if (!r.user.isEmpty()) {
            o.append(" | user ").append(r.user);
        }
        if (!r.host.isEmpty()) {
            o.append(" | ").append(r.host);
        }
        if (!r.text.isEmpty()) {
            o.append(" | ").append(clip(r.text, 120));
        }
        if (!r.url.isEmpty()) {
            o.append(" | ").append(clip(WebRecord.readable(r.url), 160));
        }
        if (!r.extra.isEmpty()) {
            o.append(" | ").append(clip(r.extra, 80));
        }
        return o.append('\n').toString();
    }

    private String semanticSearch(Map<String, Object> args) {
        SemanticIndex sem = semantic;
        if (sem == null) {
            return "Error: RAG를 쓸 수 없습니다. search_records 의 keyword 로 찾으세요.";
        }
        if (!sem.ready()) {
            return "RAG 색인을 만드는 중입니다(" + sem.progressText() + "). 지금은 search_records 의 keyword 로 찾으세요.";
        }
        String query = str(args, "query");
        if (query.isEmpty()) {
            return "Error: query 를 주세요.";
        }
        String artifact = str(args, "artifact").toLowerCase(Locale.ROOT);
        WebRecord.Kind webKind = WebRecord.Kind.fromKey(artifact);
        String kind = "other".equals(artifact) ? "other" : webKind == null ? null : webKind.key;
        int limit = 15;
        if (args.get("limit") instanceof Number) {
            limit = ((Number) args.get("limit")).intValue();
        }
        limit = Math.max(1, Math.min(30, limit));
        List<SemanticIndex.Hit> hits;
        try {
            hits = sem.search(query, kind, limit);
        } catch (java.io.IOException ex) {
            return "Error: RAG 실패(" + ex.getMessage() + "). search_records 로 찾으세요.";
        }
        StringBuilder o = new StringBuilder("RAG 검색 \"").append(clip(query, 60)).append("\" — 뜻이 가까운 기록 ")
                .append(hits.size()).append("종. 비슷한 것 위주의 후보이며 전부가 아닙니다. "
                        + "건수·시각은 search_records·host_activity").append(others.isEmpty() ? "" : "·search_artifacts")
                .append(" 로 확인하세요.\n");
        if (sem.totalDocs() > sem.size()) {
            o.append("(색인은 서로 다른 기록 ").append(sem.totalDocs()).append("종 중 ").append(sem.size())
                    .append("종만 고르게 추려 만들었습니다. 못 찾았다고 없다고 단정하지 마세요.)\n");
        }
        int n = 0;
        for (SemanticIndex.Hit h : hits) {
            int[] rs = sem.rows(h.doc);
            if (sem.isOther(rs[0])) {
                String line = semanticOtherLine(++n, h, sem, rs);
                if (o.length() + line.length() > TOOL_RESULT_LIMIT) {
                    break;
                }
                o.append(line);
                continue;
            }
            WebRecord r = records.get(rs[0]);
            long first = 0;
            long last = 0;
            for (int i : rs) {
                show(records.get(i));
                long t = records.get(i).time;
                if (t > 0) {
                    first = first == 0 ? t : Math.min(first, t);
                    last = Math.max(last, t);
                }
            }
            StringBuilder line = new StringBuilder();
            line.append(++n).append(". (").append(String.format(Locale.ROOT, "%.2f", h.score)).append(") [")
                    .append(r.kind.label).append("] ").append(rs.length).append("건");
            if (first > 0) {
                line.append(' ').append(digest.time(first));
                if (last != first) {
                    line.append(" ~ ").append(digest.time(last));
                }
            }
            if (!r.host.isEmpty()) {
                line.append(" | ").append(r.host);
            }
            if (!r.text.isEmpty()) {
                line.append(" | ").append(clip(r.text, 100));
            }
            if (!r.url.isEmpty()) {
                line.append(" | ").append(clip(WebRecord.readable(r.url), 140));
            }
            line.append('\n');
            if (o.length() + line.length() > TOOL_RESULT_LIMIT) {
                break;
            }
            o.append(line);
        }
        if (hits.isEmpty()) {
            o.append("뜻이 가까운 기록을 찾지 못했습니다. 키워드로 search_records 를 써 보세요.\n");
        }
        return o.toString();
    }

    /** RAG 결과 중 브라우저 밖 아티팩트 한 줄. */
    private String semanticOtherLine(int n, SemanticIndex.Hit h, SemanticIndex sem, int[] rs) {
        CaseRecord r = others.records.get(sem.otherIndex(rs[0]));
        long first = 0;
        long last = 0;
        for (int i : rs) {
            show(others.records.get(sem.otherIndex(i)));
            long t = others.records.get(sem.otherIndex(i)).time;
            if (t > 0) {
                first = first == 0 ? t : Math.min(first, t);
                last = Math.max(last, t);
            }
        }
        StringBuilder line = new StringBuilder();
        line.append(n).append(". (").append(String.format(Locale.ROOT, "%.2f", h.score)).append(") [")
                .append(r.label).append("] ").append(rs.length).append("건");
        if (first > 0) {
            line.append(' ').append(digest.time(first));
            if (last != first) {
                line.append(" ~ ").append(digest.time(last));
            }
        }
        String doc = sem.doc(h.doc);
        line.append(" | ").append(clip(doc.substring(doc.indexOf(": ") + 2), 160));
        if (!r.source.isEmpty()) {
            line.append(" | 원본 ").append(clip(r.sourceName(), 80));
        }
        return line.append('\n').toString();
    }

    /**
     * 도구 인자의 종류 이름(history · prog_run · "Run Programs" 등)을 Autopsy 트리에 보이는 이름으로.
     * 비었거나 any 면 "전체", 케이스에 없는 이름이면 받은 그대로.
     */
    String artifactLabel(String arg) {
        String a = arg == null ? "" : arg.trim();
        String lower = a.toLowerCase(Locale.ROOT);
        if (lower.isEmpty() || lower.equals("any") || lower.equals("all")) {
            return "전체";
        }
        if (lower.equals("other")) {
            return "브라우저 밖 아티팩트";
        }
        WebRecord.Kind k = WebRecord.Kind.fromKey(lower);
        if (k != null) {
            return k.label;
        }
        Set<String> types = others.typesFor(a);
        if (types == null || types.isEmpty()) {
            return a;
        }
        List<String> labels = new ArrayList<>();
        for (OtherArtifacts.TypeStat st : others.stats) {
            if (types.contains(st.type)) {
                labels.add(st.label);
            }
        }
        return String.join(" · ", labels);
    }

    /** 일치 0건일 때 보여 줄 조건(Autopsy 이름 · 우리말). */
    private static String conditions(String kind, String keyword, String host, String from, String to) {
        StringBuilder b = new StringBuilder("종류 ").append(kind);
        if (!keyword.isEmpty()) {
            b.append(", 키워드 ").append(keyword);
        }
        if (!host.isEmpty()) {
            b.append(", 사이트 ").append(host);
        }
        if (!from.isEmpty() || !to.isEmpty()) {
            b.append(", 기간 ").append(from.isEmpty() ? "처음" : from).append(" ~ ").append(to.isEmpty() ? "끝" : to);
        }
        return b.toString();
    }

    private int limitArg(Map<String, Object> args, int def) {
        int limit = def;
        if (args.get("limit") instanceof Number) {
            limit = ((Number) args.get("limit")).intValue();
        }
        return Math.max(1, Math.min(MAX_LIMIT, limit));
    }

    private String searchArtifacts(Map<String, Object> args) {
        String typeArg = str(args, "type");
        Set<String> types = others.typesFor(typeArg);
        if (types != null && types.isEmpty()) {
            StringBuilder b = new StringBuilder("'").append(typeArg).append("' 에 맞는 종류가 없습니다. 있는 종류: ");
            others.stats.stream().limit(40).forEach(st -> b.append(st.label).append(" (")
                    .append(CaseRecord.shortType(st.type)).append("), "));
            b.setLength(b.length() - 2);
            return b.append('\n').toString();
        }
        String keyword = str(args, "keyword").toLowerCase(Locale.ROOT);
        String fromArg = str(args, "time_from");
        String toArg = str(args, "time_to");
        Long from = parseTime(fromArg, false);
        Long to = parseTime(toArg, true);
        if ((!fromArg.isEmpty() && from == null) || (!toArg.isEmpty() && to == null)) {
            return "Error: time_from / time_to 는 2024-03-01 또는 2024-03-01 13:00 형식으로 주세요.";
        }
        String order = str(args, "order").toLowerCase(Locale.ROOT);
        int limit = limitArg(args, DEFAULT_LIMIT);

        List<CaseRecord> hits = new ArrayList<>();
        Map<String, Integer> perType = new LinkedHashMap<>();
        for (CaseRecord r : others.records) {
            if (types != null && !types.contains(r.type)) {
                continue;
            }
            if (!r.contains(keyword)) {
                continue;
            }
            if ((from != null || to != null)
                    && (r.time <= 0 || (from != null && r.time < from) || (to != null && r.time > to))) {
                continue;
            }
            hits.add(r);
            perType.merge(r.label, 1, Integer::sum);
        }
        StringBuilder o = new StringBuilder("일치 ").append(hits.size()).append("건");
        if (hits.isEmpty()) {
            return o.append(". 조건: ").append(conditions(artifactLabel(typeArg), keyword, "", fromArg, toArg))
                    .append('\n').toString();
        }
        if (perType.size() > 1) {
            o.append(" (종류별 ");
            perType.forEach((k, v) -> o.append(k).append(' ').append(v).append(" · "));
            o.setLength(o.length() - 3);
            o.append(')');
        }
        return listRows(o, hits, order, limit, r -> r.time, others::format);
    }

    /**
     * 한 시간대의 모든 아티팩트(쿠키 · 캐시 빼고). 많은 종류(방문 기록 등)가 드문 사건(USB · 실행)을 밀어내지 않도록
     * 종류마다 몫을 나눠 고르게 추린 뒤 시각순으로 보여 준다.
     */
    private String timeline(Map<String, Object> args) {
        String fromArg = str(args, "time_from");
        String toArg = str(args, "time_to");
        Long from = parseTime(fromArg, false);
        Long to = parseTime(toArg, true);
        if (from == null || to == null) {
            return "Error: time_from 과 time_to 를 2024-03-01 또는 2024-03-01 13:00 형식으로 주세요.";
        }
        int limit = limitArg(args, 40);
        Map<String, List<Object>> groups = new LinkedHashMap<>(); // 종류 → 행(시각순)
        for (WebRecord r : records) {
            if (r.kind != WebRecord.Kind.COOKIE && r.kind != WebRecord.Kind.CACHE
                    && r.time >= from && r.time <= to) {
                groups.computeIfAbsent(r.kind.label, k -> new ArrayList<>()).add(r);
            }
        }
        for (CaseRecord r : others.records) {
            if (r.time > 0 && r.time >= from && r.time <= to) {
                groups.computeIfAbsent(r.label, k -> new ArrayList<>()).add(r);
            }
        }
        int total = groups.values().stream().mapToInt(List::size).sum();
        StringBuilder o = new StringBuilder(fromArg).append(" ~ ").append(toArg).append(" 전체 ").append(total).append("건");
        if (total == 0) {
            return o.append(" — 이 시간대에는 기록이 없습니다(쿠키 · 캐시 제외).\n").toString();
        }
        o.append(" (종류별 ");
        groups.entrySet().stream().sorted((x, y) -> Integer.compare(y.getValue().size(), x.getValue().size()))
                .forEach(e -> o.append(e.getKey()).append(' ').append(e.getValue().size()).append(" · "));
        o.setLength(o.length() - 3);
        o.append(")\n");

        // 작은 종류부터 몫을 채우고 남는 몫을 큰 종류에 넘긴다
        List<List<Object>> bySize = new ArrayList<>(groups.values());
        bySize.sort(Comparator.comparingInt(List::size));
        List<Object> picked = new ArrayList<>();
        int left = limit;
        for (int g = 0; g < bySize.size(); g++) {
            List<Object> rows = bySize.get(g);
            int quota = Math.min(rows.size(), left / (bySize.size() - g));
            for (int i = 0; i < quota; i++) {
                picked.add(rows.get((int) ((long) i * rows.size() / quota)));
            }
            left -= quota;
        }
        picked.sort(Comparator.comparingLong(x -> x instanceof WebRecord ? ((WebRecord) x).time : ((CaseRecord) x).time));
        if (picked.size() < total) {
            o.append("시각순 ").append(picked.size()).append("건 표시(많은 종류는 고르게 추림 — 자세히는 search_records · "
                    + "search_artifacts 에 시간을 좁혀 조회)\n");
        }
        // 결과 한도를 넘으면 건수를 줄여 다시 고른다(뒤쪽 시각이 통째로 잘려 나가지 않게)
        String[] body = fitRows(picked, picked.size(), "even", TOOL_RESULT_LIMIT - o.length(),
                (n, x) -> x instanceof WebRecord ? formatRecord(n, (WebRecord) x) : others.format(n, (CaseRecord) x));
        if (Integer.parseInt(body[0]) < picked.size()) {
            o.append("(결과가 길어 ").append(body[0]).append("건으로 고르게 줄임 — 시간을 좁혀 다시 조회하면 더 자세히)\n");
        }
        return o.append(body[1]).toString();
    }

    // ------------------------------------------------------------ 결과 행 고르기

    /**
     * 보여 줄 행을 고른다(hits 는 시각순). order 가 desc 면 최신부터, asc 면 처음부터 limit 건.
     * 그 밖(지정 안 함)에는 다 보여 줄 수 없을 때 처음 · 마지막 행을 포함해 전체 기간에서 고르게 추린다 —
     * 앞에서부터 자르면 "마지막으로 실행한 때" 같은 답이 결과에 아예 없게 된다.
     */
    static <T> List<T> pickRows(List<T> hits, int limit, String order) {
        int n = hits.size();
        int k = Math.max(0, Math.min(limit, n));
        List<T> out = new ArrayList<>(k);
        if ("desc".equals(order)) {
            for (int i = 0; i < k; i++) {
                out.add(hits.get(n - 1 - i));
            }
        } else if ("asc".equals(order) || k == n) {
            out.addAll(hits.subList(0, k));
        } else if (k == 1) {
            out.add(hits.get(n - 1));
        } else {
            for (int i = 0; i < k; i++) {
                out.add(hits.get((int) ((long) i * (n - 1) / (k - 1))));
            }
        }
        return out;
    }

    /**
     * 고른 행을 글로 만든다. budget 을 넘으면 건수를 줄여 다시 고르고, 실제로 보여 준 행만 근거 후보로 남긴다.
     * 돌려주는 값: {보여 준 건수, 글}.
     */
    private <T> String[] fitRows(List<T> hits, int limit, String order, int budget,
            java.util.function.BiFunction<Integer, T, String> fmt) {
        int want = Math.min(limit, hits.size());
        while (true) {
            List<T> picked = pickRows(hits, want, order);
            StringBuilder b = new StringBuilder();
            int i = 0;
            for (T x : picked) {
                b.append(fmt.apply(++i, x));
            }
            if (b.length() <= budget || want <= 1) {
                picked.forEach(this::show);
                return new String[]{String.valueOf(picked.size()), b.length() <= budget ? b.toString()
                        : clip(b.toString(), Math.max(0, budget - 1)) + "\n"};
            }
            want = Math.min(want - 1, Math.max(1, (int) (want * (double) budget / b.length())));
        }
    }

    /** search_records · search_artifacts 의 결과: 머리글 + (다 못 보여 주면) 전체 분포 요약 + 행. */
    private <T> String listRows(StringBuilder head, List<T> hits, String order, int limit,
            java.util.function.ToLongFunction<T> timeOf, java.util.function.BiFunction<Integer, T, String> fmt) {
        String spread = hits.size() > limit ? spread(hits, timeOf) : "";
        int budget = TOOL_RESULT_LIMIT - head.length() - spread.length() - 80;
        String[] body = fitRows(hits, limit, order, budget, fmt);
        int shown = Integer.parseInt(body[0]);
        String mode = shown == hits.size() ? "시각순" : "desc".equals(order) ? "최신순" : "asc".equals(order) ? "시각순 앞에서부터"
                : "처음 · 마지막을 포함해 고르게 추린";
        head.append(" — ").append(mode).append(' ').append(shown).append("건 표시");
        if (shown < hits.size()) {
            head.append(" (나머지 ").append(hits.size() - shown).append("건은 time_from · time_to 로 좁히거나 order 로 조회)");
        }
        return head.append('\n').append(spread).append(body[1]).toString();
    }

    /** 다 못 보여 줄 때 전체 분포: 처음 · 마지막 시각, 걸친 날 수, 건수가 많은 날. */
    private <T> String spread(List<T> hits, java.util.function.ToLongFunction<T> timeOf) {
        long first = 0;
        long last = 0;
        Map<String, Integer> days = new HashMap<>();
        int noTime = 0;
        for (T x : hits) {
            long t = timeOf.applyAsLong(x);
            if (t <= 0) {
                noTime++;
                continue;
            }
            first = first == 0 ? t : Math.min(first, t);
            last = Math.max(last, t);
            days.merge(digest.time(t).substring(0, 10), 1, Integer::sum);
        }
        StringBuilder b = new StringBuilder("전체 분포: ");
        if (first > 0) {
            b.append(digest.time(first)).append(" ~ ").append(digest.time(last)).append(", ").append(days.size()).append("일에 걸침");
            List<Map.Entry<String, Integer>> top = new ArrayList<>(days.entrySet());
            top.sort((x, y) -> y.getValue() != x.getValue().intValue() ? y.getValue() - x.getValue() : x.getKey().compareTo(y.getKey()));
            b.append(" · 많은 날 ");
            for (int i = 0; i < Math.min(6, top.size()); i++) {
                b.append(i == 0 ? "" : ", ").append(top.get(i).getKey()).append(' ').append(top.get(i).getValue()).append("건");
            }
        }
        if (noTime > 0) {
            b.append(first > 0 ? " · " : "").append("시각 없음 ").append(noTime).append("건");
        }
        return b.append('\n').toString();
    }

    private String hostActivity(Map<String, Object> args) {
        String host = WebRecord.normalizeHost(str(args, "host"));
        if (host.isEmpty()) {
            return "Error: host 를 주세요 (예: example.com).";
        }
        Map<WebRecord.Kind, long[]> stat = new EnumMap<>(WebRecord.Kind.class); // count, first, last
        Map<WebRecord.Kind, Set<String>> samples = new EnumMap<>(WebRecord.Kind.class);
        boolean anyHistory = false;
        for (WebRecord r : records) {
            if (r.kind == WebRecord.Kind.HISTORY) {
                anyHistory = true;
            }
            if (!WebRecord.hostMatches(r.host, host)) {
                continue;
            }
            long[] s = stat.computeIfAbsent(r.kind, k -> new long[3]);
            s[0]++;
            if (r.time > 0) {
                s[1] = s[1] == 0 ? r.time : Math.min(s[1], r.time);
                s[2] = Math.max(s[2], r.time);
            }
            Set<String> sm = samples.computeIfAbsent(r.kind, k -> new LinkedHashSet<>());
            // 예시에는 제목 · 검색어 · 파일 경로와 함께 URL 도 싣는다(주소를 묻는 질문이 많다)
            String url = WebRecord.readable(r.url);
            String sample = r.text.isEmpty() ? url
                    : url.isEmpty() || r.kind == WebRecord.Kind.COOKIE ? r.text : r.text + " | " + url;
            if (!sample.isEmpty() && sm.size() < 8) {
                sm.add(clip(sample, 200));
            }
            if (s[0] <= 50) {
                show(r);
            }
        }
        // 백그라운드 기록 · 상한 초과로 숨긴 행: 건수 · 기간은 전체를 더하고, 예시는 일부를 다시 읽어 채운다
        Map<WebRecord.Kind, Map<String, Integer>> hiddenBy = new EnumMap<>(WebRecord.Kind.class);
        List<HiddenWeb.Group> gs = hiddenFor(host, null);
        String[] err = new String[1];
        for (HiddenWeb.Group g : gs) {
            long[] s = stat.computeIfAbsent(g.kind, k -> new long[3]);
            s[0] += g.count;
            if (g.first > 0) {
                s[1] = s[1] == 0 ? g.first : Math.min(s[1], g.first);
                s[2] = Math.max(s[2], g.last);
            }
            hiddenBy.computeIfAbsent(g.kind, k -> new LinkedHashMap<>()).merge(g.category.label, g.count, Integer::sum);
        }
        int shownBack = 0;
        for (WebRecord r : refetch(gs, 200, err)) {
            Set<String> sm = samples.computeIfAbsent(r.kind, k -> new LinkedHashSet<>());
            String url = WebRecord.readable(r.url);
            String sample = r.text.isEmpty() ? url
                    : url.isEmpty() || r.kind == WebRecord.Kind.COOKIE ? r.text : r.text + " | " + url;
            if (!sample.isEmpty() && sm.size() < 8) {
                sm.add(clip(sample, 200));
            }
            if (shownBack++ < 50) {
                show(r);
            }
        }
        if (stat.isEmpty()) {
            return host + ": 어떤 아티팩트에도 기록이 없습니다.\n";
        }
        StringBuilder o = new StringBuilder(host).append(" 관련 기록\n");
        stat.forEach((k, s) -> {
            o.append("- ").append(k.label).append(' ').append(s[0]).append("건");
            if (s[1] > 0) {
                o.append(" (").append(digest.time(s[1])).append(" ~ ").append(digest.time(s[2])).append(')');
            }
            Map<String, Integer> hb = hiddenBy.get(k);
            if (hb != null) {
                o.append(" — 그중 ");
                int[] i = {0};
                hb.forEach((c, n) -> o.append(i[0]++ == 0 ? "" : " · ").append(c).append(' ').append(n).append("건"));
                o.append("은 숨겼다가 다시 읽음");
            }
            o.append('\n');
            samples.getOrDefault(k, Collections.emptySet()).forEach(x -> o.append("    · ").append(x).append('\n'));
        });
        if (err[0] != null) {
            o.append("참고: 숨긴 기록의 예시를 다시 읽지 못했습니다(").append(err[0]).append(").\n");
        }
        if (anyHistory && !stat.containsKey(WebRecord.Kind.HISTORY)) {
            o.append("참고: 방문 기록(history)에는 이 도메인이 없고 다른 아티팩트에만 남아 있습니다. "
                    + "선택 삭제·시크릿 모드·서드파티 요청(광고·임베드) 등 여러 원인이 가능합니다.\n");
        }
        return clip(o.toString(), TOOL_RESULT_LIMIT);
    }

    /**
     * 방문 순위(도메인 · 사이트/페이지(URL) 단위). 각 항목의 마지막 방문 행을 근거 후보로 남기고,
     * 항목 이름(도메인 · URL)만 답에 나와도 마지막 방문 행을 근거로 잇는다({@link #ranked}).
     */
    private String topVisited(Map<String, Object> args) {
        String unit = str(args, "unit").toLowerCase(Locale.ROOT);
        if (!unit.equals("domain") && !unit.equals("page")) {
            unit = "both";
        }
        String host = WebRecord.normalizeHost(str(args, "host"));
        String fromArg = str(args, "time_from");
        String toArg = str(args, "time_to");
        Long from = parseTime(fromArg, false);
        Long to = parseTime(toArg, true);
        if ((!fromArg.isEmpty() && from == null) || (!toArg.isEmpty() && to == null)) {
            return "Error: time_from / time_to 는 2024-03-01 또는 2024-03-01 13:00 형식으로 주세요.";
        }
        int limit = 10;
        if (args.get("limit") instanceof Number) {
            limit = ((Number) args.get("limit")).intValue();
        }
        limit = Math.max(1, Math.min(30, limit));
        java.util.function.Predicate<WebRecord> filter = r -> WebRecord.hostMatches(r.host, host)
                && (from == null && to == null
                || r.time > 0 && (from == null || r.time >= from) && (to == null || r.time <= to));

        StringBuilder o = new StringBuilder("방문 순위 — 방문 기록(history) 행 수 기준");
        if (!host.isEmpty()) {
            o.append(", ").append(host).append(" 와 하위 도메인만");
        }
        if (from != null || to != null) {
            o.append(", 기간 ").append(fromArg.isEmpty() ? "처음" : fromArg).append(" ~ ").append(toArg.isEmpty() ? "끝" : toArg);
        }
        o.append('\n');
        if (!digest.hasHistory) {
            return o.append("방문 기록이 없습니다.\n").toString();
        }
        String header = o.toString();
        for (boolean byDomain : new boolean[]{true, false}) {
            if (byDomain ? unit.equals("page") : unit.equals("domain")) {
                continue;
            }
            List<BrowsingDigest.Rank> v = BrowsingDigest.rank(records, byDomain, filter);
            StringBuilder sec = new StringBuilder(byDomain
                    ? "\n[도메인 단위 — naver.com 처럼 하위 도메인 합산] 고유 도메인 "
                    : "\n[사이트·페이지 단위 — URL(링크)별] 고유 URL ").append(v.size()).append("개");
            List<String> keys = new ArrayList<>();
            appendRanks(sec, o.length(), v, limit, byDomain, keys);
            o.append(sec);
            if (!keys.isEmpty()) {
                rankSections.add(new Object[]{sec.toString(), keys});
            }
        }
        HiddenWeb h = hidden;
        if (h != null && host.isEmpty()) {
            List<Map.Entry<String, Integer>> noise = h.hiddenHistoryDomains(5);
            if (!noise.isEmpty()) {
                o.append("\n순위에서 뺀 광고·추적 · 시스템 도메인 방문: ");
                for (int i = 0; i < noise.size(); i++) {
                    o.append(i == 0 ? "" : ", ").append(noise.get(i).getKey()).append(' ').append(noise.get(i).getValue()).append("회");
                }
                o.append('\n');
            }
        }
        rankHeader = header;
        return clip(o.toString(), TOOL_RESULT_LIMIT);
    }

    /** base: o 앞에 이미 쌓인 결과 길이(결과 한도 계산용). keys 에 보여 준 항목의 키를 넣는다. */
    private void appendRanks(StringBuilder o, int base, List<BrowsingDigest.Rank> v, int limit, boolean byDomain,
            List<String> keys) {
        if (v.isEmpty()) {
            o.append(" — 해당하는 방문 기록이 없습니다.\n");
            return;
        }
        int n = Math.min(limit, v.size());
        o.append(", 상위 ").append(n).append("개\n");
        for (int i = 0; i < n; i++) {
            BrowsingDigest.Rank e = v.get(i);
            StringBuilder line = new StringBuilder();
            line.append(i + 1).append(". ").append(byDomain ? e.key : clip(WebRecord.readable(e.key), 300)).append("  ").append(e.visits).append("회");
            if (!byDomain && !e.title.isEmpty()) {
                line.append(" | ").append(clip(e.title, 80));
            }
            if (e.first > 0) {
                line.append(" | 처음 ").append(digest.time(e.first)).append(" · 마지막 ").append(digest.time(e.last));
            }
            if (byDomain) {
                String subs = e.hostBreakdown(3);
                if (!subs.isEmpty()) {
                    line.append(" | ").append(subs);
                }
            }
            line.append('\n');
            if (base + o.length() + line.length() > TOOL_RESULT_LIMIT - 200) {
                o.append("… 결과가 길어 ").append(i).append("개에서 잘랐습니다.\n");
                break;
            }
            o.append(line);
            // 근거는 항목마다 한 행(마지막 방문). 처음 방문 행까지 넣으면 순위 10개에 근거가 20개가 된다.
            String key = e.key.toLowerCase(Locale.ROOT);
            keys.add(key);
            if (e.lastRec != null) {
                show(e.lastRec);
                ranked.put(key, e.lastRec);
            }
        }
    }

    /**
     * 검색어 모아 보기: 같은 검색어(대소문자 무시)는 한 줄로, 횟수 · 처음 · 마지막 시각과 함께 많은 순.
     * 검색어마다 마지막 검색 행을 근거로 남기고, 답에 그 검색어가 나오면 순위 차례로 근거에 잇는다({@link #ranked}).
     */
    private String searchTerms(Map<String, Object> args) {
        String keyword = str(args, "keyword").toLowerCase(Locale.ROOT);
        String fromArg = str(args, "time_from");
        String toArg = str(args, "time_to");
        Long from = parseTime(fromArg, false);
        Long to = parseTime(toArg, true);
        if ((!fromArg.isEmpty() && from == null) || (!toArg.isEmpty() && to == null)) {
            return "Error: time_from / time_to 는 2024-03-01 또는 2024-03-01 13:00 형식으로 주세요.";
        }
        int limit = limitArg(args, 20);
        Map<String, long[]> stat = new HashMap<>(); // 횟수, 처음, 마지막
        Map<String, WebRecord> lastRow = new HashMap<>();
        int rows = 0;
        for (WebRecord r : records) {
            if (r.kind != WebRecord.Kind.SEARCH || r.text.isEmpty()) {
                continue;
            }
            String key = r.text.trim().toLowerCase(Locale.ROOT);
            if ((!keyword.isEmpty() && !key.contains(keyword))
                    || ((from != null || to != null)
                    && (r.time <= 0 || (from != null && r.time < from) || (to != null && r.time > to)))) {
                continue;
            }
            rows++;
            long[] s = stat.computeIfAbsent(key, k -> new long[3]);
            s[0]++;
            if (r.time > 0) {
                s[1] = s[1] == 0 ? r.time : Math.min(s[1], r.time);
                if (r.time >= s[2]) {
                    s[2] = r.time;
                    lastRow.put(key, r);
                }
            }
            lastRow.putIfAbsent(key, r);
        }
        StringBuilder o = new StringBuilder("검색어 — 검색 기록 ").append(rows).append("건 · 고유 검색어 ")
                .append(stat.size()).append("개");
        if (!keyword.isEmpty()) {
            o.append(", '").append(keyword).append("' 포함");
        }
        if (from != null || to != null) {
            o.append(", 기간 ").append(fromArg.isEmpty() ? "처음" : fromArg).append(" ~ ").append(toArg.isEmpty() ? "끝" : toArg);
        }
        if (stat.isEmpty()) {
            return o.append(" — 해당하는 검색 기록이 없습니다.\n").toString();
        }
        List<String> keys = new ArrayList<>(stat.keySet());
        keys.sort((x, y) -> {
            long[] a = stat.get(x);
            long[] b = stat.get(y);
            return a[0] != b[0] ? Long.compare(b[0], a[0]) : a[2] != b[2] ? Long.compare(b[2], a[2]) : x.compareTo(y);
        });
        int n = Math.min(limit, keys.size());
        o.append(", 많은 순 ").append(n).append("개\n");
        for (int i = 0; i < n; i++) {
            long[] s = stat.get(keys.get(i));
            WebRecord r = lastRow.get(keys.get(i));
            StringBuilder line = new StringBuilder();
            line.append(i + 1).append(". \"").append(clip(r.text.trim(), 100)).append("\"  ").append(s[0]).append("회");
            if (s[1] > 0) {
                line.append(" | ").append(s[1] == s[2] ? digest.time(s[2])
                        : "처음 " + digest.time(s[1]) + " · 마지막 " + digest.time(s[2]));
            }
            if (!r.host.isEmpty()) {
                line.append(" | ").append(r.host);
            }
            line.append('\n');
            if (o.length() + line.length() > TOOL_RESULT_LIMIT) {
                o.append("… 결과가 길어 ").append(i).append("개에서 잘랐습니다.\n");
                break;
            }
            o.append(line);
            show(r);
            ranked.put(keys.get(i), r);
        }
        return o.toString();
    }

    static String clip(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

}
