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

        Finding(String id, String severity, String title, String detail, List<String> evidence, String alternative) {
            this.id = id;
            this.severity = severity;
            this.title = title;
            this.detail = detail;
            this.evidence = evidence;
            this.alternative = alternative;
        }
    }

    final List<WebRecord> records;
    final BrowsingDigest digest;
    final List<Finding> findings = new ArrayList<>();
    final List<String> limits = new ArrayList<>();
    /** 의미 검색 색인. 이 PC 실행에서 색인을 만들기 시작하면 붙는다(null 이면 도구도 없음). */
    volatile SemanticIndex semantic;
    private final ZoneId zone;
    /** 이번 질문에서 top_visited 가 낸 결과(없으면 null). 답에 순위가 빠졌는지 볼 때 쓴다. */
    private volatile String rankHeader;
    /** 순위 묶음(도메인 · 사이트·페이지)마다 {글, 항목 키 목록}. */
    private final List<Object[]> rankSections = Collections.synchronizedList(new ArrayList<>());

    BrowsingAnalysis(List<WebRecord> input, ZoneId zone) {
        this.zone = zone;
        List<WebRecord> sorted = new ArrayList<>(input);
        // 시각순. 시각이 없는 행은 뒤로.
        sorted.sort(Comparator.comparingLong((WebRecord r) -> r.time <= 0 ? Long.MAX_VALUE : r.time));
        this.records = Collections.unmodifiableList(sorted);
        this.digest = BrowsingDigest.compute(sorted, zone);
        scan();
    }

    // ------------------------------------------------------------ 룰 탐지

    private void scan() {
        limits.add("Autopsy 방문 기록에는 삭제 표시가 없다 — 기록 삭제 여부를 직접 판정할 수 없다.");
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
    }

    /** 어휘가 걸린 기록의 시각 · 종류 · 값(최대 8건). */
    private List<String> evidenceForTerms() {
        List<String> ev = new ArrayList<>();
        for (WebRecord r : records) {
            if (r.kind == WebRecord.Kind.COOKIE || r.kind == WebRecord.Kind.CACHE) {
                continue;
            }
            if (BrowsingDigest.containsAf(r.url + " " + r.text)) {
                ev.add(digest.time(r.time) + " [" + r.kind.key + "] " + clip(r.text.isEmpty() ? r.url : r.text, 100));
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

    String inventory() {
        Map<WebRecord.Kind, Integer> n = new EnumMap<>(WebRecord.Kind.class);
        records.forEach(r -> n.merge(r.kind, 1, Integer::sum));
        if (n.isEmpty()) {
            return "(없음)";
        }
        StringBuilder b = new StringBuilder();
        n.forEach((k, v) -> b.append(b.length() == 0 ? "" : " · ").append(k.key).append(' ').append(v).append("건"));
        return b.toString();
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
                for (String v : BrowsingDigest.nameVariants(k)) {
                    named |= BrowsingDigest.mentions(a, v);
                }
                if (!named) {
                    out.append((String) sec[0]); // 이 묶음은 다 옮기지 않았다
                    break;
                }
            }
        }
        return out.length() == 0 ? null : header + out;
    }

    // ------------------------------------------------------------ 지시문

    static final String DEFAULT_PROMPT =
            "당신은 디지털 포렌식 분석관을 돕는 브라우저 기록 분석 도우미입니다.\n"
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
            + "[집계]\n{digest}\n";

    String systemPrompt(String template) {
        String t = template == null || template.trim().isEmpty() ? DEFAULT_PROMPT : template;
        return t.replace("{inventory}", inventory())
                .replace("{zone}", digest.zoneId)
                .replace("{digest}", digest.render(true));
    }

    // ------------------------------------------------------------ 선조회

    private static final Pattern Q_FULL_DATE = Pattern.compile(
            "(\\d{4})\\s*[-./년]\\s*(\\d{1,2})\\s*[-./월]\\s*(\\d{1,2})\\s*일?");
    private static final Pattern Q_MONTH_DAY = Pattern.compile("(\\d{1,2})\\s*월\\s*(\\d{1,2})\\s*일");
    private static final Pattern Q_DOMAIN = Pattern.compile(
            "(?<![\\w@.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z]{2,})(?![\\w-])", Pattern.CASE_INSENSITIVE);
    private static final Pattern Q_FINDINGS = Pattern.compile(
            "삭제|지웠|지운|은폐|숨기|숨긴|안티\\s*포렌식|흔적|정황|의심|수상|위장|시크릿|비밀\\s*모드|인코그니토");
    /** 전체 개요 · 인사처럼 의미 검색이 도움이 안 되는 질문. */
    private static final Pattern Q_OVERVIEW = Pattern.compile(
            "요약|정리\\s*해|전체|통계|가장|많이|순위|몇\\s*건|몇\\s*번|안녕|고마|감사");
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
        for (LocalDate d : rank != null ? Collections.<LocalDate>emptyList() : dates.subList(0, Math.min(dates.size(), 3))) {
            out.add(new String[]{"search_records", MiniJson.stringify(MiniJson.obj(
                    "time_from", d + " " + hours[0], "time_to", d + " " + hours[1], "limit", 50))});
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
                out.add(Math.min(out.size(), 1), new String[]{"search_records", MiniJson.stringify(MiniJson.obj(
                        "time_from", window[0], "time_to", window[1], "order", "asc", "limit", 50))});
            }
        }

        if (Q_FINDINGS.matcher(q).find()) {
            out.add(new String[]{"get_findings", "{}"});
        }

        // 날짜 · 사이트 · 은폐 어휘가 없는 주제 질문("구직 활동 했어?") — 뜻이 가까운 기록을 먼저 찾는다
        SemanticIndex sem = semantic;
        if (out.isEmpty() && sem != null && sem.ready() && question.trim().length() >= 4
                && !Q_OVERVIEW.matcher(q).find()) {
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

    /** 질문에 이름이 나온 사이트 중 자료에 있는 도메인(방문 많은 순, 최대 3개). */
    private List<String> sitesNamedIn(String q) {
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
        for (WebRecord r : records) {
            if (r.time > 0) {
                LocalDate d = Instant.ofEpochSecond(r.time).atZone(zone).toLocalDate();
                if (d.getMonthValue() == month && d.getDayOfMonth() == day) {
                    years.add(d.getYear());
                }
            }
        }
        int year;
        if (!years.isEmpty()) {
            year = years.iterator().next();
        } else if (digest.lastTime > 0) {
            year = Instant.ofEpochSecond(digest.lastTime).atZone(zone).getYear();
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
                                        "description", "asc = oldest first (default), desc = newest first."),
                                "limit", MiniJson.obj("type", "integer", "description", "Rows to return, 1-50. Default 20.")),
                        MiniJson.arr()),
                tool("host_activity",
                        "Summarize everything recorded for one domain across all artifact types: counts, first and last "
                        + "time, sample titles, search terms and downloaded files. Also tells whether the domain is missing "
                        + "from the visit history while present elsewhere.",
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
                tool("get_findings",
                        "Return the deterministic anti-forensic rule engine report (cleaner tools, cross-artifact mismatches, "
                        + "long inactivity gaps) with the alternative benign explanation of each finding.",
                        MiniJson.obj(), MiniJson.arr()));
        if (semantic != null) {
            tools.add(tool("semantic_search",
                    "Find browsing records whose meaning is close to a topic or question, even when they share no "
                    + "keyword (e.g. 'job hunting' finds jobkorea.co.kr, 'file wiping tools' finds CCleaner). "
                    + "Covers visits, search queries, downloads and bookmarks. Returns candidates ranked by similarity, "
                    + "not a complete list: confirm counts and times with search_records or host_activity.",
                    MiniJson.obj(
                            "query", MiniJson.obj("type", "string", "description",
                                    "Topic or question in natural language, any language."),
                            "artifact", MiniJson.obj("type", "string",
                                    "enum", MiniJson.arr("any", "history", "search", "download", "bookmark"),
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
            case "get_findings":
                return clip(report() + "\n" + digest.detectionMaterial(), TOOL_RESULT_LIMIT);
            case "semantic_search":
                return semanticSearch(args);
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
        boolean desc = "desc".equalsIgnoreCase(str(args, "order"));
        int limit = DEFAULT_LIMIT;
        Object l = args.get("limit");
        if (l instanceof Number) {
            limit = ((Number) l).intValue();
        }
        limit = Math.max(1, Math.min(MAX_LIMIT, limit));

        List<WebRecord> hits = new ArrayList<>();
        for (WebRecord r : records) {
            if (kind != null && r.kind != kind) {
                continue;
            }
            if (!WebRecord.hostMatches(r.host, host)) {
                continue;
            }
            if (!keyword.isEmpty()
                    && !(r.url + "\n" + r.text + "\n" + r.host).toLowerCase(Locale.ROOT).contains(keyword)) {
                continue;
            }
            if (from != null || to != null) {
                if (r.time <= 0 || (from != null && r.time < from) || (to != null && r.time > to)) {
                    continue;
                }
            }
            hits.add(r);
        }
        if (desc) {
            Collections.reverse(hits);
        }
        StringBuilder o = new StringBuilder("일치 ").append(hits.size()).append("건");
        if (hits.isEmpty()) {
            o.append(". 조건: artifact=").append(artifact);
            if (!keyword.isEmpty()) {
                o.append(", keyword=").append(keyword);
            }
            if (!host.isEmpty()) {
                o.append(", host=").append(host);
            }
            if (!fromArg.isEmpty()) {
                o.append(", from=").append(fromArg);
            }
            if (!toArg.isEmpty()) {
                o.append(", to=").append(toArg);
            }
            return o.append('\n').toString();
        }
        int shown = Math.min(hits.size(), limit);
        o.append(" (").append(desc ? "최신순" : "시각순").append(' ').append(shown).append("건 표시)\n");
        for (int i = 0; i < shown; i++) {
            String line = formatRecord(i + 1, hits.get(i));
            if (o.length() + line.length() > TOOL_RESULT_LIMIT) {
                o.append("… 결과가 길어 ").append(i).append("건에서 잘랐습니다. 조건을 좁혀 다시 조회하세요.\n");
                break;
            }
            o.append(line);
        }
        return o.toString();
    }

    private String formatRecord(int n, WebRecord r) {
        StringBuilder o = new StringBuilder();
        o.append(n).append(". [").append(r.kind.key).append("] ").append(r.time > 0 ? digest.time(r.time) : "(시각 없음)");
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
            o.append(" | ").append(clip(r.url, 160));
        }
        if (!r.extra.isEmpty()) {
            o.append(" | ").append(clip(r.extra, 80));
        }
        return o.append('\n').toString();
    }

    private String semanticSearch(Map<String, Object> args) {
        SemanticIndex sem = semantic;
        if (sem == null) {
            return "Error: 의미 검색을 쓸 수 없습니다. search_records 의 keyword 로 찾으세요.";
        }
        if (!sem.ready()) {
            return "의미 색인을 만드는 중입니다(" + sem.progressText() + "). 지금은 search_records 의 keyword 로 찾으세요.";
        }
        String query = str(args, "query");
        if (query.isEmpty()) {
            return "Error: query 를 주세요.";
        }
        WebRecord.Kind kind = WebRecord.Kind.fromKey(str(args, "artifact").toLowerCase(Locale.ROOT));
        int limit = 15;
        if (args.get("limit") instanceof Number) {
            limit = ((Number) args.get("limit")).intValue();
        }
        limit = Math.max(1, Math.min(30, limit));
        List<SemanticIndex.Hit> hits;
        try {
            hits = sem.search(query, kind, limit);
        } catch (java.io.IOException ex) {
            return "Error: 의미 검색 실패(" + ex.getMessage() + "). search_records 로 찾으세요.";
        }
        StringBuilder o = new StringBuilder("의미 검색 \"").append(clip(query, 60)).append("\" — 뜻이 가까운 기록 ")
                .append(hits.size()).append("종. 비슷한 것 위주의 후보이며 전부가 아닙니다. "
                        + "건수·시각은 search_records·host_activity 로 확인하세요.\n");
        int n = 0;
        for (SemanticIndex.Hit h : hits) {
            int[] rs = sem.rows(h.doc);
            WebRecord r = records.get(rs[0]);
            long first = 0;
            long last = 0;
            for (int i : rs) {
                long t = records.get(i).time;
                if (t > 0) {
                    first = first == 0 ? t : Math.min(first, t);
                    last = Math.max(last, t);
                }
            }
            StringBuilder line = new StringBuilder();
            line.append(++n).append(". (").append(String.format(Locale.ROOT, "%.2f", h.score)).append(") [")
                    .append(r.kind.key).append("] ").append(rs.length).append("건");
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
                line.append(" | ").append(clip(r.url, 140));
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
            String sample = r.text.isEmpty() ? r.url
                    : r.url.isEmpty() || r.kind == WebRecord.Kind.COOKIE ? r.text : r.text + " | " + r.url;
            if (!sample.isEmpty() && sm.size() < 8) {
                sm.add(clip(sample, 200));
            }
        }
        if (stat.isEmpty()) {
            return host + ": 어떤 아티팩트에도 기록이 없습니다.\n";
        }
        StringBuilder o = new StringBuilder(host).append(" 관련 기록\n");
        stat.forEach((k, s) -> {
            o.append("- ").append(k.key).append(' ').append(s[0]).append("건");
            if (s[1] > 0) {
                o.append(" (").append(digest.time(s[1])).append(" ~ ").append(digest.time(s[2])).append(')');
            }
            o.append('\n');
            samples.getOrDefault(k, Collections.emptySet()).forEach(x -> o.append("    · ").append(x).append('\n'));
        });
        if (anyHistory && !stat.containsKey(WebRecord.Kind.HISTORY)) {
            o.append("참고: 방문 기록(history)에는 이 도메인이 없고 다른 아티팩트에만 남아 있습니다. "
                    + "선택 삭제·시크릿 모드·서드파티 요청(광고·임베드) 등 여러 원인이 가능합니다.\n");
        }
        return clip(o.toString(), TOOL_RESULT_LIMIT);
    }

    /**
     * 방문 순위(도메인 · 사이트/페이지(URL) 단위). 보여 준 항목은 rankSections 에 남겨, 답이 순위를 빠뜨리면
     * {@link #missingRanking} 이 덧붙일 수 있게 한다.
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
            line.append(i + 1).append(". ").append(byDomain ? e.key : clip(e.key, 300)).append("  ").append(e.visits).append("회");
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
            keys.add(e.key.toLowerCase(Locale.ROOT));
        }
    }

    static String clip(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

}
