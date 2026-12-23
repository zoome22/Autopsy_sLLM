package org.sllm.autopsy;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * 브라우저 활동 집계. 모델은 수만 행의 방문 횟수를 정확히 세지 못하므로 코드가
 * 집계하고 모델에는 결과만 넘긴다. 아티팩트를 합쳐 보는 이유: 쿠키 · 다운로드 ·
 * 검색어에는 있는데 방문 기록에 없는 도메인은 기록 선택 삭제의 정황이 된다.
 */
final class BrowsingDigest {

    static final List<String> ANTIFORENSIC_TERMS = Arrays.asList(
            "ccleaner", "bleachbit", "eraser", "sdelete", "shredder", "wipefile",
            "diskwipe", "securedelete", "file shredder",
            "안티포렌식", "안티 포렌식", "흔적 삭제", "흔적삭제",
            "기록 삭제", "기록삭제", "완전 삭제", "완전삭제",
            "복구 불가", "데이터 파쇄", "포렌식");

    private static final List<String> ADTECH = Arrays.asList(
            "adnxs", "adsrvr", "pubmatic", "rubiconproject", "criteo", "taboola",
            "outbrain", "doubleclick", "adform", "openx", "smartadserver",
            "casalemedia", "33across", "3lift", "360yield", "adkernel", "admixer",
            "adtelligent", "bidtheatre", "bidswitch", "sharethrough", "teads",
            "yieldmo", "gumgum", "indexexchange", "improvedigital", "adition",
            "agkn", "everesttech", "demdex", "krxd", "scorecardresearch",
            "quantserve", "moatads", "adsafeprotected", "serving-sys", "1rx.io",
            "adotmob", "admanmedia", "adentifi", "adscale", "adtarget", "adtdp",
            "advolve", "a-mo.net", "a-mx.com", "appier", "travelaudience",
            "adsnative", "adpnut", "adbinead", "admaster", "admatic", "adnetwork",
            "4dex.io", "abr.ge");

    /**
     * 방문 순위 한 줄. 도메인 단위면 key 는 등록 도메인(naver.com), 페이지 단위면 URL.
     * lastRec 은 마지막 방문 행(시각이 있는 행 중), 근거 아티팩트로 쓴다.
     */
    static final class Rank {
        final String key;
        int visits;
        long first;
        long last;
        WebRecord lastRec;
        /** 페이지: 가장 최근의 제목. */
        String title = "";
        /** 도메인: 하위 호스트별 방문 수. */
        final Map<String, Integer> hosts = new HashMap<>();

        Rank(String key) {
            this.key = key;
        }

        /** 도메인의 하위 호스트(방문 많은 순, 최대 n개)를 "news.naver.com 50 · blog.naver.com 30 · 외 2개" 로. */
        String hostBreakdown(int n) {
            if (hosts.size() <= 1 && hosts.containsKey(key)) {
                return "";
            }
            List<Map.Entry<String, Integer>> v = topN(hosts, n);
            StringBuilder b = new StringBuilder();
            v.forEach(e -> b.append(b.length() == 0 ? "" : " · ").append(e.getKey()).append(' ').append(e.getValue()));
            if (hosts.size() > v.size()) {
                b.append(" · 외 ").append(hosts.size() - v.size()).append("개");
            }
            return b.toString();
        }
    }

    /**
     * 방문 기록(history) 행을 도메인(byDomain) 또는 URL 단위로 세어 많은 순으로. 같으면 마지막 방문이 최근인 순.
     * filter 가 null 이 아니면 그것을 통과한 행만 센다.
     */
    static List<Rank> rank(Collection<WebRecord> records, boolean byDomain, java.util.function.Predicate<WebRecord> filter) {
        Map<String, Rank> m = new HashMap<>();
        for (WebRecord r : records) {
            if (r.kind != WebRecord.Kind.HISTORY || r.url.isEmpty() || (filter != null && !filter.test(r))) {
                continue;
            }
            String key = byDomain ? WebRecord.domainOf(r.host) : WebRecord.pageOf(r.url);
            if (key.isEmpty()) {
                continue;
            }
            Rank s = m.computeIfAbsent(key, Rank::new);
            s.visits++;
            if (byDomain) {
                s.hosts.merge(r.host, 1, Integer::sum);
            }
            if (r.time > 0) {
                if (s.first == 0 || r.time < s.first) {
                    s.first = r.time;
                }
                if (r.time >= s.last) {
                    s.last = r.time;
                    s.lastRec = r;
                    if (!r.text.isEmpty()) {
                        s.title = r.text;
                    }
                }
            } else if (s.lastRec == null) {
                s.lastRec = r;
            }
            if (s.title.isEmpty() && !r.text.isEmpty()) {
                s.title = r.text;
            }
        }
        List<Rank> v = new ArrayList<>(m.values());
        v.sort((a, b) -> a.visits != b.visits ? Integer.compare(b.visits, a.visits)
                : a.last != b.last ? Long.compare(b.last, a.last) : a.key.compareTo(b.key));
        return v;
    }

    private final DateTimeFormatter fmt;
    private final ZoneId zone;

    final String zoneId;
    String browsers = "";
    String users = "";

    // History
    boolean hasHistory;
    int rows;
    int uniqueUrls;
    int uniqueHosts;
    long firstTime;
    long lastTime;
    long spanDays;
    int activeDays;
    List<Map.Entry<String, Integer>> schemes = new ArrayList<>();
    /** 도메인 단위(naver.com 에 news.naver.com 등을 합산) 상위. */
    List<Rank> topDomains = new ArrayList<>();
    /** 사이트 · 페이지(URL) 단위 상위. */
    List<Rank> topPages = new ArrayList<>();
    final int[] hourly = new int[24];
    final int[] weekday = new int[7]; // 0=일
    List<Map.Entry<String, Integer>> busiestDays = new ArrayList<>();
    int sessions;
    String longestSession = "";
    /** file:// 로 연 로컬 파일(읽을 수 있게 푼 주소) → 열람 횟수. 같은 파일을 여러 번 열어도 한 줄. */
    Map<String, Integer> localFiles = new java.util.LinkedHashMap<>();

    // Search
    boolean hasSearch;
    int searchRows;
    List<Map.Entry<String, Integer>> topKeywords = new ArrayList<>();
    long searchFirst;
    long searchLast;

    // Cookie
    boolean hasCookie;
    int cookieRows;
    int cookieHosts;
    List<Map.Entry<String, Integer>> topCookieHosts = new ArrayList<>();
    long cookieFirst;
    long cookieLast;

    // Download
    boolean hasDownload;
    int downloadRows;
    List<WebRecord> notableDownloads = new ArrayList<>();

    // Bookmark
    boolean hasBookmark;
    int bookmarkRows;
    long bookmarkFirst;
    long bookmarkLast;
    List<WebRecord> recentBookmarks = new ArrayList<>();
    List<Map.Entry<String, Integer>> topBookmarkHosts = new ArrayList<>();

    // Cache
    boolean hasCache;
    int cacheRows;
    List<Map.Entry<String, Integer>> topCacheHosts = new ArrayList<>();

    // 탐지 재료
    List<String> antiforensicHits = new ArrayList<>();
    String longestGap = "";
    List<String> missingFromDownload = new ArrayList<>();
    List<String> missingFromSearch = new ArrayList<>();
    List<String> missingCookieFirstParty = new ArrayList<>();
    int missingCookieTotal;
    int missingCookieThirdParty;
    int missingDownloadListed;

    private BrowsingDigest(ZoneId zone) {
        this.zone = zone;
        this.zoneId = zone.getId();
        this.fmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(zone);
    }

    String time(long epochSec) {
        return epochSec <= 0 ? "" : fmt.format(Instant.ofEpochSecond(epochSec));
    }

    static BrowsingDigest compute(Collection<WebRecord> records, ZoneId zone) {
        BrowsingDigest d = new BrowsingDigest(zone);
        Map<String, Integer> schemeCount = new HashMap<>();
        Map<String, Integer> keywordCount = new HashMap<>();
        Map<String, Integer> cookieHostCount = new HashMap<>();
        Map<String, Integer> bookmarkHostCount = new HashMap<>();
        Map<String, Integer> cacheHostCount = new HashMap<>();
        Map<String, Integer> daily = new TreeMap<>();
        Set<String> urls = new HashSet<>();
        Set<String> browsers = new TreeSet<>();
        Set<String> users = new TreeSet<>();
        Set<String> afHits = new TreeSet<>();
        Set<String> historyHosts = new HashSet<>();
        Set<String> cookieHosts = new TreeSet<>();
        Set<String> downloadHosts = new TreeSet<>();
        Set<String> searchHosts = new TreeSet<>();
        List<Long> stamps = new ArrayList<>();

        for (WebRecord r : records) {
            if (!r.browser.isEmpty()) {
                browsers.add(WebRecord.normalizeBrowser(r.browser));
            }
            if (!r.user.isEmpty()) {
                users.add(r.user);
            }
            switch (r.kind) {
                case HISTORY: {
                    d.hasHistory = true;
                    if (r.url.isEmpty()) {
                        continue;
                    }
                    d.rows++;
                    urls.add(r.url);
                    schemeCount.merge(WebRecord.schemeOf(r.url), 1, Integer::sum);
                    if (r.time > 0) {
                        stamps.add(r.time);
                        ZonedDateTime z = Instant.ofEpochSecond(r.time).atZone(zone);
                        d.hourly[z.getHour()]++;
                        d.weekday[z.getDayOfWeek().getValue() % 7]++;
                        daily.merge(z.toLocalDate().toString(), 1, Integer::sum);
                    }
                    if (!r.host.isEmpty()) {
                        historyHosts.add(r.host);
                    }
                    if ("file".equals(WebRecord.schemeOf(r.url))) {
                        String f = WebRecord.readable(r.url);
                        if (d.localFiles.containsKey(f) || d.localFiles.size() < 20) {
                            d.localFiles.merge(f, 1, Integer::sum);
                        }
                    }
                    noteAf(afHits, r.url + " " + r.text);
                    break;
                }
                case SEARCH: {
                    d.hasSearch = true;
                    if (r.text.isEmpty()) {
                        continue;
                    }
                    d.searchRows++;
                    keywordCount.merge(r.text, 1, Integer::sum);
                    if (!r.host.isEmpty()) {
                        searchHosts.add(r.host);
                    }
                    if (r.time > 0) {
                        d.searchFirst = d.searchFirst == 0 ? r.time : Math.min(d.searchFirst, r.time);
                        d.searchLast = Math.max(d.searchLast, r.time);
                    }
                    noteAf(afHits, r.text);
                    break;
                }
                case COOKIE: {
                    d.hasCookie = true;
                    if (r.host.isEmpty()) {
                        continue;
                    }
                    d.cookieRows++;
                    cookieHostCount.merge(r.host, 1, Integer::sum);
                    cookieHosts.add(r.host);
                    if (r.time > 0) {
                        d.cookieFirst = d.cookieFirst == 0 ? r.time : Math.min(d.cookieFirst, r.time);
                        d.cookieLast = Math.max(d.cookieLast, r.time);
                    }
                    break;
                }
                case DOWNLOAD: {
                    d.hasDownload = true;
                    if (r.url.isEmpty() && r.text.isEmpty()) {
                        continue;
                    }
                    d.downloadRows++;
                    if (!r.host.isEmpty()) {
                        downloadHosts.add(r.host);
                    }
                    noteAf(afHits, r.url + " " + r.text);
                    // 안티포렌식 어휘가 걸린 것은 반드시, 나머지는 앞쪽 일부만 싣는다.
                    boolean flagged = containsAf(r.url + " " + r.text);
                    if ((flagged || d.notableDownloads.size() < 15) && d.notableDownloads.size() < 40) {
                        d.notableDownloads.add(r);
                    }
                    break;
                }
                case BOOKMARK: {
                    d.hasBookmark = true;
                    if (r.url.isEmpty()) {
                        continue;
                    }
                    d.bookmarkRows++;
                    if (r.time > 0) {
                        d.bookmarkFirst = d.bookmarkFirst == 0 ? r.time : Math.min(d.bookmarkFirst, r.time);
                        d.bookmarkLast = Math.max(d.bookmarkLast, r.time);
                    }
                    if (!r.host.isEmpty()) {
                        bookmarkHostCount.merge(r.host, 1, Integer::sum);
                    }
                    d.recentBookmarks.add(r);
                    noteAf(afHits, r.url + " " + r.text);
                    break;
                }
                case CACHE: {
                    d.hasCache = true;
                    if (r.url.isEmpty()) {
                        continue;
                    }
                    d.cacheRows++;
                    if (!r.host.isEmpty()) {
                        cacheHostCount.merge(r.host, 1, Integer::sum);
                    }
                    break;
                }
                default:
                    break;
            }
        }

        d.browsers = String.join(", ", browsers);
        d.users = String.join(", ", users);
        d.uniqueUrls = urls.size();
        List<Rank> domains = rank(records, true, null);
        List<Rank> pages = rank(records, false, null);
        d.uniqueHosts = domains.size();
        d.topDomains = domains.size() > 25 ? new ArrayList<>(domains.subList(0, 25)) : domains;
        d.topPages = pages.size() > 10 ? new ArrayList<>(pages.subList(0, 10)) : pages;
        d.activeDays = daily.size();
        d.schemes = topN(schemeCount, 8);
        d.topKeywords = topN(keywordCount, 20);
        d.busiestDays = topN(daily, 7);
        d.cookieHosts = cookieHostCount.size();
        d.topCookieHosts = topN(cookieHostCount, 15);
        d.topBookmarkHosts = topN(bookmarkHostCount, 10);
        d.topCacheHosts = topN(cacheHostCount, 15);
        d.antiforensicHits = new ArrayList<>(afHits);

        d.recentBookmarks.sort(Comparator.comparingLong((WebRecord r) -> r.time).reversed());
        if (d.recentBookmarks.size() > 30) {
            d.recentBookmarks = new ArrayList<>(d.recentBookmarks.subList(0, 30));
        }

        // 세션 · 공백 (30분 넘게 쉬면 새 세션)
        if (!stamps.isEmpty()) {
            stamps.sort(Long::compare);
            d.firstTime = stamps.get(0);
            d.lastTime = stamps.get(stamps.size() - 1);
            long bestGap = 0;
            long bestRun = 0;
            int gapAt = 0;
            long runStart = stamps.get(0);
            d.sessions = 1;
            for (int i = 1; i < stamps.size(); i++) {
                long gapMin = (stamps.get(i) - stamps.get(i - 1)) / 60;
                if (gapMin > 30) {
                    d.sessions++;
                    long run = (stamps.get(i - 1) - runStart) / 60;
                    if (run > bestRun) {
                        bestRun = run;
                        d.longestSession = d.time(runStart) + " ~ " + d.time(stamps.get(i - 1)) + " (" + run + "분)";
                    }
                    runStart = stamps.get(i);
                }
                if (gapMin > bestGap) {
                    bestGap = gapMin;
                    gapAt = i;
                }
            }
            if (bestGap > 60 * 24) {
                d.longestGap = d.time(stamps.get(gapAt - 1)) + " ~ " + d.time(stamps.get(gapAt))
                        + " (" + (bestGap / (60 * 24)) + "일)";
            }
            LocalDate f = Instant.ofEpochSecond(d.firstTime).atZone(zone).toLocalDate();
            LocalDate l = Instant.ofEpochSecond(d.lastTime).atZone(zone).toLocalDate();
            d.spanDays = Math.max(1, l.toEpochDay() - f.toEpochDay() + 1);
        }

        // 교차 분석: 다른 아티팩트에는 있는데 방문 기록에 없는 도메인
        if (d.hasHistory) {
            for (String h : downloadHosts) {
                if (!coveredBy(historyHosts, h)) {
                    d.missingFromDownload.add(h);
                }
            }
            for (String h : searchHosts) {
                if (!coveredBy(historyHosts, h)) {
                    d.missingFromSearch.add(h);
                }
            }
            for (String h : cookieHosts) {
                if (coveredBy(historyHosts, h)) {
                    continue;
                }
                d.missingCookieTotal++;
                if (looksLikeAdtech(h)) {
                    d.missingCookieThirdParty++;
                    continue;
                }
                d.missingCookieFirstParty.add(h);
            }
            d.missingDownloadListed = d.missingFromDownload.size();
            if (d.missingFromDownload.size() > 25) {
                d.missingFromDownload = new ArrayList<>(d.missingFromDownload.subList(0, 25));
            }
        }
        return d;
    }

    static boolean containsAf(String hayRaw) {
        String hay = hayRaw.toLowerCase(Locale.ROOT);
        for (String t : ANTIFORENSIC_TERMS) {
            if (hay.contains(t)) {
                return true;
            }
        }
        return false;
    }

    private static void noteAf(Set<String> hits, String hayRaw) {
        String hay = hayRaw.toLowerCase(Locale.ROOT);
        for (String t : ANTIFORENSIC_TERMS) {
            if (hay.contains(t)) {
                hits.add(t);
            }
        }
    }

    private static boolean looksLikeAdtech(String h) {
        for (String m : ADTECH) {
            if (h.contains(m)) {
                return true;
            }
        }
        return h.startsWith("ads.") || h.startsWith("ad.") || h.startsWith("ad-")
                || h.startsWith("ads-") || h.contains(".ads.");
    }

    /**
     * 같은 사이트로 본다: 쿠키가 상위 도메인(google.co.kr)이고 방문 기록은 하위(mail.google.co.kr)인
     * 경우, 다운로드가 방문한 사이트의 하위 도메인(download.ccleaner.com ← ccleaner.com)인 경우.
     */
    private static boolean coveredBy(Set<String> hosts, String h) {
        if (hosts.contains(h)) {
            return true;
        }
        for (String x : hosts) {
            if (x.endsWith("." + h) || h.endsWith("." + x)) {
                return true;
            }
        }
        return false;
    }

    private static List<Map.Entry<String, Integer>> topN(Map<String, Integer> m, int n) {
        List<Map.Entry<String, Integer>> v = new ArrayList<>(m.entrySet());
        v.sort((a, b) -> !a.getValue().equals(b.getValue())
                ? Integer.compare(b.getValue(), a.getValue()) : a.getKey().compareTo(b.getKey()));
        return v.size() > n ? new ArrayList<>(v.subList(0, n)) : v;
    }

    private String range(long a, long b) {
        return a <= 0 ? "" : span(a, b);
    }

    /** 기간을 짧게: 같으면 한 번, 같은 날이면 날짜를 한 번만(2025-04-08 14:24~14:50). */
    private String span(long a, long b) {
        String x = time(a);
        String y = time(b);
        if (x.equals(y)) {
            return x;
        }
        if (x.length() == 16 && y.length() == 16 && x.regionMatches(0, y, 0, 11)) {
            return x + "~" + y.substring(11);
        }
        return x + " ~ " + y;
    }

    /** 집계를 줄이는 단계: 0 전체, 1 · 2 로 갈수록 목록을 짧게(큰 케이스가 컨텍스트를 다 먹지 않게). */
    static final int LEVELS = 3;

    private static <T> List<T> head(List<T> l, int[] caps, int level) {
        int n = caps[Math.min(level, caps.length - 1)];
        return l.size() > n ? l.subList(0, n) : l;
    }

    /** 목록을 잘랐으면 그 사실을 적는다(모델이 '전부'로 여기지 않게). */
    private static String cut(int shown, int total) {
        return shown < total ? "  (상위 " + shown + "개만 — 나머지는 도구로 조회)" : "";
    }

    /** forModel=true 면 탐지 재료를 뺀다(모델이 요약에 사람에 대한 결론을 덧붙이지 않게). */
    String render(boolean forModel) {
        return render(forModel, 0);
    }

    String render(boolean forModel, int level) {
        List<Rank> domains = head(topDomains, new int[] {25, 12, 6}, level);
        List<Rank> pages = head(topPages, new int[] {10, 6, 3}, level);
        List<Map.Entry<String, Integer>> days = head(busiestDays, new int[] {7, 5, 3}, level);
        List<Map.Entry<String, Integer>> keywords = head(topKeywords, new int[] {20, 12, 6}, level);
        List<Map.Entry<String, Integer>> cookieTop = head(topCookieHosts, new int[] {15, 8, 4}, level);
        List<Map.Entry<String, Integer>> files = head(new ArrayList<>(localFiles.entrySet()), new int[] {20, 8, 4}, level);
        StringBuilder o = new StringBuilder();
        o.append("[브라우저 활동 집계 — Autopsy 웹 아티팩트를 코드가 사전 집계한 결과, 시간대 ")
                .append(zoneId).append("]\n");
        if (!browsers.isEmpty()) {
            o.append("브라우저: ").append(browsers).append('\n');
        }
        if (!users.isEmpty()) {
            o.append("사용자 프로필: ").append(users).append('\n');
        }
        if (hasHistory) {
            o.append("기간: ").append(firstTime > 0 ? time(firstTime) : "미상").append(" ~ ")
                    .append(lastTime > 0 ? time(lastTime) : "미상")
                    .append("  (").append(spanDays).append("일 중 ").append(activeDays).append("일 활동)\n");
            o.append("방문 ").append(rows).append("건 · 고유 URL ").append(uniqueUrls)
                    .append(" · 고유 도메인 ").append(uniqueHosts).append(" · 세션 ").append(sessions).append("개\n");
            if (!longestSession.isEmpty()) {
                o.append("최장 연속 사용: ").append(longestSession).append('\n');
            }
            o.append("\n[스킴 분포]\n");
            schemes.forEach(e -> o.append("  ").append(e.getKey()).append(' ').append(e.getValue()).append('\n'));
            o.append("\n[상위 도메인 — naver.com 처럼 하위 도메인을 합산한 방문 수, 괄호는 처음~마지막 방문]")
                    .append(cut(domains.size(), topDomains.size())).append('\n');
            for (Rank h : domains) {
                o.append("  ").append(h.key).append("  ").append(h.visits).append("회");
                if (h.first > 0) {
                    o.append("  (").append(span(h.first, h.last)).append(')');
                }
                String subs = h.hostBreakdown(3);
                if (!subs.isEmpty()) {
                    o.append("  ← ").append(subs);
                }
                o.append('\n');
            }
            o.append("\n[상위 사이트·페이지 — URL(링크)별 방문 수]").append(cut(pages.size(), topPages.size())).append('\n');
            for (Rank p : pages) {
                o.append("  ").append(BrowsingAnalysis.clip(WebRecord.readable(p.key), 120)).append("  ").append(p.visits).append("회");
                if (!p.title.isEmpty()) {
                    o.append("  ").append(BrowsingAnalysis.clip(p.title, 50));
                }
                if (p.last > 0) {
                    o.append("  (마지막 ").append(time(p.last)).append(')');
                }
                o.append('\n');
            }
            o.append("\n[시간대별 방문]\n");
            for (int h = 0; h < 24; h++) {
                if (hourly[h] > 0) {
                    o.append(String.format("  %02d시 %d%n", h, hourly[h]));
                }
            }
            String[] dow = {"일", "월", "화", "수", "목", "금", "토"};
            o.append("\n[요일별 방문]\n");
            for (int i = 0; i < 7; i++) {
                o.append("  ").append(dow[i]).append(' ').append(weekday[i]).append('\n');
            }
            if (!days.isEmpty()) {
                o.append("\n[활동 많은 날]\n");
                days.forEach(e -> o.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append("건\n"));
            }
            if (!files.isEmpty()) {
                o.append("\n[로컬 파일 열람 file://]").append(cut(files.size(), localFiles.size())).append('\n');
                for (Map.Entry<String, Integer> f : files) {
                    o.append("  ").append(BrowsingAnalysis.clip(f.getKey(), 140));
                    if (f.getValue() > 1) {
                        o.append("  ").append(f.getValue()).append("회");
                    }
                    o.append('\n');
                }
            }
        }
        if (!topKeywords.isEmpty()) {
            o.append("\n[검색어 — ").append(searchRows).append("건");
            if (searchFirst > 0) {
                o.append(", ").append(range(searchFirst, searchLast));
            }
            o.append("]").append(cut(keywords.size(), topKeywords.size())).append('\n');
            keywords.forEach(e -> o.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append("회\n"));
        }
        if (hasCookie) {
            o.append("\n[쿠키 — ").append(cookieRows).append("건 · 도메인 ").append(cookieHosts).append("개");
            if (cookieFirst > 0) {
                o.append(" · 최종 접근 ").append(range(cookieFirst, cookieLast));
            }
            o.append("]").append(cut(cookieTop.size(), topCookieHosts.size())).append('\n');
            cookieTop.forEach(e -> o.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append("개\n"));
        }
        if (hasDownload) {
            o.append("\n[다운로드 — ").append(downloadRows).append("건]\n");
            for (WebRecord r : notableDownloads) {
                o.append("  ").append(r.time > 0 ? time(r.time) : "시각미상").append("  ")
                        .append(r.text.isEmpty() ? "(저장 경로 없음)" : r.text);
                if (!r.host.isEmpty()) {
                    o.append("  ← ").append(r.host);
                }
                o.append('\n');
            }
        }
        if (hasBookmark) {
            o.append("\n[북마크 — ").append(bookmarkRows).append("건");
            if (bookmarkFirst > 0) {
                o.append(" · 추가 ").append(range(bookmarkFirst, bookmarkLast));
            }
            o.append("]\n");
            if (!topBookmarkHosts.isEmpty()) {
                o.append("  도메인:");
                topBookmarkHosts.forEach(e -> o.append(' ').append(e.getKey()).append('(').append(e.getValue()).append(')'));
                o.append('\n');
            }
            o.append("  최근 추가").append(bookmarkRows > recentBookmarks.size()
                    ? " (" + recentBookmarks.size() + "건만 표시)" : "").append('\n');
            for (WebRecord b : recentBookmarks) {
                o.append("    ").append(b.time > 0 ? time(b.time) : "시각미상        ").append("  ")
                        .append(b.text).append("  ").append(BrowsingAnalysis.clip(WebRecord.readable(b.url), 160)).append('\n');
            }
        }
        if (hasCache) {
            o.append("\n[캐시 — ").append(cacheRows).append("건]\n");
            topCacheHosts.forEach(e -> o.append("  ").append(e.getKey()).append("  ").append(e.getValue()).append("건\n"));
        }
        if (forModel) {
            o.append("\n※ 위는 코드가 계산한 집계다. 여기 없는 수치를 만들어 내지 말 것.\n");
            return o.toString();
        }
        o.append('\n').append(detectionMaterial());
        return o.toString();
    }

    /** 교차 검증 · 어휘 · 공백. get_findings 도구와 사람용 보고에 쓴다. */
    String detectionMaterial() {
        StringBuilder o = new StringBuilder("[탐지 재료]\n");
        o.append("  Autopsy 방문 기록에는 삭제 표시가 없다 — 기록 삭제 여부를 직접 판정할 수 없음\n");
        if (hasHistory && (hasCookie || hasDownload || hasSearch)) {
            o.append("  교차 검증 — 다른 아티팩트에 있으나 방문 기록에 없는 도메인\n");
            o.append("    [중] 검색 출처 ").append(missingFromSearch.size()).append("건")
                    .append(missingFromSearch.isEmpty() ? "  (없음)" : "").append('\n');
            missingFromSearch.forEach(h -> o.append("      - ").append(h).append('\n'));
            o.append("    [중] 다운로드 출처 ").append(missingDownloadListed).append("건");
            if (missingDownloadListed > missingFromDownload.size()) {
                o.append(" (아래 ").append(missingFromDownload.size()).append("건만 표시)");
            }
            o.append(missingFromDownload.isEmpty() ? "  (없음)" : "").append('\n');
            missingFromDownload.forEach(h -> o.append("      - ").append(h).append('\n'));
            o.append("    [약] 쿠키 전용 ").append(missingCookieTotal).append("건 — 광고·트래킹 판별 ")
                    .append(missingCookieThirdParty).append("건 제외 후 ")
                    .append(missingCookieFirstParty.size()).append("건 남음\n");
            if (missingCookieFirstParty.size() <= 15) {
                missingCookieFirstParty.forEach(h -> o.append("      - ").append(h).append('\n'));
            } else {
                o.append("      (수가 많아 목록 생략. 광고 판별기가 부분적이라 대부분 서드파티로 추정)\n");
            }
            o.append("    * 어느 쪽도 단독으로는 결론이 아니다. 다운로드 출처는 리디렉션된 CDN 주소라\n"
                    + "      원래 방문 기록에 남지 않는 경우가 많고, 검색 출처는 다른 브라우저의 검색일\n"
                    + "      수 있으며, 쿠키는 서드파티가 대부분이다.\n");
        } else if (!hasHistory) {
            o.append("  방문 기록이 없어 교차 검증을 수행하지 못함\n");
        }
        if (!antiforensicHits.isEmpty()) {
            o.append("  안티포렌식 관련 어휘 검출: ").append(String.join(", ", antiforensicHits)).append('\n');
        }
        if (!longestGap.isEmpty()) {
            o.append("  최장 활동 공백: ").append(longestGap).append('\n');
        }
        return o.toString();
    }
}
