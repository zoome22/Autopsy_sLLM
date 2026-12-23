package org.sllm.autopsy;

import java.util.Locale;

/** 웹 아티팩트 한 행. Autopsy 블랙보드에서 읽어 만든다(이 클래스는 Autopsy API 를 쓰지 않는다). */
final class WebRecord {

    enum Kind {
        HISTORY("history", "Web History"), SEARCH("search", "Web Search"), DOWNLOAD("download", "Web Downloads"),
        COOKIE("cookie", "Web Cookies"), BOOKMARK("bookmark", "Web Bookmarks"), CACHE("cache", "Web Cache");

        final String key;
        /** Autopsy 트리에 보이는 이름. */
        final String label;

        Kind(String key, String label) {
            this.key = key;
            this.label = label;
        }

        /** "history" · "Web History" · "web_history" · "TSK_WEB_HISTORY" 를 다 받는다. */
        static Kind fromKey(String k) {
            String a = k == null ? "" : k.trim().toLowerCase(Locale.ROOT).replace(' ', '_');
            if (a.startsWith("tsk_")) {
                a = a.substring(4);
            }
            for (Kind x : values()) {
                String label = x.label.toLowerCase(Locale.ROOT).replace(' ', '_');
                if (x.key.equals(a) || label.equals(a) || ("web_" + x.key).equals(a)
                        || (x == SEARCH && a.equals("web_search_query"))) {
                    return x;
                }
            }
            return null;
        }
    }

    final Kind kind;
    final long time;       // epoch 초, 없으면 0
    final String url;
    final String host;     // 소문자, 앞의 점 · www. 제거
    final String text;     // 제목 · 검색어 · 쿠키 이름 · 저장 경로
    final String browser;
    final String user;     // 경로에서 알아낸 Windows 사용자(없으면 "")
    final String extra;    // 참조 페이지 등
    final long artifactId;

    WebRecord(Kind kind, long time, String url, String host, String text, String browser,
            String user, String extra, long artifactId) {
        this.kind = kind;
        this.time = time;
        this.url = nz(url);
        String h = normalizeHost(nz(host));
        this.host = h.isEmpty() ? hostOf(this.url) : h;
        this.text = nz(text);
        this.browser = nz(browser);
        this.user = nz(user);
        this.extra = nz(extra);
        this.artifactId = artifactId;
    }

    private static String nz(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').trim();
    }

    static String hostOf(String url) {
        int p = url.indexOf("://");
        if (p < 0) {
            return "";
        }
        int b = p + 3;
        int e = b;
        while (e < url.length() && "/?#".indexOf(url.charAt(e)) < 0) {
            e++;
        }
        String h = url.substring(b, e);
        int at = h.lastIndexOf('@');
        if (at >= 0) {
            h = h.substring(at + 1);
        }
        int colon = h.indexOf(':');
        if (colon >= 0) {
            h = h.substring(0, colon);
        }
        return normalizeHost(h);
    }

    static String normalizeHost(String h) {
        String s = h.trim().toLowerCase(Locale.ROOT);
        if (s.contains("://")) {
            return hostOf(s);
        }
        while (s.startsWith(".")) {
            s = s.substring(1);
        }
        if (s.startsWith("www.")) {
            s = s.substring(4);
        }
        return s;
    }

    /**
     * 사람이 읽는 URL: %EC%83%88 같은 퍼센트 인코딩을 UTF-8 로 풀어 쓴다(+ 는 그대로). 한글 주소는 풀면
     * 토큰이 1/3 남짓으로 준다. 풀 수 없는 값이면 원래 문자열.
     */
    static String readable(String url) {
        if (url == null) {
            return "";
        }
        if (url.indexOf('%') < 0) {
            return url;
        }
        try {
            String d = java.net.URLDecoder.decode(url.replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8);
            return d.indexOf('\uFFFD') >= 0 ? url : d.replaceAll("[\\r\\n\\t]", " ");
        } catch (IllegalArgumentException ex) {
            return url;
        }
    }

    static String schemeOf(String url) {
        int p = url.indexOf(':');
        if (p <= 0) {
            return "none";
        }
        for (int i = 0; i < p; i++) {
            char c = url.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '+' || c == '.' || c == '-')) {
                return "none";
            }
        }
        return url.substring(0, p).toLowerCase(Locale.ROOT);
    }

    /** 국가 도메인 아래 2단계 이름(co.kr · ac.jp · com.au 등). */
    private static final java.util.Set<String> SECOND_LEVEL = java.util.Set.of(
            "co", "or", "go", "ac", "ne", "re", "pe", "ms", "hs", "es", "kg", "sc", "mil",
            "com", "net", "org", "gov", "edu", "ltd", "plc", "nhs", "gen", "biz", "info", "nom",
            "seoul", "busan", "daegu", "incheon", "gwangju", "daejeon", "ulsan", "gyeonggi");
    /** 아래 이름마다 운영자가 다른 호스팅 주소(github.io 의 사용자 · blogspot.com 의 블로그). */
    private static final java.util.Set<String> SHARED_HOSTING = java.util.Set.of(
            "github.io", "blogspot.com", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com",
            "web.app", "firebaseapp.com", "azurewebsites.net", "tistory.com");

    /**
     * 등록 도메인(news.naver.com → naver.com, mail.daum.co.kr → daum.co.kr). "도메인" 단위 집계에 쓴다.
     * IP 주소 · 한 단어 호스트는 그대로.
     */
    static String domainOf(String host) {
        String h = normalizeHost(host);
        if (h.isEmpty() || h.matches("[0-9.]+") || h.contains(":") || h.indexOf('.') < 0) {
            return h;
        }
        String[] p = h.split("\\.");
        int n = p.length;
        int keep = 2;
        String last2 = p[n - 2] + "." + p[n - 1];
        if (SHARED_HOSTING.contains(last2)) {
            keep = 3;
        } else if (p[n - 1].length() == 2 && SECOND_LEVEL.contains(p[n - 2])) {
            keep = 3;
        }
        if (n <= keep) {
            return h;
        }
        return String.join(".", java.util.Arrays.copyOfRange(p, n - keep, n));
    }

    /** 사이트 · 페이지(링크) 단위 집계의 키: URL 에서 #조각만 뗀다. */
    static String pageOf(String url) {
        int f = url.indexOf('#');
        return f >= 0 ? url.substring(0, f) : url;
    }

    /** host 가 want 이거나 그 하위 도메인이면 true. */
    static boolean hostMatches(String host, String want) {
        if (want.isEmpty() || host.equals(want)) {
            return true;
        }
        return host.endsWith("." + want);
    }

    /** "C:\Users\kim\..." · "/img/Users/kim/..." 에서 사용자 이름을 뽑는다. */
    static String userFromPath(String path) {
        String p = path.replace('\\', '/');
        String lower = p.toLowerCase(Locale.ROOT);
        for (String marker : new String[]{"/users/", "/documents and settings/"}) {
            int i = lower.indexOf(marker);
            if (i >= 0) {
                int s = i + marker.length();
                int e = p.indexOf('/', s);
                return e < 0 ? p.substring(s) : p.substring(s, e);
            }
        }
        return "";
    }

    static String normalizeBrowser(String raw) {
        String b = raw.toLowerCase(Locale.ROOT);
        if (b.contains("edge")) {
            return "Microsoft Edge";
        }
        if (b.contains("whale")) {
            return "Naver Whale";
        }
        if (b.contains("chrome")) {
            return "Google Chrome";
        }
        if (b.contains("firefox") || b.contains("mozilla")) {
            return "Firefox";
        }
        if (b.contains("brave")) {
            return "Brave";
        }
        if (b.contains("opera")) {
            return "Opera";
        }
        if (b.contains("internet explorer") || b.contains("webcache") || b.equals("ie")) {
            return "Internet Explorer";
        }
        return raw.trim();
    }
}
