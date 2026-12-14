package org.sllm.autopsy;

import java.util.Locale;

/** 웹 아티팩트 한 행. Autopsy 블랙보드에서 읽어 만든다(이 클래스는 Autopsy API 를 쓰지 않는다). */
final class WebRecord {

    enum Kind {
        HISTORY("history"), SEARCH("search"), DOWNLOAD("download"),
        COOKIE("cookie"), BOOKMARK("bookmark"), CACHE("cache");

        final String key;

        Kind(String key) {
            this.key = key;
        }

        static Kind fromKey(String k) {
            for (Kind x : values()) {
                if (x.key.equals(k)) {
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
