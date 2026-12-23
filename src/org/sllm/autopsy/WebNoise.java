package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * 웹 아티팩트의 백그라운드 기록 분류: 광고 · 추적, CDN · 정적 파일, 시스템 · 업데이트. 백그라운드 기록은 버리지 않고
 * {@link HiddenWeb} 에 아티팩트 ID 만 남겨, 그 도메인을 물으면 다시 읽는다.
 * 판단은 코드 목록으로만 한다(설명할 수 있고 같은 입력에 늘 같은 결과).
 */
final class WebNoise {

    enum Category {
        AD("광고·추적"), CDN("CDN·정적 파일"), SYSTEM("시스템·업데이트"),
        /** 백그라운드 기록은 아니지만 종류별 상한을 넘어 메모리에 올리지 않은 행. */
        SAMPLED("상한 초과");

        final String label;

        Category(String label) {
            this.label = label;
        }
    }

    private WebNoise() {
    }

    /** 광고 · 추적 · 분석. 호스트 자신이나 상위 도메인이 들어 있으면 해당. */
    private static final Set<String> AD = Set.of(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com",
            "googletagmanager.com", "googletagservices.com", "adservice.google.com", "2mdn.net",
            "scorecardresearch.com", "criteo.com", "criteo.net", "adnxs.com", "taboola.com", "outbrain.com",
            "rubiconproject.com", "pubmatic.com", "casalemedia.com", "openx.net", "adsrvr.org",
            "amazon-adsystem.com", "moatads.com", "quantserve.com", "hotjar.com", "mixpanel.com", "segment.io",
            "nr-data.net", "demdex.net", "everesttech.net", "bluekai.com", "smartadserver.com", "adform.net",
            "bidswitch.net", "teads.tv", "mathtag.com", "krxd.net", "serving-sys.com", "yieldmo.com",
            "advertising.com", "adsafeprotected.com", "doubleverify.com", "branch.io", "appsflyer.com",
            "adjust.com", "clarity.ms", "bat.bing.com", "ads.linkedin.com", "analytics.tiktok.com",
            "connect.facebook.net", "pixel.facebook.com", "an.facebook.com",
            // 국내
            "mobon.net", "dable.io", "realclick.co.kr", "tenping.kr", "acecounter.com", "nasmedia.co.kr",
            "adcr.naver.com", "veta.naver.com", "tivan.naver.com", "lcs.naver.com", "wcs.naver.net",
            "nlog.naver.com", "cr.naver.com", "display.ad.daum.net", "ad.daum.net", "track.tiara.kakao.com",
            "stat.tiara.kakao.com", "tiara.kakao.com", "ad.kakao.com", "kyson.kakao.com");

    /** CDN · 정적 리소스 전용 호스트(사용자가 올린 파일을 내려 주는 곳은 넣지 않는다). */
    private static final Set<String> CDN = Set.of(
            "gstatic.com", "ytimg.com", "ggpht.com", "fonts.googleapis.com", "ajax.googleapis.com",
            "akamaihd.net", "akamaized.net", "akamai.net", "edgekey.net", "edgesuite.net", "fastly.net",
            "fastly-edge.com", "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com", "bootstrapcdn.com",
            "fbcdn.net", "cdninstagram.com", "twimg.com", "msecnd.net", "azureedge.net", "pstatic.net",
            "daumcdn.net", "kakaocdn.net", "pstatic.co.kr", "jquery.com", "fontawesome.com", "typekit.net",
            "sstatic.net", "redditstatic.com", "licdn.com", "b-cdn.net", "cdn.ampproject.org");

    /** OS · 브라우저 업데이트 · 연결 확인 · 인증서 · 원격 측정. */
    private static final Set<String> SYSTEM = Set.of(
            "windowsupdate.com", "update.microsoft.com", "msftconnecttest.com", "msftncsi.com",
            "events.data.microsoft.com", "vortex.data.microsoft.com", "telemetry.microsoft.com",
            "delivery.mp.microsoft.com", "gvt1.com", "gvt2.com", "gvt3.com", "update.googleapis.com",
            "safebrowsing.googleapis.com", "clients2.google.com", "clientservices.googleapis.com",
            "push.services.mozilla.com", "telemetry.mozilla.org", "detectportal.firefox.com",
            "aus5.mozilla.org", "ocsp.digicert.com", "ocsp.pki.goog", "crl.microsoft.com");

    /** 정적 파일(캐시에서만 백그라운드 기록으로 본다). */
    private static final Pattern STATIC = Pattern.compile(
            "(?i)\\.(js|mjs|css|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|map)$");
    /** 받는 파일처럼 보이는 URL 은 어디서 왔든 남긴다. */
    private static final Pattern FILE = Pattern.compile(
            "(?i)\\.(exe|msi|msix|zip|7z|rar|tar|gz|iso|img|dmg|apk|bat|cmd|ps1|vbs|jar|torrent|docx?|xlsx?|pptx?|pdf|hwpx?)$");

    /**
     * 백그라운드 기록이면 분류, 아니면 null. 검색어 · 다운로드 · 북마크, 안티포렌식 어휘, 받는 파일 URL 은 백그라운드 기록으로 보지 않는다.
     * 방문 기록은 광고 · 시스템만, 쿠키는 광고만, 캐시는 셋 다와 정적 파일까지 백그라운드 기록으로 본다.
     */
    static Category classify(WebRecord r) {
        if (r.kind == WebRecord.Kind.SEARCH || r.kind == WebRecord.Kind.DOWNLOAD
                || r.kind == WebRecord.Kind.BOOKMARK || important(r)) {
            return null;
        }
        Category c = hostCategory(r.host);
        switch (r.kind) {
            case HISTORY:
                return c == Category.AD || c == Category.SYSTEM ? c : null;
            case COOKIE:
                return c == Category.AD ? c : null;
            case CACHE:
                if (c != null) {
                    return c;
                }
                return STATIC.matcher(path(r.url)).find() ? Category.CDN : null;
            default:
                return null;
        }
    }

    /** 상한을 넘어도 늘 메모리에 남길 행: 안티포렌식 어휘 · 받는 파일 URL. */
    static boolean important(WebRecord r) {
        return FILE.matcher(path(r.url)).find() || BrowsingDigest.containsAf(r.url + " " + r.text);
    }

    /** 호스트(또는 그 상위 도메인)가 목록에 있으면 그 분류, 없으면 null. */
    static Category hostCategory(String host) {
        String h = host == null ? "" : host.toLowerCase(Locale.ROOT);
        if (h.startsWith("ocsp.") || h.startsWith("crl.")) {
            return Category.SYSTEM;
        }
        for (String s = h; !s.isEmpty(); ) {
            if (AD.contains(s)) {
                return Category.AD;
            }
            if (CDN.contains(s)) {
                return Category.CDN;
            }
            if (SYSTEM.contains(s)) {
                return Category.SYSTEM;
            }
            int dot = s.indexOf('.');
            if (dot < 0) {
                break;
            }
            s = s.substring(dot + 1);
        }
        return null;
    }

    /** URL 에서 경로만(쿼리 · 조각 뗌). */
    private static String path(String url) {
        int e = url.length();
        for (char ch : new char[]{'?', '#'}) {
            int i = url.indexOf(ch);
            if (i >= 0 && i < e) {
                e = i;
            }
        }
        return url.substring(0, e);
    }

    /**
     * 백그라운드 기록이 아닌 행이 max 를 넘으면 시각순으로 고르게 남기고 나머지는 dropped 로 넘긴다. 중요한 행은 늘 남긴다.
     * 앞에서 자르지 않으므로 특정 기간이 통째로 빠지지 않는다.
     */
    static List<WebRecord> thin(List<WebRecord> kept, int max, Consumer<WebRecord> dropped) {
        if (kept.size() <= max) {
            return kept;
        }
        List<WebRecord> must = new ArrayList<>();
        List<WebRecord> rest = new ArrayList<>();
        for (WebRecord r : kept) {
            (important(r) ? must : rest).add(r);
        }
        rest.sort(Comparator.comparingLong(r -> r.time));
        int room = Math.max(0, max - must.size());
        List<WebRecord> out = new ArrayList<>(must);
        int n = rest.size();
        int j = 0; // 다음에 남길 rest 의 칸
        for (int i = 0; i < room && i < n; i++) {
            int pick = (int) ((long) i * n / room);
            for (; j < pick; j++) {
                dropped.accept(rest.get(j));
            }
            out.add(rest.get(pick));
            j = pick + 1;
        }
        for (; j < n; j++) {
            dropped.accept(rest.get(j));
        }
        return out;
    }
}
