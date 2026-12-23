package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardArtifact.ARTIFACT_TYPE;
import org.sleuthkit.datamodel.BlackboardAttribute;
import org.sleuthkit.datamodel.BlackboardAttribute.ATTRIBUTE_TYPE;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/** Recent Activity 등이 블랙보드에 올린 웹 아티팩트를 WebRecord 로 읽는다. */
final class BlackboardLoader {

    private final SleuthkitCase skCase;
    private final Long dataSourceId; // null = 전체
    private final Map<Long, String> sourcePathCache = new HashMap<>();
    /**
     * 쿠키 · 캐시는 수백만 건이 흔하고 분석에는 일부만 쓰여(쿠키 도메인 집계 · 교차 검증), 백그라운드 기록을 걸러도 넘으면
     * 이만큼만 메모리에 둔다. 넘친 행도 ID 는 {@link HiddenWeb} 에 남는다.
     */
    static final int COOKIE_CACHE_MAX = 200_000;
    /** 다 읽지 못한 종류. 지금은 모든 행을 훑고 넘친 행도 ID 로 남기므로 비어 있다(호환용). */
    final List<ArtifactLoader.Cut> cuts = new ArrayList<>();
    /** 메모리에 올리지 않은 행(백그라운드 기록 · 상한 초과)의 ID 와 호스트별 건수. */
    final HiddenWeb hidden = new HiddenWeb();

    BlackboardLoader(Case c, Long dataSourceId) {
        this.skCase = c.getSleuthkitCase();
        this.dataSourceId = dataSourceId;
    }

    List<WebRecord> load(Consumer<String> progress, int maxPerType) throws TskCoreException {
        List<WebRecord> out = new ArrayList<>();
        read(out, progress, "방문 기록", ARTIFACT_TYPE.TSK_WEB_HISTORY, WebRecord.Kind.HISTORY, maxPerType);
        read(out, progress, "검색어", ARTIFACT_TYPE.TSK_WEB_SEARCH_QUERY, WebRecord.Kind.SEARCH, maxPerType);
        read(out, progress, "다운로드", ARTIFACT_TYPE.TSK_WEB_DOWNLOAD, WebRecord.Kind.DOWNLOAD, maxPerType);
        read(out, progress, "북마크", ARTIFACT_TYPE.TSK_WEB_BOOKMARK, WebRecord.Kind.BOOKMARK, maxPerType);
        read(out, progress, "쿠키", ARTIFACT_TYPE.TSK_WEB_COOKIE, WebRecord.Kind.COOKIE, maxPerType);
        read(out, progress, "캐시", ARTIFACT_TYPE.TSK_WEB_CACHE, WebRecord.Kind.CACHE, maxPerType);
        return out;
    }

    /**
     * 종류 하나의 모든 행을 훑는다. 백그라운드 기록(광고 · CDN · 시스템)은 ID 만 남기고, 나머지가 상한을 넘으면 시각순으로
     * 고르게 남기고 넘친 행도 ID 로 남긴다. 그래서 호스트별 건수는 늘 전체 기준이다.
     */
    private void read(List<WebRecord> out, Consumer<String> progress, String label, ARTIFACT_TYPE type,
            WebRecord.Kind kind, int max) throws TskCoreException {
        progress.accept(label + " 읽는 중…");
        List<BlackboardArtifact> all = dataSourceId == null
                ? skCase.getBlackboardArtifacts(type)
                : skCase.getBlackboard().getArtifacts(type.getTypeID(), dataSourceId);
        if (kind == WebRecord.Kind.COOKIE || kind == WebRecord.Kind.CACHE) {
            max = Math.min(max, COOKIE_CACHE_MAX);
        }
        List<BlackboardArtifact> arts = new ArrayList<>(all);
        all = null;
        List<WebRecord> kept = new ArrayList<>();
        ArtifactLoader.eachWithAttributes(skCase, arts, label, progress, a -> {
            WebRecord r = map(kind, a, attributes(a));
            if (r == null) {
                return;
            }
            WebNoise.Category c = WebNoise.classify(r);
            if (c == null) {
                kept.add(r);
            } else {
                hidden.add(r, c);
            }
        });
        out.addAll(WebNoise.thin(kept, max, r -> hidden.add(r, WebNoise.Category.SAMPLED)));
    }

    private static Map<Integer, BlackboardAttribute> attributes(BlackboardArtifact a) throws TskCoreException {
        Map<Integer, BlackboardAttribute> at = new HashMap<>();
        for (BlackboardAttribute x : a.getAttributes()) {
            at.putIfAbsent(x.getAttributeType().getTypeID(), x);
        }
        return at;
    }

    /** 다시 읽을 때 한 번에 묻는 ID 수(SQL IN 목록 길이). */
    private static final int FETCH_CHUNK = 500;

    /** 숨긴 행을 아티팩트 ID 로 다시 읽는다. 질문 처리 스레드에서 불린다. */
    synchronized List<WebRecord> fetch(long[] ids) throws TskCoreException {
        List<WebRecord> out = new ArrayList<>();
        for (int from = 0; from < ids.length; from += FETCH_CHUNK) {
            int to = Math.min(ids.length, from + FETCH_CHUNK);
            StringBuilder in = new StringBuilder();
            for (int i = from; i < to; i++) {
                in.append(i == from ? "" : ",").append(ids[i]);
            }
            List<BlackboardArtifact> arts = new ArrayList<>(
                    skCase.getBlackboard().getDataArtifactsWhere("artifacts.artifact_id IN (" + in + ")"));
            skCase.getBlackboard().loadBlackboardAttributes(arts);
            for (BlackboardArtifact a : arts) {
                WebRecord.Kind kind = kindOf(a.getArtifactTypeID());
                WebRecord r = kind == null ? null : map(kind, a, attributes(a));
                if (r != null) {
                    out.add(r);
                }
            }
        }
        return out;
    }

    private static WebRecord.Kind kindOf(int typeId) {
        if (typeId == ARTIFACT_TYPE.TSK_WEB_HISTORY.getTypeID()) {
            return WebRecord.Kind.HISTORY;
        } else if (typeId == ARTIFACT_TYPE.TSK_WEB_SEARCH_QUERY.getTypeID()) {
            return WebRecord.Kind.SEARCH;
        } else if (typeId == ARTIFACT_TYPE.TSK_WEB_DOWNLOAD.getTypeID()) {
            return WebRecord.Kind.DOWNLOAD;
        } else if (typeId == ARTIFACT_TYPE.TSK_WEB_BOOKMARK.getTypeID()) {
            return WebRecord.Kind.BOOKMARK;
        } else if (typeId == ARTIFACT_TYPE.TSK_WEB_COOKIE.getTypeID()) {
            return WebRecord.Kind.COOKIE;
        } else if (typeId == ARTIFACT_TYPE.TSK_WEB_CACHE.getTypeID()) {
            return WebRecord.Kind.CACHE;
        }
        return null;
    }

    private WebRecord map(WebRecord.Kind kind, BlackboardArtifact a, Map<Integer, BlackboardAttribute> at) {
        String path = sourcePath(a);
        String user = WebRecord.userFromPath(path);
        String browser = str(at, ATTRIBUTE_TYPE.TSK_PROG_NAME);
        if (browser.isEmpty()) {
            browser = WebRecord.normalizeBrowser(path);
            if (browser.equals(path.trim())) {
                browser = "";
            }
        }
        String url = str(at, ATTRIBUTE_TYPE.TSK_URL);
        String domain = str(at, ATTRIBUTE_TYPE.TSK_DOMAIN);
        long id = a.getArtifactID();
        switch (kind) {
            case HISTORY:
                return new WebRecord(kind, time(at, ATTRIBUTE_TYPE.TSK_DATETIME_ACCESSED), url, domain,
                        str(at, ATTRIBUTE_TYPE.TSK_TITLE), browser, user,
                        prefixed("referrer ", str(at, ATTRIBUTE_TYPE.TSK_REFERRER)), id);
            case SEARCH: {
                if (url.isEmpty() && !domain.isEmpty()) {
                    url = "https://" + domain + "/";
                }
                return new WebRecord(kind, time(at, ATTRIBUTE_TYPE.TSK_DATETIME_ACCESSED), url, domain,
                        str(at, ATTRIBUTE_TYPE.TSK_TEXT), browser, user, "", id);
            }
            case DOWNLOAD: {
                long t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_ACCESSED);
                if (t <= 0) {
                    t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME);
                }
                return new WebRecord(kind, t, url, domain, str(at, ATTRIBUTE_TYPE.TSK_PATH), browser, user, "", id);
            }
            case COOKIE: {
                // 쿠키 값(TSK_VALUE)은 분석에 쓰지 않으므로 읽지 않는다.
                long t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_ACCESSED);
                if (t <= 0) {
                    t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME);
                }
                if (t <= 0) {
                    t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_CREATED);
                }
                String host = domain.isEmpty() ? url : domain;
                return new WebRecord(kind, t, url, host, str(at, ATTRIBUTE_TYPE.TSK_NAME), browser, user, "", id);
            }
            case BOOKMARK: {
                long t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_CREATED);
                return new WebRecord(kind, t, url, domain, str(at, ATTRIBUTE_TYPE.TSK_TITLE), browser, user, "", id);
            }
            case CACHE: {
                long t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_CREATED);
                if (t <= 0) {
                    t = time(at, ATTRIBUTE_TYPE.TSK_DATETIME_ACCESSED);
                }
                return new WebRecord(kind, t, url, domain, "", browser, user, "", id);
            }
            default:
                return null;
        }
    }

    private static String prefixed(String p, String v) {
        return v.isEmpty() ? "" : p + v;
    }

    private static String str(Map<Integer, BlackboardAttribute> at, ATTRIBUTE_TYPE t) {
        BlackboardAttribute a = at.get(t.getTypeID());
        if (a == null) {
            return "";
        }
        String v = a.getDisplayString();
        return v == null ? "" : CaseRecord.repairAnsi(v);
    }

    private static long time(Map<Integer, BlackboardAttribute> at, ATTRIBUTE_TYPE t) {
        BlackboardAttribute a = at.get(t.getTypeID());
        if (a == null || a.getValueType() != BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME) {
            return 0;
        }
        return a.getValueLong();
    }

    /** 아티팩트가 달린 파일(예: …/Chrome/User Data/Default/History)의 경로. 같은 파일끼리 캐시한다. */
    private String sourcePath(BlackboardArtifact a) {
        return sourcePathCache.computeIfAbsent(a.getObjectID(), id -> {
            try {
                Content parent = a.getParent();
                return parent == null ? "" : parent.getUniquePath();
            } catch (TskCoreException ex) {
                return "";
            }
        });
    }
}
