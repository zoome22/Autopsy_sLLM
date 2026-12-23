package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 메모리에 올리지 않은 웹 행(백그라운드 기록 · 상한 초과). 행 대신 아티팩트 ID 와 호스트별 정확한 건수 · 기간만 남겨,
 * 그 호스트를 물으면 {@link Fetcher} 로 다시 읽는다. 300만 건이어도 ID 는 24MB 남짓이다.
 */
final class HiddenWeb {

    /** 아티팩트 ID 로 웹 행을 다시 읽는다(Autopsy 쪽 구현은 BlackboardLoader). */
    interface Fetcher {
        List<WebRecord> fetch(long[] artifactIds) throws Exception;
    }

    /** 호스트 · 종류 · 분류 하나. */
    static final class Group {
        final String host;
        final WebRecord.Kind kind;
        final WebNoise.Category category;
        int count;
        long first;
        long last;
        private long[] ids = new long[4];

        Group(String host, WebRecord.Kind kind, WebNoise.Category category) {
            this.host = host;
            this.kind = kind;
            this.category = category;
        }

        void add(long id, long time) {
            if (count == ids.length) {
                ids = Arrays.copyOf(ids, count * 2);
            }
            ids[count++] = id;
            if (time > 0) {
                first = first == 0 ? time : Math.min(first, time);
                last = Math.max(last, time);
            }
        }

        long[] ids() {
            return Arrays.copyOf(ids, count);
        }
    }

    private final Map<String, Group> groups = new HashMap<>();
    private final Map<WebNoise.Category, Integer> perCategory = new EnumMap<>(WebNoise.Category.class);
    private int total;

    synchronized void add(WebRecord r, WebNoise.Category c) {
        String key = r.host + "\u0000" + r.kind.ordinal() + "\u0000" + c.ordinal();
        groups.computeIfAbsent(key, k -> new Group(r.host, r.kind, c)).add(r.artifactId, r.time);
        perCategory.merge(c, 1, Integer::sum);
        total++;
    }

    synchronized int total() {
        return total;
    }

    synchronized boolean isEmpty() {
        return total == 0;
    }

    /** host 와 그 하위 도메인의 묶음(건수 많은 순). host 가 비면 빈 목록. */
    synchronized List<Group> forHost(String host) {
        List<Group> out = new ArrayList<>();
        if (host.isEmpty()) {
            return out;
        }
        for (Group g : groups.values()) {
            if (WebRecord.hostMatches(g.host, host)) {
                out.add(g);
            }
        }
        out.sort((a, b) -> Integer.compare(b.count, a.count));
        return out;
    }

    /** 종류 하나의 숨긴 건수. */
    synchronized int count(WebRecord.Kind kind) {
        int n = 0;
        for (Group g : groups.values()) {
            if (g.kind == kind) {
                n += g.count;
            }
        }
        return n;
    }

    /** 방문 기록에서 숨긴 도메인(등록 도메인 단위) → 건수, 많은 순 상위 max 개. */
    synchronized List<Map.Entry<String, Integer>> hiddenHistoryDomains(int max) {
        Map<String, Integer> m = new HashMap<>();
        for (Group g : groups.values()) {
            if (g.kind == WebRecord.Kind.HISTORY && g.category != WebNoise.Category.SAMPLED) {
                m.merge(WebRecord.domainOf(g.host), g.count, Integer::sum);
            }
        }
        List<Map.Entry<String, Integer>> l = new ArrayList<>(m.entrySet());
        l.sort((a, b) -> b.getValue() != a.getValue().intValue() ? b.getValue() - a.getValue() : a.getKey().compareTo(b.getKey()));
        return l.size() > max ? new ArrayList<>(l.subList(0, max)) : l;
    }

    /** "광고·추적 120,000건 · CDN·정적 파일 80,000건" 처럼 분류별 건수. */
    synchronized String summary() {
        StringBuilder b = new StringBuilder();
        perCategory.forEach((c, n) -> b.append(b.length() == 0 ? "" : " · ").append(c.label).append(' ').append(n).append("건"));
        return b.toString();
    }

    /** 분류별 상위 도메인(등록 도메인 단위, 분류마다 max 개). 지시문 · 보고에 쓴다. */
    synchronized Map<WebNoise.Category, List<String>> topDomains(int max) {
        Map<WebNoise.Category, Map<String, Integer>> m = new EnumMap<>(WebNoise.Category.class);
        for (Group g : groups.values()) {
            m.computeIfAbsent(g.category, k -> new HashMap<>()).merge(WebRecord.domainOf(g.host), g.count, Integer::sum);
        }
        Map<WebNoise.Category, List<String>> out = new LinkedHashMap<>();
        m.forEach((c, d) -> {
            List<Map.Entry<String, Integer>> l = new ArrayList<>(d.entrySet());
            l.sort((a, b) -> b.getValue() - a.getValue());
            List<String> s = new ArrayList<>();
            for (int i = 0; i < Math.min(max, l.size()); i++) {
                s.add(l.get(i).getKey() + " " + l.get(i).getValue() + "건");
            }
            out.put(c, s);
        });
        return out;
    }

    /**
     * 묶음들에서 다시 읽을 ID 를 최대 max 개 고른다. 묶음마다 몫을 나눠(작은 묶음은 전부) 큰 묶음이 다 차지하지 않게 하고,
     * 묶음 안에서는 고르게 고른다.
     */
    static long[] pickIds(List<Group> gs, int max) {
        int[] take = new int[gs.size()];
        int left = max;
        int open = gs.size();
        boolean[] done = new boolean[gs.size()];
        while (left > 0 && open > 0) {
            int share = Math.max(1, left / open);
            boolean progressed = false;
            for (int i = 0; i < gs.size() && left > 0; i++) {
                if (done[i]) {
                    continue;
                }
                int add = Math.min(share, Math.min(left, gs.get(i).count - take[i]));
                take[i] += add;
                left -= add;
                progressed |= add > 0;
                if (take[i] >= gs.get(i).count) {
                    done[i] = true;
                    open--;
                }
            }
            if (!progressed) {
                break;
            }
        }
        long[] out = new long[max - left];
        int k = 0;
        for (int i = 0; i < gs.size(); i++) {
            long[] ids = gs.get(i).ids(); // 묶음은 불러오기가 끝난 뒤에는 바뀌지 않는다
            int n = ids.length;
            for (int j = 0; j < take[i]; j++) {
                out[k++] = ids[(int) ((long) j * n / take[i])];
            }
        }
        return k == out.length ? out : Arrays.copyOf(out, k);
    }
}
