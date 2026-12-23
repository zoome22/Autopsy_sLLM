package org.sllm.autopsy;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.function.Consumer;

/**
 * RAG용 색인. 방문 · 검색어 · 다운로드 · 북마크 기록과 브라우저 밖 아티팩트(실행 · USB · 최근 문서 등)를
 * 짧은 글(문서)로 바꿔 임베딩하고, 질문과 뜻이 가까운 문서를 찾는다. 쿠키 · 캐시는 이름이 뜻을 담지 않아 뺀다.
 * <p>
 * 같은 글은 한 번만 임베딩하고(여러 기록이 한 문서를 공유), 벡터는 int8 로 줄여 메모리를 아낀다.
 * 벡터는 케이스 폴더의 캐시 파일에 남겨 다음에 열 때 다시 계산하지 않는다.
 * <p>
 * RAG는 '비슷한 것 상위 몇 개' 라서 빠짐이 있을 수 있다. 건수 · 시각은 결정론적 도구로 확인한다.
 */
final class SemanticIndex {

    /** 글 목록을 같은 순서의 벡터로. */
    interface Embedder {
        float[][] embed(List<String> texts) throws IOException;
    }

    static final class Hit {
        final int doc;
        final float score;

        Hit(int doc, float score) {
            this.doc = doc;
            this.score = score;
        }
    }

    /** Qwen3-Embedding 은 질문 쪽에만 지시문을 붙인다. */
    static final String QUERY_PREFIX =
            "Instruct: Given a question about a person's activity on a computer (web browsing, programs, files, "
            + "devices, messages), retrieve matching records\nQuery: ";
    /**
     * 색인할 글의 최대 수. GPU 로 초당 약 100개라 4만 개면 7분 안팎. 큰 PC 이미지는 서로 다른 글이 수십만 개라
     * 다 색인하면 한 시간을 넘긴다. 넘으면 종류마다 몫을 나눠(적은 종류는 다, 많은 종류는 나머지를 나눠) 고르게 추린다.
     */
    static final int MAX_DOCS = 40_000;
    private static final int BATCH = 512;
    private static final int MAX_DOC = 200;
    private static final float MIN_SCORE = 0.3f;
    private static final float RELATIVE_CUTOFF = 0.8f; // 1등 점수의 80% 미만은 뺀다
    private static final String MAGIC = "SLLM-EMB-1";

    private final List<String> docs = new ArrayList<>();
    private final List<String> kinds = new ArrayList<>(); // history · search · … · other
    private final int webCount;
    /** 추리기 전 서로 다른 글의 수(추리지 않았으면 size() 와 같다). */
    private final int totalDocs;
    private final List<int[]> rows = new ArrayList<>();
    private byte[][] vec;
    private float[] scale;
    private volatile int done;
    private volatile boolean ready;
    private volatile boolean cancelled;
    private volatile Embedder embedder;

    SemanticIndex(List<WebRecord> records) {
        this(records, Collections.emptyList());
    }

    /**
     * 행 번호는 records 의 순서를 그대로 쓰고, others 의 j 번째 행은 records.size() + j 번이다.
     */
    SemanticIndex(List<WebRecord> records, List<CaseRecord> others) {
        this(records, others, MAX_DOCS);
    }

    SemanticIndex(List<WebRecord> records, List<CaseRecord> others, int maxDocs) {
        this.webCount = records.size();
        Map<String, List<Integer>> byDoc = new LinkedHashMap<>();
        Map<String, String> kindOf = new HashMap<>();
        Map<String, String> groupOf = new HashMap<>(); // 몫을 나눌 묶음: 웹 종류 또는 기타 아티팩트의 종류
        for (int i = 0; i < records.size(); i++) {
            String d = docText(records.get(i));
            if (d != null) {
                byDoc.computeIfAbsent(d, k -> new ArrayList<>()).add(i);
                kindOf.putIfAbsent(d, records.get(i).kind.key);
                groupOf.putIfAbsent(d, records.get(i).kind.key);
            }
        }
        for (int j = 0; j < others.size(); j++) {
            CaseRecord r = others.get(j);
            String d = OtherArtifacts.docText(r);
            if (d == null) {
                continue;
            }
            byDoc.computeIfAbsent(d, k -> new ArrayList<>()).add(webCount + j);
            kindOf.putIfAbsent(d, "other");
            groupOf.putIfAbsent(d, "other:" + r.type);
        }
        this.totalDocs = byDoc.size();
        java.util.Set<String> keep = byDoc.size() <= maxDocs ? null : pick(new ArrayList<>(byDoc.keySet()), groupOf, maxDocs);
        byDoc.forEach((d, l) -> {
            if (keep != null && !keep.contains(d)) {
                return;
            }
            docs.add(d);
            kinds.add(kindOf.get(d));
            rows.add(l.stream().mapToInt(Integer::intValue).toArray());
        });
    }

    /**
     * 글을 max 개로 추린다. 묶음(웹 종류 · 기타 종류)마다 몫을 나눠, 적은 묶음(검색어 · 다운로드 · USB 등)은 다 남기고
     * 많은 묶음(방문 기록 등)은 남는 몫 안에서 시간 전체에 고르게 고른다(글은 처음 나온 시각순).
     */
    static java.util.Set<String> pick(List<String> ordered, Map<String, String> groupOf, int max) {
        Map<String, List<String>> groups = new LinkedHashMap<>();
        for (String d : ordered) {
            groups.computeIfAbsent(groupOf.get(d), k -> new ArrayList<>()).add(d);
        }
        List<List<String>> bySize = new ArrayList<>(groups.values());
        bySize.sort(java.util.Comparator.comparingInt(List::size));
        java.util.Set<String> keep = new java.util.HashSet<>();
        int left = max;
        for (int g = 0; g < bySize.size(); g++) {
            List<String> l = bySize.get(g);
            int quota = Math.min(l.size(), left / (bySize.size() - g));
            for (int i = 0; i < quota; i++) {
                keep.add(l.get((int) ((long) i * l.size() / quota)));
            }
            left -= quota;
        }
        return keep;
    }

    /** 추리기 전 서로 다른 글의 수. size() 보다 크면 색인이 일부만 덮는다. */
    int totalDocs() {
        return totalDocs;
    }

    /**
     * 기록 한 줄을 임베딩할 글로. 뜻이 없는 종류는 null. 제목이 있으면 제목 + 도메인만 쓴다 — URL 은 토큰이 많아
     * 색인이 느려지고, 같은 페이지의 다른 주소(추적 인자 등)가 한 문서로 묶여 색인할 글도 줄어든다.
     */
    static String docText(WebRecord r) {
        String label;
        String text = r.text.trim();
        switch (r.kind) {
            case HISTORY:
                label = "방문";
                break;
            case SEARCH:
                label = "검색어";
                break;
            case DOWNLOAD:
                label = "다운로드";
                text = text.substring(Math.max(text.lastIndexOf('\\'), text.lastIndexOf('/')) + 1);
                break;
            case BOOKMARK:
                label = "북마크";
                break;
            default:
                return null;
        }
        StringBuilder b = new StringBuilder(label).append(": ");
        if (r.kind == WebRecord.Kind.SEARCH && !text.isEmpty()) {
            b.append(text);
        } else if (!text.isEmpty()) {
            b.append(text).append(" | ").append(r.host);
        } else {
            String url = decode(r.url).replaceFirst("^[a-zA-Z][a-zA-Z0-9+.-]*://", "");
            b.append(url.isEmpty() ? r.host : url);
        }
        String s = b.toString().replaceAll("\\s+", " ").trim();
        return s.length() <= MAX_DOC ? s : s.substring(0, MAX_DOC);
    }

    private static String decode(String url) {
        try {
            return URLDecoder.decode(url.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            return url;
        }
    }

    int size() {
        return docs.size();
    }

    String doc(int i) {
        return docs.get(i);
    }

    String kind(int i) {
        return kinds.get(i);
    }

    /** 행 번호가 브라우저 밖 아티팩트면 true. */
    boolean isOther(int row) {
        return row >= webCount;
    }

    /** 브라우저 밖 아티팩트 행 번호 → others 의 번호. */
    int otherIndex(int row) {
        return row - webCount;
    }

    /** 그 문서를 공유하는 기록들의 번호(records 기준, 시각순). */
    int[] rows(int i) {
        return rows.get(i);
    }

    boolean ready() {
        return ready;
    }

    void cancel() {
        cancelled = true;
    }

    boolean cancelled() {
        return cancelled;
    }

    String progressText() {
        int n = docs.size();
        return n == 0 ? "100%" : (int) (100L * done / n) + "%";
    }

    /**
     * 모든 문서를 임베딩한다. cache 파일에 있는 글은 다시 계산하지 않고, 새로 만든 벡터는 cache 에 더해 저장한다.
     * cache 가 null 이면 저장하지 않는다. 취소되면 그때까지 만든 것만 저장하고 돌아온다.
     */
    void build(Embedder e, File cache, String modelName, Consumer<String> progress) throws IOException {
        Map<String, Object[]> saved = cache == null ? new HashMap<>() : load(cache, modelName);
        int n = docs.size();
        byte[][] v = new byte[n][];
        float[] sc = new float[n];
        List<Integer> todo = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Object[] c = saved.get(docs.get(i));
            if (c != null) {
                v[i] = (byte[]) c[0];
                sc[i] = (Float) c[1];
            } else {
                todo.add(i);
            }
        }
        done = n - todo.size();
        boolean added = false;
        try {
            for (int from = 0; from < todo.size() && !cancelled; from += BATCH) {
                List<Integer> part = todo.subList(from, Math.min(todo.size(), from + BATCH));
                List<String> texts = new ArrayList<>(part.size());
                part.forEach(i -> texts.add(docs.get(i)));
                float[][] f = e.embed(texts);
                for (int k = 0; k < part.size(); k++) {
                    int i = part.get(k);
                    float[] q = normalize(f[k]);
                    float max = 1e-9f;
                    for (float x : q) {
                        max = Math.max(max, Math.abs(x));
                    }
                    byte[] b = new byte[q.length];
                    for (int j = 0; j < q.length; j++) {
                        b[j] = (byte) Math.round(q[j] / max * 127f);
                    }
                    v[i] = b;
                    sc[i] = max / 127f;
                    saved.put(docs.get(i), new Object[]{b, sc[i]});
                    added = true;
                }
                done += part.size();
                progress.accept("RAG 색인 " + progressText());
            }
        } finally {
            if (added && cache != null) {
                save(cache, modelName, saved);
            }
        }
        if (cancelled) {
            return;
        }
        vec = v;
        scale = sc;
        embedder = e;
        ready = true;
    }

    /** 질문과 뜻이 가까운 문서. kind(history · … · other)가 null 이면 모든 종류. 1등과 차이가 큰 것은 뺀다. */
    List<Hit> search(String query, String kind, int k) throws IOException {
        if (!ready) {
            return Collections.emptyList();
        }
        float[] q = normalize(embedder.embed(List.of(QUERY_PREFIX + query))[0]);
        PriorityQueue<Hit> top = new PriorityQueue<>((a, b) -> Float.compare(a.score, b.score));
        for (int i = 0; i < vec.length; i++) {
            if (kind != null && !kinds.get(i).equals(kind)) {
                continue;
            }
            byte[] d = vec[i];
            if (d.length != q.length) {
                continue;
            }
            float dot = 0;
            for (int j = 0; j < d.length; j++) {
                dot += q[j] * d[j];
            }
            float s = dot * scale[i];
            if (top.size() < k) {
                top.add(new Hit(i, s));
            } else if (s > top.peek().score) {
                top.poll();
                top.add(new Hit(i, s));
            }
        }
        List<Hit> out = new ArrayList<>(top);
        out.sort((a, b) -> Float.compare(b.score, a.score));
        if (!out.isEmpty()) {
            float cut = Math.max(MIN_SCORE, out.get(0).score * RELATIVE_CUTOFF);
            out.removeIf(h -> h.score < cut);
        }
        return out;
    }

    private static float[] normalize(float[] v) {
        double n = 0;
        for (float x : v) {
            n += x * x;
        }
        float inv = n == 0 ? 0 : (float) (1 / Math.sqrt(n));
        float[] o = new float[v.length];
        for (int i = 0; i < v.length; i++) {
            o[i] = v[i] * inv;
        }
        return o;
    }

    // ------------------------------------------------------------ 캐시 파일

    /** 글 → {int8 벡터, 배율}. 파일이 없거나 다른 모델이면 빈 맵. */
    static Map<String, Object[]> load(File f, String modelName) {
        Map<String, Object[]> m = new HashMap<>();
        if (!f.isFile()) {
            return m;
        }
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(f.toPath())))) {
            if (!MAGIC.equals(in.readUTF()) || !modelName.toLowerCase(Locale.ROOT).equals(in.readUTF())) {
                return m;
            }
            int n = in.readInt();
            for (int i = 0; i < n; i++) {
                String t = in.readUTF();
                float s = in.readFloat();
                byte[] b = new byte[in.readUnsignedShort()];
                in.readFully(b);
                m.put(t, new Object[]{b, s});
            }
        } catch (IOException | RuntimeException ex) {
            m.clear(); // 깨진 캐시는 버리고 다시 만든다
        }
        return m;
    }

    static void save(File f, String modelName, Map<String, Object[]> m) throws IOException {
        Files.createDirectories(f.getAbsoluteFile().getParentFile().toPath());
        File tmp = new File(f.getPath() + ".tmp");
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(tmp.toPath())))) {
            out.writeUTF(MAGIC);
            out.writeUTF(modelName.toLowerCase(Locale.ROOT));
            out.writeInt(m.size());
            for (Map.Entry<String, Object[]> e : m.entrySet()) {
                byte[] b = (byte[]) e.getValue()[0];
                out.writeUTF(e.getKey());
                out.writeFloat((Float) e.getValue()[1]);
                out.writeShort(b.length);
                out.write(b);
            }
        }
        Files.move(tmp.toPath(), f.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }
}
