package org.sllm.autopsy;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * OpenAI 호환 API 클라이언트(llama.cpp llama-server · Ollama · LM Studio 등).
 * 스트리밍 응답은 SSE 줄 단위로 읽고, cancel() 은 연결을 끊어 읽기를 멈춘다.
 */
final class LlmClient {

    private final String baseUrl;
    private final String apiKey;
    private volatile HttpURLConnection active;
    private volatile boolean cancelled;
    private volatile boolean stopped; // 이번 응답만 끊음(반복 감지 등)

    LlmClient(String baseUrl, String apiKey) {
        String b = baseUrl.trim();
        while (b.endsWith("/")) {
            b = b.substring(0, b.length() - 1);
        }
        if (b.endsWith("/v1")) {
            b = b.substring(0, b.length() - 3);
        }
        this.baseUrl = b;
        this.apiKey = apiKey == null ? "" : apiKey.trim();
    }

    String baseUrl() {
        return baseUrl;
    }

    private HttpURLConnection open(String path, String method, int readTimeoutMs) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(baseUrl + path).openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(5000);
        c.setReadTimeout(readTimeoutMs);
        c.setRequestProperty("Accept", "application/json, text/event-stream");
        if (!apiKey.isEmpty()) {
            c.setRequestProperty("Authorization", "Bearer " + apiKey);
        }
        return c;
    }

    private static String readAll(InputStream in) throws IOException {
        if (in == null) {
            return "";
        }
        try (InputStream s = in) {
            return new String(s.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    /** GET 응답 본문. 2xx 가 아니면 IOException. */
    String get(String path) throws IOException {
        HttpURLConnection c = open(path, "GET", 10000);
        int code = c.getResponseCode();
        if (code / 100 != 2) {
            throw new IOException("HTTP " + code + " " + readAll(c.getErrorStream()));
        }
        return readAll(c.getInputStream());
    }

    /** 서버가 제공하는 모델 이름들(/v1/models). llama.cpp 라우터 · Ollama · LM Studio 는 여러 개다. */
    @SuppressWarnings("unchecked")
    List<String> listModels() throws IOException {
        List<String> out = new ArrayList<>();
        Object v = MiniJson.parse(get("/v1/models"));
        if (v instanceof Map) {
            Object data = ((Map<String, Object>) v).get("data");
            if (data instanceof List) {
                for (Object o : (List<Object>) data) {
                    if (o instanceof Map) {
                        String id = MiniJson.str((Map<String, Object>) o, "id");
                        if (!id.isEmpty() && !out.contains(id)) {
                            out.add(id);
                        }
                    }
                }
            }
        }
        return out;
    }

    /** llama-server 의 /props 에서 컨텍스트 크기. 다른 서버면 0. */
    @SuppressWarnings("unchecked")
    int contextSize() {
        try {
            Object v = MiniJson.parse(get("/props"));
            if (v instanceof Map) {
                Map<String, Object> m = (Map<String, Object>) v;
                Object dgs = m.get("default_generation_settings");
                if (dgs instanceof Map && ((Map<String, Object>) dgs).get("n_ctx") instanceof Number) {
                    return ((Number) ((Map<String, Object>) dgs).get("n_ctx")).intValue();
                }
                if (m.get("n_ctx") instanceof Number) {
                    return ((Number) m.get("n_ctx")).intValue();
                }
            }
        } catch (IOException | RuntimeException ex) {
            // llama.cpp 가 아닌 서버
        }
        return 0;
    }

    /** llama-server /health. 200=준비, 503=로딩 중, 0=연결 안 됨. */
    int health() {
        try {
            HttpURLConnection c = open("/health", "GET", 3000);
            return c.getResponseCode();
        } catch (IOException ex) {
            return 0;
        }
    }

    void cancel() {
        cancelled = true;
        HttpURLConnection c = active;
        if (c != null) {
            c.disconnect();
        }
    }

    /** 진행 중인 응답 하나만 끊는다. 취소와 달리 대화는 계속된다. */
    void stopStream() {
        stopped = true;
        HttpURLConnection c = active;
        if (c != null) {
            c.disconnect();
        }
    }

    boolean isCancelled() {
        return cancelled;
    }

    void resetCancel() {
        cancelled = false;
    }

    /** /v1/embeddings: texts 와 같은 순서의 벡터. */
    @SuppressWarnings("unchecked")
    float[][] embed(List<String> texts) throws IOException {
        HttpURLConnection c = open("/v1/embeddings", "POST", 600_000);
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        try {
            try (OutputStream out = c.getOutputStream()) {
                out.write(MiniJson.stringify(MiniJson.obj("input", new ArrayList<Object>(texts)))
                        .getBytes(StandardCharsets.UTF_8));
            }
            int code = c.getResponseCode();
            if (code / 100 != 2) {
                throw new IOException("HTTP " + code + ": " + BrowsingAnalysis.clip(readAll(c.getErrorStream()), 300));
            }
            Object v = MiniJson.parse(readAll(c.getInputStream()));
            float[][] out = new float[texts.size()][];
            Object data = v instanceof Map ? ((Map<String, Object>) v).get("data") : null;
            if (data instanceof List) {
                int i = 0;
                for (Object o : (List<Object>) data) {
                    if (!(o instanceof Map)) {
                        continue;
                    }
                    Map<String, Object> m = (Map<String, Object>) o;
                    int idx = m.get("index") instanceof Number ? ((Number) m.get("index")).intValue() : i;
                    Object e = m.get("embedding");
                    if (e instanceof List && idx >= 0 && idx < out.length) {
                        List<Object> l = (List<Object>) e;
                        float[] f = new float[l.size()];
                        for (int k = 0; k < f.length; k++) {
                            f[k] = ((Number) l.get(k)).floatValue();
                        }
                        out[idx] = f;
                    }
                    i++;
                }
            }
            for (float[] f : out) {
                if (f == null) {
                    throw new IOException("임베딩 응답에 빠진 항목이 있습니다");
                }
            }
            return out;
        } finally {
            c.disconnect();
        }
    }

    /**
     * /v1/chat/completions 스트리밍 호출. data: 줄마다 파싱한 청크를 넘긴다.
     * 취소되면 조용히 돌아온다(호출자가 isCancelled() 로 확인).
     */
    @SuppressWarnings("unchecked")
    void streamChat(String bodyJson, Consumer<Map<String, Object>> onChunk) throws IOException {
        HttpURLConnection c = open("/v1/chat/completions", "POST", 600_000);
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        active = c;
        stopped = false;
        try {
            if (cancelled) {
                return;
            }
            try (OutputStream out = c.getOutputStream()) {
                out.write(bodyJson.getBytes(StandardCharsets.UTF_8));
            }
            int code = c.getResponseCode();
            if (code / 100 != 2) {
                throw new IOException("HTTP " + code + ": " + BrowsingAnalysis.clip(readAll(c.getErrorStream()), 600));
            }
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while (!cancelled && !stopped && (line = r.readLine()) != null) {
                    if (line.startsWith("error:")) {
                        // llama.cpp 가 스트림 중에 알리는 오류(예: 컨텍스트 초과)
                        throw new IOException("HTTP 500: " + BrowsingAnalysis.clip(line.substring(6).trim(), 600));
                    }
                    if (!line.startsWith("data:")) {
                        continue;
                    }
                    String data = line.substring(5).trim();
                    if (data.equals("[DONE]")) {
                        break;
                    }
                    Object v;
                    try {
                        v = MiniJson.parse(data);
                    } catch (RuntimeException ex) {
                        continue;
                    }
                    if (v instanceof Map && ((Map<String, Object>) v).get("error") != null) {
                        throw new IOException("HTTP 500: " + BrowsingAnalysis.clip(data, 600));
                    }
                    if (v instanceof Map) {
                        onChunk.accept((Map<String, Object>) v);
                    }
                }
            }
        } catch (IOException ex) {
            if (!cancelled && !stopped) {
                throw ex;
            }
        } finally {
            active = null;
            c.disconnect();
        }
    }
}
