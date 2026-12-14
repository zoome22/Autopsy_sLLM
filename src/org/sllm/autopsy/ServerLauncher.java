package org.sllm.autopsy;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * llama.cpp 의 llama-server.exe 를 Autopsy 안에서 직접 띄운다. 대화용({@link #CHAT})과
 * 의미 검색용 임베딩({@link #EMBED}) 두 개를 각각 하나씩 관리하며, Autopsy 가 끝나면 함께 끝낸다.
 */
final class ServerLauncher {

    /** 대화 모델. 포트는 설정의 포트. */
    static final ServerLauncher CHAT = new ServerLauncher(false);
    /** 임베딩 모델. 포트는 설정의 포트 + 1. */
    static final ServerLauncher EMBED = new ServerLauncher(true);

    private static final int TAIL_LINES = 60;
    private static final long LOAD_TIMEOUT_MIN = 10;
    private static boolean hookInstalled;

    private final boolean embedding;
    private Process process;
    private String model = ""; // 띄운 모델 파일 이름
    private final Deque<String> tail = new ArrayDeque<>();

    private ServerLauncher(boolean embedding) {
        this.embedding = embedding;
    }

    int port() {
        return SllmSettings.localPort() + (embedding ? 1 : 0);
    }

    /** 이 창이 띄운 서버의 모델 파일 이름. 없으면 "". */
    synchronized String runningModel() {
        return isRunning() ? model : "";
    }

    synchronized boolean isRunning() {
        return process != null && process.isAlive();
    }

    synchronized String tail(int n) {
        List<String> l = new ArrayList<>(tail);
        return String.join("\n", l.subList(Math.max(0, l.size() - n), l.size()));
    }

    /** 두 서버 모두 끈다. */
    static void stopAll() {
        EMBED.stop();
        CHAT.stop();
    }

    /** model 로 실행하고 /health 가 200 이 될 때까지 기다린다(모델 적재 시간). */
    void start(File modelPath, Consumer<String> progress) throws IOException, InterruptedException {
        start(modelPath, progress, false);
    }

    /** cpuOnly 면 GPU 를 쓰지 않는다(색인을 마친 임베딩 서버가 대화 모델에 GPU 메모리를 양보할 때). */
    void start(File modelPath, Consumer<String> progress, boolean cpuOnly) throws IOException, InterruptedException {
        String modelFile = modelPath.getName();
        stop();
        synchronized (this) {
            File exe = SllmSettings.llamaServerExe();
            List<String> cmd = command(exe, modelPath);
            if (cpuOnly) {
                cmd.addAll(List.of("-ngl", "0"));
            }
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(exe.getParentFile()); // 옆의 ggml · CUDA DLL 을 찾도록
            pb.redirectErrorStream(true);
            tail.clear();
            process = pb.start();
            model = modelFile;
            Process p = process;
            Thread reader = new Thread(() -> drain(p), "sllm-llama-server-log");
            reader.setDaemon(true);
            reader.start();
            synchronized (ServerLauncher.class) {
                if (!hookInstalled) {
                    Runtime.getRuntime().addShutdownHook(new Thread(ServerLauncher::stopAll));
                    hookInstalled = true;
                }
            }
        }
        LlmClient probe = new LlmClient("http://127.0.0.1:" + port(), "");
        long deadline = System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(LOAD_TIMEOUT_MIN);
        int dots = 0;
        while (System.currentTimeMillis() < deadline) {
            if (!isRunning()) {
                String log = tail(12);
                throw new IOException("llama-server 가 모델을 띄우지 못하고 종료했습니다." + explain(log)
                        + "\n마지막 로그:\n" + log);
            }
            int code = probe.health();
            if (code == 200) {
                return;
            }
            progress.accept((embedding ? "의미 검색 모델 불러오는 중" : "모델 불러오는 중 (" + modelFile + ")")
                    + ".".repeat(1 + dots++ % 3));
            Thread.sleep(1000);
        }
        stop();
        throw new IOException("llama-server 가 " + LOAD_TIMEOUT_MIN + "분 안에 준비되지 않았습니다:\n" + tail(12));
    }

    /** llama-server 명령줄. 이 PC 에서만 받도록 127.0.0.1 에 묶는다. */
    private List<String> command(File exe, File modelPath) {
        List<String> cmd = new ArrayList<>(List.of(
                exe.getAbsolutePath(),
                "-m", modelPath.getAbsolutePath(),
                "--host", "127.0.0.1",
                "--port", String.valueOf(port())));
        if (embedding) {
            // 짧은 글(제목 · 검색어, 최대 200자) 16개씩 동시에. 슬롯당 512 토큰, KV 는 8비트로 메모리를 줄인다
            cmd.addAll(List.of("--embeddings", "--pooling", "last", "-c", "8192", "-np", "16",
                    "-ub", "1024", "-b", "4096", "-fa", "on", "-ctk", "q8_0", "-ctv", "q8_0"));
            return cmd;
        }
        cmd.addAll(List.of("-c", String.valueOf(SllmSettings.contextSize()),
                "--jinja")); // 모델의 채팅 템플릿(도구 호출 포함)을 쓴다
        if (SllmSettings.gpuLayers() >= 0) {
            cmd.add("-ngl");
            cmd.add(String.valueOf(SllmSettings.gpuLayers()));
        }
        for (String a : SllmSettings.extraArgs().split("\\s+")) {
            if (!a.isEmpty()) {
                cmd.add(a);
            }
        }
        return cmd;
    }

    private void drain(Process p) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                synchronized (this) {
                    tail.addLast(line.replaceAll("\u001B\\[[0-9;]*m", ""));
                    while (tail.size() > TAIL_LINES) {
                        tail.removeFirst();
                    }
                }
            }
        } catch (IOException ex) {
            // 프로세스 종료
        }
    }

    void stop() {
        Process p;
        synchronized (this) {
            p = process;
            process = null;
        }
        if (p == null || !p.isAlive()) {
            return;
        }
        p.destroy();
        try {
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
            }
        } catch (InterruptedException ex) {
            p.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }

    /** 흔한 실패 원인을 한 줄로. 모르면 빈 문자열. */
    static String explain(String log) {
        String l = log.toLowerCase(Locale.ROOT);
        if (l.contains("unknown pre-tokenizer") || l.contains("unknown model architecture")
                || l.contains("unknown architecture")) {
            return "\n→ 이 llama-server 버전이 이 모델 형식을 지원하지 않습니다. 목록에서 다른 모델을 고르거나, "
                    + "llama.cpp 를 새 버전으로 바꾸세요.";
        }
        if (l.contains("out of memory") || l.contains("failed to allocate") || l.contains("cudamalloc")) {
            return "\n→ GPU 메모리가 모자랍니다. 더 작은 모델을 고르거나, 고급 설정에서 GPU 레이어 수를 줄이거나 "
                    + "컨텍스트 크기를 낮추세요.";
        }
        if (l.contains("failed to open") || l.contains("no such file") || l.contains("invalid magic")) {
            return "\n→ 모델 파일을 읽지 못했습니다. 파일이 온전한 .gguf 인지 확인하세요.";
        }
        if (l.contains("address already in use") || l.contains("couldn't bind") || l.contains("failed to bind")) {
            return "\n→ 포트가 이미 쓰이고 있습니다. 고급 설정에서 다른 포트를 고르세요.";
        }
        return "";
    }
}
