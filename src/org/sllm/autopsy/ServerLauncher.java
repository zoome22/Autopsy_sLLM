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
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * llama.cpp 의 llama-server.exe 를 Autopsy 안에서 직접 띄운다. 한 번에 하나만
 * 관리하며, Autopsy 가 끝나면 함께 끝낸다. 서버를 따로 띄워 쓰면 필요 없다.
 */
final class ServerLauncher {

    private static Process process;
    private static String model = ""; // 띄운 모델 파일 이름
    private static final Deque<String> TAIL = new ArrayDeque<>();
    private static boolean hookInstalled;

    private ServerLauncher() {
    }

    /** 이 창이 띄운 서버의 모델 파일 이름. 없으면 "". */
    static synchronized String runningModel() {
        return isRunning() ? model : "";
    }

    static synchronized boolean isRunning() {
        return process != null && process.isAlive();
    }

    static synchronized String tail(int n) {
        List<String> l = new ArrayList<>(TAIL);
        return String.join("\n", l.subList(Math.max(0, l.size() - n), l.size()));
    }

    /** modelFile 로 실행하고 /health 가 200 이 될 때까지 기다린다(모델 적재 시간). */
    static void start(String modelFile, Consumer<String> progress) throws IOException, InterruptedException {
        stop();
        synchronized (ServerLauncher.class) {
            File exe = SllmSettings.llamaServerExe();
            List<String> cmd = new ArrayList<>();
            cmd.add(exe.getAbsolutePath());
            cmd.add("-m");
            cmd.add(new File(SllmSettings.modelDir(), modelFile).getAbsolutePath());
            cmd.add("-c");
            cmd.add(String.valueOf(SllmSettings.contextSize()));
            cmd.add("--host");
            cmd.add("127.0.0.1");
            cmd.add("--port");
            cmd.add(String.valueOf(SllmSettings.localPort()));
            cmd.add("--jinja");
            if (SllmSettings.gpuLayers() >= 0) {
                cmd.add("-ngl");
                cmd.add(String.valueOf(SllmSettings.gpuLayers()));
            }
            for (String a : SllmSettings.extraArgs().split("\\s+")) {
                if (!a.isEmpty()) {
                    cmd.add(a);
                }
            }
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(exe.getParentFile()); // 옆의 ggml · CUDA DLL 을 찾도록
            pb.redirectErrorStream(true);
            TAIL.clear();
            process = pb.start();
            model = modelFile;
            Process p = process;
            Thread reader = new Thread(() -> drain(p), "sllm-llama-server-log");
            reader.setDaemon(true);
            reader.start();
            if (!hookInstalled) {
                Runtime.getRuntime().addShutdownHook(new Thread(ServerLauncher::stop));
                hookInstalled = true;
            }
        }
        LlmClient probe = new LlmClient("http://127.0.0.1:" + SllmSettings.localPort(), "");
        long deadline = System.currentTimeMillis() + TimeUnit.MINUTES.toMillis(10);
        int dots = 0;
        while (System.currentTimeMillis() < deadline) {
            if (!isRunning()) {
                throw new IOException("llama-server 가 모델을 띄우지 못하고 종료했습니다. 마지막 로그:\n" + tail(12));
            }
            int code = probe.health();
            if (code == 200) {
                return;
            }
            progress.accept("모델 불러오는 중 (" + modelFile + ")" + ".".repeat(1 + dots++ % 3));
            Thread.sleep(1000);
        }
        stop();
        throw new IOException("llama-server 가 10분 안에 준비되지 않았습니다:\n" + tail(12));
    }

    private static void drain(Process p) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                synchronized (ServerLauncher.class) {
                    TAIL.addLast(line.replaceAll("\u001B\\[[0-9;]*m", ""));
                    while (TAIL.size() > 60) {
                        TAIL.removeFirst();
                    }
                }
            }
        } catch (IOException ex) {
            // 프로세스 종료
        }
    }

    static void stop() {
        Process p;
        synchronized (ServerLauncher.class) {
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
}
