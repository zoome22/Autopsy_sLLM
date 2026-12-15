package org.sllm.autopsy;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.List;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * 처음 한 번 받는 것들: 모델을 돌릴 엔진(llama.cpp 의 llama-server)과 RAG용 임베딩 모델.
 * 엔진은 Autopsy 사용자 폴더에 푼다.
 * NVIDIA GPU(CUDA 13 이상 드라이버)면 CUDA 판, 아니면 CPU 판. 받은 파일은 SHA-256 으로 확인한다.
 * 엔진 zip 은 이 저장소의 릴리스에 올려 둔 것이다(llama.cpp b10635 에서 llama-server 에 필요한 파일만).
 */
final class EngineInstaller {

    static final String BUILD = "b10635";
    static final String SERVER_EXE = "llama-server.exe";
    private static final String BASE_URL = "https://github.com/zoome22/Autopsy_sLLM/releases/download/v1.0.0/";
    private static final int MIN_CUDA_MAJOR = 13;

    enum Variant {
        CUDA("llama-server-b10635-win-x64-cuda.zip",
                "FEA8F0B199A118CC0A6EEC1A3ADBA643329BB3F6DC8D77CC5D346114FCE7A73C", 536_514_091L),
        CPU("llama-server-b10635-win-x64-cpu.zip",
                "23E866433001215A33B413E28F7B3A92A43FA2288A8F7F2E5C3A33BC956BBDBB", 16_544_804L);

        final String file;
        final String sha256;
        final long size;

        Variant(String file, String sha256, long size) {
            this.file = file;
            this.sha256 = sha256;
            this.size = size;
        }
    }

    /** RAG용 임베딩 모델(Qwen 공식 GGUF). 모델 폴더에 같은 이름의 파일이 있으면 그것을 쓴다. */
    static final String EMBED_MODEL = "Qwen3-Embedding-0.6B-Q8_0.gguf";
    private static final String EMBED_URL =
            "https://huggingface.co/Qwen/Qwen3-Embedding-0.6B-GGUF/resolve/main/" + EMBED_MODEL;
    private static final String EMBED_SHA256 = "06507c7b42688469c4e7298b0a1e16deff06caf291cf0a5b278c308249c3e439";
    private static final long EMBED_SIZE = 639_150_592L;

    private EngineInstaller() {
    }

    /**
     * 이미 있는 RAG 모델: 후보 폴더마다 정해진 파일 이름을 먼저, 없으면 다른 양자화의 Qwen3-Embedding(.gguf)을 찾는다.
     * 빈 값 · null 은 건너뛴다. 없으면 null.
     */
    static File findEmbeddingModel(String... dirs) {
        for (String d : dirs) {
            if (d == null || d.trim().isEmpty()) {
                continue;
            }
            File dir = new File(d.trim());
            File exact = new File(dir, EMBED_MODEL);
            if (exact.isFile()) {
                return exact;
            }
            File[] other = dir.listFiles((x, n) -> n.toLowerCase(java.util.Locale.ROOT).startsWith("qwen3-embedding")
                    && n.toLowerCase(java.util.Locale.ROOT).endsWith(".gguf"));
            if (other != null && other.length > 0) {
                java.util.Arrays.sort(other);
                return other[0];
            }
        }
        return null;
    }

    /** 받은 RAG 모델을 두는 폴더. */
    static File autoModelDir() {
        return new File(autoDir().getParentFile(), "models");
    }

    /** RAG 모델 파일. 후보 폴더 → 전에 받아 둔 폴더 순으로 찾고, 어디에도 없을 때만 받는다. */
    static File embeddingModel(List<String> dirs, Consumer<String> progress) throws IOException {
        List<String> all = new java.util.ArrayList<>(dirs);
        all.add(autoModelDir().getPath());
        File found = findEmbeddingModel(all.toArray(new String[0]));
        if (found != null) {
            return found;
        }
        File f = new File(autoModelDir(), EMBED_MODEL);
        Files.createDirectories(f.getParentFile().toPath());
        File part = new File(f.getPath() + ".part");
        try {
            download(EMBED_URL, part, EMBED_SHA256, EMBED_SIZE, "RAG 모델 받는 중 (처음 한 번)", progress);
            Files.move(part.toPath(), f.toPath(), StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException ex) {
            throw new IOException("RAG 모델을 받지 못했습니다 (" + ex.getMessage() + ").\n"
                    + "→ 인터넷이 없는 PC 라면 " + EMBED_URL + " 를 받아 모델 폴더에 넣으세요.", ex);
        } finally {
            Files.deleteIfExists(part.toPath());
        }
        return f;
    }

    /**
     * 이미 있는 엔진 폴더: 후보 중 llama-server.exe 가 있는 첫 폴더. 빈 값 · null 은 건너뛴다. 없으면 null.
     * 받기 전에 먼저 찾아서, 엔진이 이미 있는 PC 에서 같은 것을 또 받지 않게 한다.
     */
    static File findExisting(String... dirs) {
        for (String d : dirs) {
            if (d != null && !d.trim().isEmpty() && new File(d.trim(), SERVER_EXE).isFile()) {
                return new File(d.trim());
            }
        }
        return null;
    }

    /** 자동으로 받은 엔진을 둘 폴더: Autopsy 사용자 폴더 아래. */
    static File autoDir() {
        String user = System.getProperty("netbeans.user", System.getProperty("user.home"));
        return new File(user, "sllm" + File.separator + "engine-" + BUILD);
    }

    /** 이 PC 에 맞는 판. nvidia-smi 가 CUDA 13 이상을 알리면 CUDA 판. */
    static Variant pick() {
        try {
            Process p = new ProcessBuilder("nvidia-smi").redirectErrorStream(true).start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    out.append(line).append('\n');
                }
            }
            p.waitFor(10, TimeUnit.SECONDS);
            return cudaMajor(out.toString()) >= MIN_CUDA_MAJOR ? Variant.CUDA : Variant.CPU;
        } catch (IOException ex) {
            return Variant.CPU; // nvidia-smi 없음 = NVIDIA 드라이버 없음
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return Variant.CPU;
        }
    }

    /** nvidia-smi 출력의 "CUDA Version: 13.0" · "CUDA UMD Version: 13.3"(새 드라이버) 에서 13. 없으면 0. */
    static int cudaMajor(String nvidiaSmi) {
        Matcher m = Pattern.compile("CUDA[A-Za-z ]*Version:\\s*(\\d+)").matcher(nvidiaSmi);
        return m.find() ? Integer.parseInt(m.group(1)) : 0;
    }

    /** dir 에 엔진을 받아 푼다. 이미 있으면 아무것도 하지 않는다. */
    static void install(File dir, Consumer<String> progress) throws IOException {
        if (new File(dir, SERVER_EXE).isFile()) {
            return;
        }
        Variant v = pick();
        File parent = dir.getAbsoluteFile().getParentFile();
        Files.createDirectories(parent.toPath());
        File zip = new File(parent, v.file + ".part");
        try {
            download(BASE_URL + v.file, zip, v.sha256, v.size,
                    "엔진 받는 중 (" + (v == Variant.CUDA ? "GPU 용" : "CPU 용") + ", 처음 한 번)", progress);
            progress.accept("엔진 푸는 중…");
            File tmp = new File(parent, dir.getName() + ".tmp");
            deleteTree(tmp);
            unzip(zip, tmp);
            if (!new File(tmp, SERVER_EXE).isFile()) {
                throw new IOException("받은 엔진에 " + SERVER_EXE + " 가 없습니다");
            }
            deleteTree(dir);
            Files.move(tmp.toPath(), dir.toPath(), StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException ex) {
            throw new IOException("엔진을 받지 못했습니다 (" + ex.getMessage() + ").\n"
                    + "→ 인터넷이 없는 PC 라면 다른 PC 에서 " + BASE_URL + v.file + " 를 받아 풀고, "
                    + "'⚙ 연결 설정 › 고급 설정' 의 엔진 폴더로 지정하세요.", ex);
        } finally {
            Files.deleteIfExists(zip.toPath());
        }
    }

    private static void download(String url, File to, String sha256, long size, String label,
            Consumer<String> progress) throws IOException {
        HttpURLConnection c = (HttpURLConnection) URI.create(url).toURL().openConnection();
        c.setConnectTimeout(15_000);
        c.setReadTimeout(60_000);
        c.setInstanceFollowRedirects(true); // github.com → 저장소 서버
        if (c.getResponseCode() != 200) {
            throw new IOException("HTTP " + c.getResponseCode());
        }
        MessageDigest sha = sha256();
        long done = 0;
        long lastShown = -1;
        try (InputStream in = c.getInputStream(); OutputStream out = new FileOutputStream(to)) {
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                sha.update(buf, 0, n);
                done += n;
                long mb = done >> 20;
                if (mb != lastShown) {
                    lastShown = mb;
                    progress.accept(String.format(Locale.ROOT, "%s %d / %d MB", label, mb, size >> 20));
                }
            }
        } finally {
            c.disconnect();
        }
        if (!hex(sha.digest()).equalsIgnoreCase(sha256)) {
            throw new IOException("받은 파일이 손상되었습니다(체크섬 불일치)");
        }
    }

    private static void unzip(File zip, File dir) throws IOException {
        Files.createDirectories(dir.toPath());
        String root = dir.getCanonicalPath() + File.separator;
        try (ZipInputStream z = new ZipInputStream(Files.newInputStream(zip.toPath()))) {
            ZipEntry e;
            while ((e = z.getNextEntry()) != null) {
                File f = new File(dir, e.getName());
                if (!f.getCanonicalPath().startsWith(root)) {
                    throw new IOException("잘못된 압축 항목: " + e.getName());
                }
                if (e.isDirectory()) {
                    Files.createDirectories(f.toPath());
                } else {
                    Files.createDirectories(f.getParentFile().toPath());
                    Files.copy(z, f.toPath(), StandardCopyOption.REPLACE_EXISTING);
                }
            }
        }
    }

    private static void deleteTree(File f) throws IOException {
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteTree(k);
            }
        }
        Files.deleteIfExists(f.toPath());
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) {
            s.append(String.format("%02x", x));
        }
        return s.toString();
    }
}
