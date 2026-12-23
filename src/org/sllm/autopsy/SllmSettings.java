package org.sllm.autopsy;

import java.io.File;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.prefs.Preferences;
import org.openide.util.NbPreferences;

/**
 * 사용자 설정 값(NbPreferences). 화면은 {@link SettingsDialog}.
 * 연결 방식은 둘 중 하나다 — 이 PC 에서 llama-server 를 띄우는 local, 이미 떠 있는 서버에 붙는 remote.
 */
final class SllmSettings {

    static final String MODE_LOCAL = "local";
    static final String MODE_REMOTE = "remote";

    static final String KEY_MODE = "mode";
    static final String KEY_SERVER_DIR = "serverDir";
    /** 예전 판이 쓰던 llama-server.exe 경로(읽기만 한다). */
    static final String KEY_LEGACY_EXE = "llamaServerPath";
    static final String KEY_LAST_FOLDER = "lastFolder";
    static final String KEY_MODEL_DIR = "modelDir";
    static final String KEY_LOCAL_MODEL = "localModel";
    static final String KEY_URL = "serverUrl";
    static final String KEY_API_KEY = "apiKey";
    static final String KEY_REMOTE_MODEL = "remoteModel";
    static final String KEY_PORT = "localPort";
    static final String KEY_TEMP = "temperature";
    static final String KEY_CTX = "contextSize";
    static final String KEY_NGL = "gpuLayers";
    static final String KEY_EXTRA = "extraArgs";
    /** 예전 키(maxRowsPerType)는 20만이 저장돼 있어 새 기본값이 안 먹으므로 새 이름을 쓴다. */
    static final String KEY_MAX_ROWS = "rowLimitPerType";
    static final String KEY_PROMPT = "promptFile";
    static final String KEY_SEMANTIC = "semanticSearch";

    static final String DEFAULT_URL = "http://127.0.0.1:8080";
    static final String SERVER_EXE = EngineInstaller.SERVER_EXE;

    static final int DEFAULT_PORT = 8080;
    static final double DEFAULT_TEMPERATURE = 0.2;
    static final int DEFAULT_CONTEXT = 16384;
    /** 종류별로 읽을 최대 행. 넘으면 고르게 추려 읽고 화면 · 지시문에 알린다. */
    static final int DEFAULT_MAX_ROWS = 1_000_000;

    private SllmSettings() {
    }

    static Preferences prefs() {
        return NbPreferences.forModule(SllmSettings.class);
    }

    // ------------------------------------------------------------ 값

    /** "" 이면 아직 설정하지 않음. */
    static String mode() {
        return prefs().get(KEY_MODE, "");
    }

    static boolean isLocal() {
        return MODE_LOCAL.equals(mode());
    }

    /** 사용자가 직접 지정한 엔진 폴더. "" 이면 자동(처음 실행 때 받는다). */
    static String engineOverride() {
        return prefs().get(KEY_SERVER_DIR, "").trim();
    }

    /**
     * 실제로 쓸 엔진 폴더. 지정한 폴더가 있으면 그것. 없으면 이미 있는 엔진을 찾는다:
     * 예전 설정의 llama-server.exe 경로 → 모델 폴더 → 전에 받아 둔 자동 폴더. 다 없으면 자동 폴더(처음 시작할 때 받는다).
     */
    static String serverDir() {
        String d = engineOverride();
        if (!d.isEmpty()) {
            return d;
        }
        File found = existingEngine(modelDir());
        return found != null ? found.getPath() : EngineInstaller.autoDir().getPath();
    }

    /** 폴더 고르기 창에서 마지막으로 고른 폴더. 없거나 사라졌으면 null. */
    static File lastFolder() {
        String d = prefs().get(KEY_LAST_FOLDER, "").trim();
        return !d.isEmpty() && new File(d).isDirectory() ? new File(d) : null;
    }

    static void rememberFolder(File dir) {
        prefs().put(KEY_LAST_FOLDER, dir.getAbsolutePath());
    }

    /** RAG 모델을 찾아볼 폴더: 모델 폴더 → 지정한 엔진 폴더 → 예전 설정의 llama-server 폴더 → 지금 쓰는 엔진 폴더. */
    static List<String> ragModelDirs() {
        String legacy = prefs().get(KEY_LEGACY_EXE, "").trim();
        List<String> l = new ArrayList<>();
        l.add(modelDir());
        l.add(engineOverride());
        l.add(legacy.isEmpty() ? "" : new File(legacy).getParent());
        l.add(serverDir());
        return l;
    }

    /** 지정 폴더 없이 쓸 수 있는, 이미 있는 엔진 폴더(modelDir 은 지금 고른 모델 폴더). 없으면 null. */
    static File existingEngine(String modelDir) {
        String legacy = prefs().get(KEY_LEGACY_EXE, "").trim();
        String legacyDir = legacy.isEmpty() ? null : new File(legacy).getParent();
        return EngineInstaller.findExisting(legacyDir, modelDir, EngineInstaller.autoDir().getPath());
    }

    static File llamaServerExe() {
        return new File(serverDir(), SERVER_EXE);
    }

    /** 모델(.gguf) 폴더. 예전 설정(엔진 폴더에 모델을 함께 둠)과도 맞춘다. */
    static String modelDir() {
        String d = prefs().get(KEY_MODEL_DIR, "").trim();
        return d.isEmpty() ? engineOverride() : d;
    }

    static String localModel() {
        return prefs().get(KEY_LOCAL_MODEL, "");
    }

    static String remoteModel() {
        return prefs().get(KEY_REMOTE_MODEL, "");
    }

    static String serverUrl() {
        String u = prefs().get(KEY_URL, DEFAULT_URL).trim();
        return u.isEmpty() ? DEFAULT_URL : u;
    }

    static String apiKey() {
        return isLocal() ? "" : prefs().get(KEY_API_KEY, "");
    }

    static int localPort() {
        return prefs().getInt(KEY_PORT, DEFAULT_PORT);
    }

    /** 실제로 붙을 주소. */
    static String baseUrl() {
        return isLocal() ? "http://127.0.0.1:" + localPort() : serverUrl();
    }

    static double temperature() {
        return prefs().getDouble(KEY_TEMP, DEFAULT_TEMPERATURE);
    }

    static int contextSize() {
        return prefs().getInt(KEY_CTX, DEFAULT_CONTEXT);
    }

    /** -1 = llama.cpp 자동. */
    static int gpuLayers() {
        return prefs().getInt(KEY_NGL, -1);
    }

    static String extraArgs() {
        return prefs().get(KEY_EXTRA, "").trim();
    }

    static int maxRowsPerType() {
        return prefs().getInt(KEY_MAX_ROWS, DEFAULT_MAX_ROWS);
    }

    /** RAG(임베딩 모델을 받아 기록을 색인). 이 PC 실행일 때만. */
    static boolean semanticSearch() {
        return prefs().getBoolean(KEY_SEMANTIC, true);
    }

    static String promptFile() {
        return prefs().get(KEY_PROMPT, "").trim();
    }

    /** 모델 폴더의 .gguf. */
    static List<String> localModels() {
        return modelDir().isEmpty() ? new ArrayList<>() : modelsIn(new File(modelDir()));
    }

    /** 고른 모델이 없을 때 쓸 모델: 가장 작은 파일(빨리 뜨고 GPU 메모리를 덜 쓴다). */
    static String defaultLocalModel(List<String> models) {
        String best = models.isEmpty() ? "" : models.get(0);
        long bestSize = Long.MAX_VALUE;
        for (String m : models) {
            long size = new File(modelDir(), m).length();
            if (size > 0 && size < bestSize) {
                best = m;
                bestSize = size;
            }
        }
        return best;
    }

    /** 폴더의 .gguf 파일 이름(이름순). 비전 투영(mmproj) · 임베딩 모델은 대화에 못 쓰므로 뺀다. */
    static List<String> modelsIn(File dir) {
        List<String> out = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files == null) {
            return out;
        }
        Arrays.sort(files);
        for (File f : files) {
            if (f.isFile() && EngineInstaller.isChatModelFileName(f.getName())) {
                out.add(f.getName());
            }
        }
        return out;
    }

    /** 시작할 수 있는지. local 은 모델만 있으면 된다(엔진은 없으면 받는다). */
    static boolean configured() {
        if (isLocal()) {
            return !localModels().isEmpty();
        }
        return MODE_REMOTE.equals(mode());
    }

    /** 서버가 이 PC 인지. 아니면 질문 · 조회 결과가 밖으로 나간다. */
    static boolean isLocalAddress() {
        if (isLocal()) {
            return true;
        }
        try {
            String h = URI.create(serverUrl()).getHost();
            return h != null && (h.equals("127.0.0.1") || h.equalsIgnoreCase("localhost")
                    || h.equals("[::1]") || h.equals("::1"));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    static void saveModel(String fileOrId) {
        prefs().put(isLocal() ? KEY_LOCAL_MODEL : KEY_REMOTE_MODEL, fileOrId);
    }
}
