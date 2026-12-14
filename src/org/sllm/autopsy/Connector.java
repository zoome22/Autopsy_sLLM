package org.sllm.autopsy;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * 설정대로 LLM 서버에 붙는다. local 이면 고른 모델로 llama-server 를 (다시) 띄우고,
 * remote 면 서버의 모델 목록을 가져온다. 오래 걸리므로 백그라운드 스레드에서 부른다.
 */
final class Connector {

    /** 붙은 결과. */
    static final class Connection {
        final LlmClient client;
        /** 모델 목록(local 은 모델 폴더의 .gguf). */
        final List<String> models;
        /** 지금 쓸 모델. "" 이면 서버 기본 모델. */
        final String model;
        final int contextTokens;
        /** 사용자에게 알릴 말. */
        final List<String> notes;

        Connection(LlmClient client, List<String> models, String model, int contextTokens, List<String> notes) {
            this.client = client;
            this.models = models;
            this.model = model;
            this.contextTokens = contextTokens;
            this.notes = notes;
        }
    }

    private Connector() {
    }

    /** 엔진이 없으면 받는다. 사용자가 엔진 폴더를 직접 지정했으면 받지 않고 알린다. */
    private static void ensureEngine(Consumer<String> progress) throws IOException {
        if (SllmSettings.llamaServerExe().isFile()) {
            return;
        }
        if (!SllmSettings.engineOverride().isEmpty()) {
            throw new IOException("지정한 엔진 폴더에 " + SllmSettings.SERVER_EXE + " 가 없습니다: "
                    + SllmSettings.engineOverride() + "\n→ '⚙ 연결 설정 › 고급 설정' 에서 엔진 폴더를 비우면 자동으로 받습니다.");
        }
        EngineInstaller.install(EngineInstaller.autoDir(), progress);
    }

    /** @param reuse 이미 만든 클라이언트(설정이 그대로면 재사용). null 이면 새로 만든다. */
    static Connection connect(LlmClient reuse, Consumer<String> progress) throws IOException, InterruptedException {
        LlmClient client = reuse != null ? reuse : new LlmClient(SllmSettings.baseUrl(), SllmSettings.apiKey());
        List<String> notes = new ArrayList<>();
        List<String> models;
        String model;
        if (SllmSettings.isLocal()) {
            models = SllmSettings.localModels();
            String want = models.contains(SllmSettings.localModel()) ? SllmSettings.localModel()
                    : SllmSettings.defaultLocalModel(models);
            boolean up = client.health() == 200;
            if (up && !ServerLauncher.CHAT.isRunning()) {
                // 같은 포트에 사용자가 직접 띄운 서버가 있다 — 그대로 쓴다
                List<String> served = client.listModels();
                model = served.isEmpty() ? "" : served.get(0);
                if (!model.isEmpty() && !model.equalsIgnoreCase(want)) {
                    notes.add("포트 " + SllmSettings.localPort() + " 에 이미 떠 있는 서버(" + model
                            + ")를 씁니다. 목록의 모델로 바꾸려면 그 서버를 끄세요.");
                }
                if (!model.isEmpty() && !models.contains(model)) {
                    models.add(0, model);
                }
            } else {
                if (!up || !ServerLauncher.CHAT.runningModel().equals(want)) {
                    ensureEngine(progress);
                    progress.accept("모델 불러오는 중 (" + want + ")…");
                    ServerLauncher.CHAT.start(new File(SllmSettings.modelDir(), want), progress);
                }
                model = want;
            }
        } else {
            try {
                models = client.listModels();
            } catch (IOException ex) {
                throw new IOException(client.baseUrl() + " 에 연결할 수 없습니다 (" + ex.getMessage() + ").\n"
                        + "→ 서버가 켜져 있는지, '⚙ 연결 설정' 의 주소가 맞는지 확인하세요.", ex);
            }
            String saved = SllmSettings.remoteModel();
            model = models.contains(saved) ? saved : (models.isEmpty() ? "" : models.get(0));
        }
        int ctx = client.contextSize();
        return new Connection(client, models, model, ctx > 0 ? ctx : SllmSettings.contextSize(), notes);
    }
}
