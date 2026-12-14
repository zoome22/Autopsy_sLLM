package org.sllm.autopsy;

import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.net.URI;
import java.util.prefs.Preferences;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.filechooser.FileNameExtensionFilter;
import org.openide.util.NbPreferences;

/** 서버 주소 · 모델 · 로컬 llama-server 실행 설정. Autopsy 사용자 설정에 저장된다. */
final class SllmSettings {

    private static final String KEY_URL = "serverUrl";
    private static final String KEY_API_KEY = "apiKey";
    private static final String KEY_MODEL_NAME = "modelName";
    private static final String KEY_TEMP = "temperature";
    private static final String KEY_SERVER_EXE = "llamaServerPath";
    private static final String KEY_GGUF = "ggufPath";
    private static final String KEY_CTX = "contextSize";
    private static final String KEY_NGL = "gpuLayers";
    private static final String KEY_EXTRA = "extraArgs";
    private static final String KEY_MAX_ROWS = "maxRowsPerType";
    private static final String KEY_PROMPT = "promptFile";

    static final String DEFAULT_URL = "http://127.0.0.1:8080";

    private SllmSettings() {
    }

    private static Preferences prefs() {
        return NbPreferences.forModule(SllmSettings.class);
    }

    static String serverUrl() {
        String u = prefs().get(KEY_URL, DEFAULT_URL).trim();
        return u.isEmpty() ? DEFAULT_URL : u;
    }

    static String apiKey() {
        return prefs().get(KEY_API_KEY, "");
    }

    /** 비우면 서버의 첫 모델. Ollama · LM Studio 는 이름이 필요할 수 있다. */
    static String modelName() {
        return prefs().get(KEY_MODEL_NAME, "").trim();
    }

    static double temperature() {
        return prefs().getDouble(KEY_TEMP, 0.2);
    }

    static String llamaServerPath() {
        return prefs().get(KEY_SERVER_EXE, "").trim();
    }

    static String ggufPath() {
        return prefs().get(KEY_GGUF, "").trim();
    }

    static int contextSize() {
        return prefs().getInt(KEY_CTX, 16384);
    }

    /** -1 = llama.cpp 기본(자동). */
    static int gpuLayers() {
        return prefs().getInt(KEY_NGL, -1);
    }

    static String extraArgs() {
        return prefs().get(KEY_EXTRA, "").trim();
    }

    static int maxRowsPerType() {
        return prefs().getInt(KEY_MAX_ROWS, 200000);
    }

    static String promptFile() {
        return prefs().get(KEY_PROMPT, "").trim();
    }

    /** 서버 URL 의 포트. 없으면 http 80 / https 443. */
    static int port() {
        try {
            URI u = URI.create(serverUrl());
            if (u.getPort() > 0) {
                return u.getPort();
            }
            return "https".equalsIgnoreCase(u.getScheme()) ? 443 : 80;
        } catch (IllegalArgumentException ex) {
            return 8080;
        }
    }

    static boolean isLocalUrl() {
        try {
            String h = URI.create(serverUrl()).getHost();
            return h != null && (h.equals("127.0.0.1") || h.equalsIgnoreCase("localhost") || h.equals("[::1]")
                    || h.equals("::1"));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    static boolean canLaunchServer() {
        return new File(llamaServerPath()).isFile() && new File(ggufPath()).isFile();
    }

    /** 설정 창. 저장했으면 true. */
    static boolean showDialog(JComponent parent) {
        JTextField url = new JTextField(serverUrl(), 30);
        JPasswordField key = new JPasswordField(apiKey(), 30);
        JTextField model = new JTextField(modelName(), 30);
        JSpinner temp = new JSpinner(new SpinnerNumberModel(temperature(), 0.0, 2.0, 0.1));
        JTextField exe = new JTextField(llamaServerPath(), 30);
        JTextField gguf = new JTextField(ggufPath(), 30);
        JSpinner ctx = new JSpinner(new SpinnerNumberModel(contextSize(), 2048, 1048576, 1024));
        ctx.setEditor(new JSpinner.NumberEditor(ctx, "#"));
        JSpinner ngl = new JSpinner(new SpinnerNumberModel(gpuLayers(), -1, 999, 1));
        JTextField extra = new JTextField(extraArgs(), 30);
        JSpinner maxRows = new JSpinner(new SpinnerNumberModel(maxRowsPerType(), 1000, 5000000, 10000));
        maxRows.setEditor(new JSpinner.NumberEditor(maxRows, "#"));
        JTextField prompt = new JTextField(promptFile(), 30);

        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(3, 4, 3, 4);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;

        int r = 0;
        section(p, c, r++, "LLM 서버 (OpenAI 호환: llama.cpp · Ollama · LM Studio …)");
        addRow(p, c, r++, "서버 주소", url, null);
        addRow(p, c, r++, "API 키 (선택)", key, null);
        addRow(p, c, r++, "모델 이름 (선택)", model, null);
        addRow(p, c, r++, "temperature", temp, null);
        section(p, c, r++, "로컬 llama-server 실행 (선택 — '서버 ▾ → 시작' 에서 사용)");
        addRow(p, c, r++, "llama-server.exe", exe, browse(p, exe, "llama-server", "exe"));
        addRow(p, c, r++, "모델 파일 (.gguf)", gguf, browse(p, gguf, "GGUF 모델", "gguf"));
        addRow(p, c, r++, "컨텍스트 (-c)", ctx, null);
        addRow(p, c, r++, "GPU 레이어 (-ngl, -1=자동)", ngl, null);
        addRow(p, c, r++, "추가 인자", extra, null);
        section(p, c, r++, "분석");
        addRow(p, c, r++, "아티팩트 종류별 최대 행", maxRows, null);
        addRow(p, c, r++, "지시문 파일 (선택)", prompt, browse(p, prompt, "텍스트", "txt"));
        c.gridx = 0;
        c.gridy = r;
        c.gridwidth = 3;
        p.add(new JLabel("<html><small>지시문 파일에는 {inventory} · {zone} · {digest} 자리표시자를 쓸 수 있습니다. "
                + "비우면 기본 지시문을 씁니다.<br>서버 주소가 이 PC(127.0.0.1)가 아니면 사건 자료가 그 서버로 전송됩니다."
                + "</small></html>"), c);

        int res = JOptionPane.showConfirmDialog(parent, p, "sLLM 설정",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (res != JOptionPane.OK_OPTION) {
            return false;
        }
        prefs().put(KEY_URL, url.getText().trim());
        prefs().put(KEY_API_KEY, new String(key.getPassword()).trim());
        prefs().put(KEY_MODEL_NAME, model.getText().trim());
        prefs().putDouble(KEY_TEMP, ((Number) temp.getValue()).doubleValue());
        prefs().put(KEY_SERVER_EXE, exe.getText().trim());
        prefs().put(KEY_GGUF, gguf.getText().trim());
        prefs().putInt(KEY_CTX, ((Number) ctx.getValue()).intValue());
        prefs().putInt(KEY_NGL, ((Number) ngl.getValue()).intValue());
        prefs().put(KEY_EXTRA, extra.getText().trim());
        prefs().putInt(KEY_MAX_ROWS, ((Number) maxRows.getValue()).intValue());
        prefs().put(KEY_PROMPT, prompt.getText().trim());
        return true;
    }

    private static void section(JPanel p, GridBagConstraints c, int row, String title) {
        c.gridx = 0;
        c.gridy = row;
        c.gridwidth = 3;
        JLabel l = new JLabel("<html><b>" + title + "</b></html>");
        l.setBorder(BorderFactory.createEmptyBorder(row == 0 ? 0 : 8, 0, 0, 0));
        p.add(l, c);
    }

    private static void addRow(JPanel p, GridBagConstraints c, int row, String label,
            JComponent field, JComponent extra) {
        c.gridy = row;
        c.gridwidth = 1;
        c.gridx = 0;
        c.weightx = 0;
        p.add(new JLabel(label), c);
        c.gridx = 1;
        c.weightx = 1;
        p.add(field, c);
        if (extra != null) {
            c.gridx = 2;
            c.weightx = 0;
            p.add(extra, c);
        }
    }

    private static JButton browse(JPanel parent, JTextField target, String desc, String ext) {
        JButton b = new JButton("찾기…");
        b.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            fc.setFileFilter(new FileNameExtensionFilter(desc, ext));
            String cur = target.getText().trim();
            if (!cur.isEmpty()) {
                fc.setSelectedFile(new File(cur));
            }
            if (fc.showOpenDialog(parent) == JFileChooser.APPROVE_OPTION) {
                target.setText(fc.getSelectedFile().getAbsolutePath());
            }
        });
        return b;
    }
}
