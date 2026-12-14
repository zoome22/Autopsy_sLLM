package org.sllm.autopsy;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.prefs.Preferences;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JRadioButton;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import org.openide.util.NbPreferences;

/**
 * 연결 설정. 고를 것은 하나뿐이다 — 이 PC 에서 모델을 돌릴지(llama-server 폴더 지정),
 * 이미 떠 있는 서버를 쓸지(주소 지정). 나머지는 '고급' 에 접어 둔다.
 */
final class SllmSettings {

    static final String MODE_LOCAL = "local";
    static final String MODE_REMOTE = "remote";

    private static final String KEY_MODE = "mode";
    private static final String KEY_SERVER_DIR = "serverDir";
    private static final String KEY_MODEL_DIR = "modelDir";
    private static final String KEY_LOCAL_MODEL = "localModel";
    private static final String KEY_URL = "serverUrl";
    private static final String KEY_API_KEY = "apiKey";
    private static final String KEY_REMOTE_MODEL = "remoteModel";
    private static final String KEY_PORT = "localPort";
    private static final String KEY_TEMP = "temperature";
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

    // ------------------------------------------------------------ 값

    /** "" 이면 아직 설정하지 않음. */
    static String mode() {
        return prefs().get(KEY_MODE, "");
    }

    static boolean isLocal() {
        return MODE_LOCAL.equals(mode());
    }

    static String serverDir() {
        return prefs().get(KEY_SERVER_DIR, "").trim();
    }

    static File llamaServerExe() {
        return new File(serverDir(), "llama-server.exe");
    }

    static String modelDir() {
        String d = prefs().get(KEY_MODEL_DIR, "").trim();
        return d.isEmpty() ? serverDir() : d;
    }

    static String localModel() {
        return prefs().get(KEY_LOCAL_MODEL, "");
    }

    static void setLocalModel(String fileName) {
        prefs().put(KEY_LOCAL_MODEL, fileName);
    }

    static String remoteModel() {
        return prefs().get(KEY_REMOTE_MODEL, "");
    }

    static void setRemoteModel(String id) {
        prefs().put(KEY_REMOTE_MODEL, id);
    }

    static String serverUrl() {
        String u = prefs().get(KEY_URL, DEFAULT_URL).trim();
        return u.isEmpty() ? DEFAULT_URL : u;
    }

    static String apiKey() {
        return isLocal() ? "" : prefs().get(KEY_API_KEY, "");
    }

    static int localPort() {
        return prefs().getInt(KEY_PORT, 8080);
    }

    /** 실제로 붙을 주소. */
    static String baseUrl() {
        return isLocal() ? "http://127.0.0.1:" + localPort() : serverUrl();
    }

    static double temperature() {
        return prefs().getDouble(KEY_TEMP, 0.2);
    }

    static int contextSize() {
        return prefs().getInt(KEY_CTX, 16384);
    }

    /** -1 = llama.cpp 자동. */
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

    /** 모델 폴더의 .gguf (비전 투영 파일 mmproj 는 뺀다). */
    static List<String> localModels() {
        return modelsIn(new File(modelDir()));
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

    private static List<String> modelsIn(File dir) {
        List<String> out = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files == null) {
            return out;
        }
        Arrays.sort(files);
        for (File f : files) {
            String n = f.getName().toLowerCase(Locale.ROOT);
            if (f.isFile() && n.endsWith(".gguf") && !n.contains("mmproj")) {
                out.add(f.getName());
            }
        }
        return out;
    }

    static boolean configured() {
        if (isLocal()) {
            return llamaServerExe().isFile() && !localModels().isEmpty();
        }
        return MODE_REMOTE.equals(mode());
    }

    /** 가장 바깥 IP 가 이 PC 인지. 아니면 사건 자료가 밖으로 나간다. */
    static boolean isLocalAddress() {
        if (isLocal()) {
            return true;
        }
        try {
            String h = java.net.URI.create(serverUrl()).getHost();
            return h != null && (h.equals("127.0.0.1") || h.equalsIgnoreCase("localhost") || h.equals("[::1]")
                    || h.equals("::1"));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    // ------------------------------------------------------------ 창

    /** 설정 창. 저장했으면 true. */
    /** 글자를 칠 때마다(붙여넣기 포함) 확인 문구를 갱신한다. */
    private static void onEdit(JTextField f, Runnable r) {
        f.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { r.run(); }
        });
    }

    static boolean showDialog(Component parent) {
        JRadioButton local = new JRadioButton("이 PC 에서 모델 실행  (llama.cpp — 권장)");
        JRadioButton remote = new JRadioButton("이미 실행 중인 서버에 연결  (Ollama · LM Studio · llama-server · vLLM …)");
        ButtonGroup g = new ButtonGroup();
        g.add(local);
        g.add(remote);
        (MODE_REMOTE.equals(mode()) ? remote : local).setSelected(true);

        // --- 이 PC
        JTextField serverDir = new JTextField(serverDir(), 34);
        JTextField modelDir = new JTextField(prefs().get(KEY_MODEL_DIR, ""), 34);
        JLabel localCheck = new JLabel(" ");
        Runnable check = () -> {
            File exe = new File(serverDir.getText().trim(), "llama-server.exe");
            String md = modelDir.getText().trim().isEmpty() ? serverDir.getText().trim() : modelDir.getText().trim();
            int n = modelsIn(new File(md)).size();
            if (serverDir.getText().trim().isEmpty()) {
                localCheck.setText("llama-server.exe 가 있는 폴더를 고르세요.");
            } else if (!exe.isFile()) {
                localCheck.setText("<html><font color='#b00020'>이 폴더에 llama-server.exe 가 없습니다.</font></html>");
            } else if (n == 0) {
                localCheck.setText("<html><font color='#b00020'>모델 폴더에 .gguf 파일이 없습니다.</font></html>");
            } else {
                localCheck.setText("<html><font color='#1b7f3b'>✓ llama-server.exe 확인 · 모델 " + n + "개</font></html>");
            }
        };
        JPanel localPanel = form(
                row("llama-server 폴더", serverDir, folderButton(serverDir, check)),
                row("모델 폴더 (비우면 같은 폴더)", modelDir, folderButton(modelDir, check)),
                note("llama.cpp 릴리스를 푼 폴더(llama-server.exe 가 있는 곳)를 고르세요. "
                        + "모델은 창 위 '모델' 목록에서 고르며, 바꾸면 서버가 그 모델로 다시 뜹니다."),
                localCheck);
        onEdit(serverDir, check);
        onEdit(modelDir, check);
        check.run();

        // --- 서버 연결
        JTextField url = new JTextField(serverUrl(), 34);
        JPasswordField key = new JPasswordField(prefs().get(KEY_API_KEY, ""), 34);
        JPanel remotePanel = form(
                row("서버 주소", url, null),
                row("API 키 (필요할 때만)", key, null),
                note("예: llama-server http://127.0.0.1:8080 · Ollama http://127.0.0.1:11434 · "
                        + "LM Studio http://127.0.0.1:1234<br>이 PC 밖의 주소면 집계·조회 결과가 그 서버로 전송됩니다."));

        CardLayout cards = new CardLayout();
        JPanel modePanel = new JPanel(cards);
        modePanel.add(localPanel, MODE_LOCAL);
        modePanel.add(remotePanel, MODE_REMOTE);
        Runnable flip = () -> cards.show(modePanel, local.isSelected() ? MODE_LOCAL : MODE_REMOTE);
        local.addActionListener(e -> flip.run());
        remote.addActionListener(e -> flip.run());
        flip.run();

        // --- 고급
        JSpinner port = spinner(localPort(), 1, 65535, 1);
        JSpinner ctx = spinner(contextSize(), 2048, 1048576, 1024);
        JSpinner ngl = spinner(gpuLayers(), -1, 999, 1);
        JTextField extra = new JTextField(extraArgs(), 24);
        JSpinner temp = new JSpinner(new SpinnerNumberModel(temperature(), 0.0, 2.0, 0.1));
        JSpinner maxRows = spinner(maxRowsPerType(), 1000, 5000000, 10000);
        JTextField prompt = new JTextField(promptFile(), 24);
        JPanel advanced = form(
                row("포트 (이 PC 실행)", port, null),
                row("컨텍스트 -c (이 PC 실행)", ctx, null),
                row("GPU 레이어 -ngl (-1=자동)", ngl, null),
                row("llama-server 추가 인자", extra, null),
                row("temperature", temp, null),
                row("아티팩트 종류별 최대 행", maxRows, null),
                row("지시문 파일 (.txt)", prompt, null),
                note("지시문 파일에는 {inventory} · {zone} · {digest} 자리표시자를 쓸 수 있습니다."));
        advanced.setVisible(false);
        JCheckBox showAdvanced = new JCheckBox("고급 설정");

        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        JLabel title = new JLabel("<html><b>LLM 을 어디서 실행할까요?</b></html>");
        for (JComponent c : new JComponent[]{title, local, remote, modePanel, showAdvanced, advanced}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            p.add(c);
            if (c == remote || c == modePanel) {
                p.add(Box.createVerticalStrut(6));
            }
        }
        modePanel.setBorder(BorderFactory.createEmptyBorder(4, 20, 0, 0));
        showAdvanced.addActionListener(e -> {
            advanced.setVisible(showAdvanced.isSelected());
            SwingUtilities.getWindowAncestor(p).pack();
        });

        while (true) {
            int res = JOptionPane.showConfirmDialog(parent, p, "sLLM 연결 설정",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (res != JOptionPane.OK_OPTION) {
                return false;
            }
            if (local.isSelected() && !new File(serverDir.getText().trim(), "llama-server.exe").isFile()) {
                JOptionPane.showMessageDialog(parent, "llama-server 폴더에 llama-server.exe 가 없습니다.",
                        "sLLM", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            if (remote.isSelected() && url.getText().trim().isEmpty()) {
                JOptionPane.showMessageDialog(parent, "서버 주소를 입력하세요.", "sLLM", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            break;
        }
        prefs().put(KEY_MODE, local.isSelected() ? MODE_LOCAL : MODE_REMOTE);
        prefs().put(KEY_SERVER_DIR, serverDir.getText().trim());
        prefs().put(KEY_MODEL_DIR, modelDir.getText().trim());
        prefs().put(KEY_URL, url.getText().trim());
        prefs().put(KEY_API_KEY, new String(key.getPassword()).trim());
        prefs().putInt(KEY_PORT, ((Number) port.getValue()).intValue());
        prefs().putInt(KEY_CTX, ((Number) ctx.getValue()).intValue());
        prefs().putInt(KEY_NGL, ((Number) ngl.getValue()).intValue());
        prefs().put(KEY_EXTRA, extra.getText().trim());
        prefs().putDouble(KEY_TEMP, ((Number) temp.getValue()).doubleValue());
        prefs().putInt(KEY_MAX_ROWS, ((Number) maxRows.getValue()).intValue());
        prefs().put(KEY_PROMPT, prompt.getText().trim());
        return true;
    }

    private static JSpinner spinner(int v, int min, int max, int step) {
        JSpinner s = new JSpinner(new SpinnerNumberModel(Math.max(min, Math.min(max, v)), min, max, step));
        s.setEditor(new JSpinner.NumberEditor(s, "#"));
        return s;
    }

    private static JComponent[] row(String label, JComponent field, JComponent extra) {
        return new JComponent[]{new JLabel(label), field, extra};
    }

    private static JLabel note(String html) {
        JLabel l = new JLabel("<html><small>" + html + "</small></html>");
        l.setBorder(BorderFactory.createEmptyBorder(2, 0, 2, 0));
        return l;
    }

    /** 행(라벨 · 칸 · 버튼) 또는 한 줄 컴포넌트를 받아 폼을 만든다. */
    private static JPanel form(Object... items) {
        JPanel p = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 2, 2, 4);
        c.anchor = GridBagConstraints.WEST;
        c.fill = GridBagConstraints.HORIZONTAL;
        int r = 0;
        for (Object it : items) {
            c.gridy = r++;
            if (it instanceof JComponent[]) {
                JComponent[] row = (JComponent[]) it;
                c.gridwidth = 1;
                c.gridx = 0;
                c.weightx = 0;
                p.add(row[0], c);
                c.gridx = 1;
                c.weightx = 1;
                p.add(row[1], c);
                if (row[2] != null) {
                    c.gridx = 2;
                    c.weightx = 0;
                    p.add(row[2], c);
                }
            } else {
                c.gridx = 0;
                c.gridwidth = 3;
                c.weightx = 1;
                p.add((JComponent) it, c);
            }
        }
        JPanel wrap = new JPanel(new BorderLayout());
        wrap.add(p, BorderLayout.NORTH);
        return wrap;
    }

    private static JButton folderButton(JTextField target, Runnable after) {
        JButton b = new JButton("찾기…");
        b.addActionListener(e -> {
            JFileChooser fc = new JFileChooser();
            fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            String cur = target.getText().trim();
            if (!cur.isEmpty()) {
                fc.setCurrentDirectory(new File(cur));
            }
            if (fc.showOpenDialog(b) == JFileChooser.APPROVE_OPTION) {
                target.setText(fc.getSelectedFile().getAbsolutePath());
                after.run();
            }
        });
        return b;
    }
}
