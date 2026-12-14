package org.sllm.autopsy;

import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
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
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import static org.sllm.autopsy.SllmSettings.*;

/**
 * 연결 설정 창. 고를 것은 하나뿐이다 — 이 PC 에서 모델을 돌릴지(llama-server 폴더),
 * 이미 떠 있는 서버를 쓸지(주소). 나머지는 '고급 설정' 에 접어 둔다.
 */
final class SettingsDialog {

    private SettingsDialog() {
    }

    /** 설정 창을 띄운다. 저장했으면 true. */
    static boolean show(Component parent) {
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
            File exe = new File(serverDir.getText().trim(), SERVER_EXE);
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
            if (local.isSelected() && !new File(serverDir.getText().trim(), SERVER_EXE).isFile()) {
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
        Preferences out = prefs();
        out.put(KEY_MODE, local.isSelected() ? MODE_LOCAL : MODE_REMOTE);
        out.put(KEY_SERVER_DIR, serverDir.getText().trim());
        out.put(KEY_MODEL_DIR, modelDir.getText().trim());
        out.put(KEY_URL, url.getText().trim());
        out.put(KEY_API_KEY, new String(key.getPassword()).trim());
        out.putInt(KEY_PORT, ((Number) port.getValue()).intValue());
        out.putInt(KEY_CTX, ((Number) ctx.getValue()).intValue());
        out.putInt(KEY_NGL, ((Number) ngl.getValue()).intValue());
        out.put(KEY_EXTRA, extra.getText().trim());
        out.putDouble(KEY_TEMP, ((Number) temp.getValue()).doubleValue());
        out.putInt(KEY_MAX_ROWS, ((Number) maxRows.getValue()).intValue());
        out.put(KEY_PROMPT, prompt.getText().trim());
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

    /** 글자를 칠 때마다(붙여넣기 포함) r 을 부른다. */
    private static void onEdit(JTextField f, Runnable r) {
        f.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                r.run();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                r.run();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                r.run();
            }
        });
    }
}
