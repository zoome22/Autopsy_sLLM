package org.sllm.autopsy;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.WindowConstants;

/** 공개 모델 링크를 받아 로컬 모델 폴더에 저장한다. */
final class ModelDownloadDialog {
    private static final String TITLE = "모델 다운로드";

    private ModelDownloadDialog() {
    }

    static boolean show(Component parent, File folder) {
        JTextField field = new JTextField(46);
        Object[] prompt = {"Hugging Face의 공개 .gguf 파일 링크", field, "저장 폴더: " + folder.getAbsolutePath()};
        while (JOptionPane.showConfirmDialog(parent, prompt, TITLE, JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION) {
            EngineInstaller.ModelLink link;
            try {
                link = EngineInstaller.chatModelLink(field.getText());
            } catch (IllegalArgumentException ex) {
                JOptionPane.showMessageDialog(parent, ex.getMessage(), TITLE, JOptionPane.ERROR_MESSAGE);
                continue;
            }
            return download(parent, folder, link);
        }
        return false;
    }

    private static boolean download(Component parent, File folder, EngineInstaller.ModelLink link) {
        JLabel status = new JLabel("다운로드 연결 중…");
        JProgressBar bar = new JProgressBar();
        bar.setIndeterminate(true);
        JPanel content = new JPanel(new BorderLayout(0, 6));
        content.add(new JLabel(link.fileName()), BorderLayout.NORTH);
        content.add(bar, BorderLayout.CENTER);
        content.add(status, BorderLayout.SOUTH);

        AtomicBoolean cancelled = new AtomicBoolean();
        JButton cancel = new JButton("취소");
        cancel.addActionListener(e -> {
            cancelled.set(true);
            cancel.setEnabled(false);
            status.setText("취소 중…");
        });
        JOptionPane pane = new JOptionPane(content, JOptionPane.PLAIN_MESSAGE, JOptionPane.DEFAULT_OPTION,
                null, new Object[]{cancel});
        JDialog dialog = pane.createDialog(parent, TITLE);
        dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        dialog.addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                cancel.doClick();
            }
        });

        SwingWorker<Void, String> worker = new SwingWorker<>() {
            @Override
            protected Void doInBackground() throws Exception {
                EngineInstaller.downloadChatModel(link, folder, this::publish, cancelled::get);
                return null;
            }

            @Override
            protected void process(List<String> chunks) {
                if (!cancelled.get()) {
                    status.setText(chunks.get(chunks.size() - 1));
                }
            }

            @Override
            protected void done() {
                dialog.dispose();
            }
        };
        worker.execute();
        dialog.setVisible(true);
        try {
            worker.get();
            return true;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return false;
        } catch (ExecutionException ex) {
            if (!cancelled.get()) {
                JOptionPane.showMessageDialog(parent, "모델을 받지 못했습니다.\n" + ex.getCause().getMessage(),
                        TITLE, JOptionPane.ERROR_MESSAGE);
            }
            return false;
        }
    }
}
