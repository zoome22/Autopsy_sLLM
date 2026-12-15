package org.sllm.autopsy;

import java.awt.Color;
import java.awt.Cursor;
import java.awt.Insets;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.function.LongConsumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.JTextPane;
import javax.swing.text.AttributeSet;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

/**
 * 대화 기록 창. 답변은 받는 대로 평문으로 붙이고, 다 받으면 그 구간만 간단한
 * 마크다운(제목 · 굵게 · 목록 · 코드)으로 다시 그린다. EDT 에서만 부른다.
 */
final class Transcript {

    enum Kind { USER, ASSISTANT, REASONING, TOOL, SYSTEM, REPORT, ERROR }

    private static final Pattern INLINE = Pattern.compile("\\*\\*(.+?)\\*\\*|`([^`]+)`");

    private final JTextPane pane = new JTextPane();
    private final StyledDocument doc = pane.getStyledDocument();
    private int answerStart = -1;
    /** 근거 아티팩트 줄에 붙이는 속성 키(값은 artifact ID). */
    private static final Object ARTIFACT = new Object();
    private LongConsumer onArtifact = id -> { };

    Transcript() {
        pane.setEditable(false);
        pane.setMargin(new Insets(8, 10, 8, 10));
        MouseAdapter links = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                Long id = artifactAt(e);
                if (id != null) {
                    onArtifact.accept(id);
                }
            }

            @Override
            public void mouseMoved(MouseEvent e) {
                pane.setCursor(artifactAt(e) != null ? Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)
                        : Cursor.getPredefinedCursor(Cursor.TEXT_CURSOR));
            }
        };
        pane.addMouseListener(links);
        pane.addMouseMotionListener(links);
    }

    /** 근거 아티팩트 줄을 누르면 부를 것. */
    void onArtifact(LongConsumer handler) {
        onArtifact = handler;
    }

    private Long artifactAt(MouseEvent e) {
        int pos = pane.viewToModel2D(e.getPoint());
        if (pos < 0 || pos >= doc.getLength()) {
            return null;
        }
        AttributeSet a = doc.getCharacterElement(pos).getAttributes();
        Object v = a.getAttribute(ARTIFACT);
        return v instanceof Long ? (Long) v : null;
    }

    /** 답변 밑에 근거 아티팩트 목록. 줄을 누르면 onArtifact 가 불린다. */
    void evidence(List<Evidence.Item> items) {
        if (items.isEmpty()) {
            return;
        }
        newBlock();
        append(Kind.SYSTEM, "근거 아티팩트 " + items.size() + "건 — 누르면 Autopsy 에서 그 항목을 엽니다\n");
        for (Evidence.Item it : items) {
            insert("  ", style(Kind.TOOL));
            SimpleAttributeSet a = style(Kind.TOOL);
            StyleConstants.setForeground(a, new Color(0x1F, 0x5F, 0xBF));
            StyleConstants.setUnderline(a, true);
            a.addAttribute(ARTIFACT, it.artifactId);
            insert("[" + it.label + "] " + it.text, a);
            insert("\n", style(Kind.TOOL));
        }
        pane.setCaretPosition(doc.getLength());
    }

    JTextPane component() {
        return pane;
    }

    void clear() {
        try {
            doc.remove(0, doc.getLength());
        } catch (BadLocationException ex) {
            // 무시
        }
        answerStart = -1;
    }

    void append(Kind kind, String text) {
        insert(text, style(kind));
        pane.setCaretPosition(doc.getLength());
    }

    /** 사용자 질문 한 덩어리. */
    void user(String text) {
        newBlock();
        append(Kind.USER, "질문  ");
        append(Kind.ASSISTANT, text + "\n");
    }

    void beginAnswer() {
        newBlock();
        answerStart = doc.getLength();
    }

    void answerToken(String t) {
        if (answerStart < 0) {
            beginAnswer();
        }
        append(Kind.ASSISTANT, t);
    }

    /** 받은 답변 구간을 마크다운으로 다시 그린다. */
    void endAnswer() {
        if (answerStart < 0) {
            return;
        }
        try {
            int len = doc.getLength() - answerStart;
            String raw = doc.getText(answerStart, len);
            doc.remove(answerStart, len);
            renderMarkdown(raw);
            insert("\n", style(Kind.ASSISTANT));
        } catch (BadLocationException ex) {
            // 그리기 실패는 원문이 남는 것으로 충분하다
        }
        answerStart = -1;
        pane.setCaretPosition(doc.getLength());
    }

    void block(Kind kind, String text) {
        newBlock();
        append(kind, text.endsWith("\n") ? text : text + "\n");
    }

    private void newBlock() {
        if (doc.getLength() > 0) {
            try {
                String last = doc.getText(doc.getLength() - 1, 1);
                insert(last.equals("\n") ? "\n" : "\n\n", style(Kind.ASSISTANT));
            } catch (BadLocationException ex) {
                // 무시
            }
        }
    }

    private void renderMarkdown(String raw) {
        String[] lines = raw.replace("\r", "").split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            String trimmed = line.trim();
            boolean last = i == lines.length - 1;
            if (trimmed.startsWith("#")) {
                String h = trimmed.replaceFirst("^#+\\s*", "");
                SimpleAttributeSet a = style(Kind.ASSISTANT);
                StyleConstants.setBold(a, true);
                StyleConstants.setFontSize(a, StyleConstants.getFontSize(a) + 1);
                insert(h.replace("**", ""), a);
            } else if (trimmed.matches("^[-*]{3,}$")) {
                insert("────────", style(Kind.REASONING));
            } else {
                String indent = line.substring(0, line.length() - line.replaceAll("^\\s+", "").length());
                String body = line.substring(indent.length());
                if (body.startsWith("* ") || body.startsWith("- ")) {
                    insert(indent + "• ", style(Kind.ASSISTANT));
                    body = body.substring(2);
                }
                inline(body);
            }
            if (!last) {
                insert("\n", style(Kind.ASSISTANT));
            }
        }
    }

    private void inline(String text) {
        Matcher m = INLINE.matcher(text);
        int pos = 0;
        while (m.find()) {
            insert(text.substring(pos, m.start()), style(Kind.ASSISTANT));
            if (m.group(1) != null) {
                SimpleAttributeSet a = style(Kind.ASSISTANT);
                StyleConstants.setBold(a, true);
                insert(m.group(1), a);
            } else {
                insert(m.group(2), style(Kind.TOOL));
            }
            pos = m.end();
        }
        insert(text.substring(pos), style(Kind.ASSISTANT));
    }

    private void insert(String s, SimpleAttributeSet a) {
        if (s.isEmpty()) {
            return;
        }
        try {
            doc.insertString(doc.getLength(), s, a);
        } catch (BadLocationException ex) {
            // 무시
        }
    }

    private SimpleAttributeSet style(Kind k) {
        SimpleAttributeSet a = new SimpleAttributeSet();
        int base = pane.getFont() != null ? pane.getFont().getSize() : 12;
        StyleConstants.setFontSize(a, base);
        switch (k) {
            case USER:
                StyleConstants.setBold(a, true);
                StyleConstants.setForeground(a, new Color(0x1F, 0x5F, 0xBF));
                break;
            case REASONING:
                StyleConstants.setForeground(a, Color.GRAY);
                StyleConstants.setItalic(a, true);
                StyleConstants.setFontSize(a, base - 1);
                break;
            case TOOL:
                StyleConstants.setFontFamily(a, "Monospaced");
                StyleConstants.setForeground(a, new Color(0x55, 0x55, 0x55));
                StyleConstants.setFontSize(a, base - 1);
                break;
            case SYSTEM:
                StyleConstants.setForeground(a, new Color(0x44, 0x44, 0x44));
                break;
            case REPORT:
                StyleConstants.setFontFamily(a, "Monospaced");
                StyleConstants.setForeground(a, new Color(0x6A, 0x3D, 0x00));
                StyleConstants.setFontSize(a, base - 1);
                break;
            case ERROR:
                StyleConstants.setForeground(a, new Color(0xB0, 0x00, 0x20));
                break;
            default:
                break;
        }
        return a;
    }
}
