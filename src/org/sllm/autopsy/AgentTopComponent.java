package org.sllm.autopsy;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.beans.PropertyChangeListener;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.ZoneId;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import org.openide.windows.Mode;
import org.openide.windows.TopComponent;
import org.openide.windows.WindowManager;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.autopsy.casemodule.NoCurrentCaseException;
import org.sleuthkit.autopsy.coreutils.TimeZoneUtils;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.TskCoreException;

/** Autopsy 안의 브라우저 기록 대화 분석 창. */
public final class AgentTopComponent extends TopComponent {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = Logger.getLogger(AgentTopComponent.class.getName());
    private static final String PREFERRED_ID = "SllmAgentTopComponent";
    private static final String MODE = "sllmAgent";
    private static AgentTopComponent instance;

    private enum State { IDLE, PREPARING, READY, GENERATING }

    private final Transcript transcript = new Transcript();
    private final JComboBox<DataSourceItem> dataSources = new JComboBox<>();
    private final JButton startButton = new JButton("분석 시작");
    private final JButton stopButton = new JButton("중지");
    private final JButton resetButton = new JButton("새 대화");
    private final JButton serverButton = new JButton("서버 ▾");
    private final JButton settingsButton = new JButton("설정");
    private final JCheckBox thinking = new JCheckBox("생각 모드");
    private final JLabel status = new JLabel(" ");
    private final JTextArea input = new JTextArea(3, 40);
    private final JButton sendButton = new JButton("보내기");

    private State state = State.IDLE;
    private ChatAgent agent;
    private boolean inReasoning;
    private boolean gotAnswer;
    private final PropertyChangeListener caseListener = evt -> {
        if (evt.getNewValue() == null) { // 케이스 닫힘
            SwingUtilities.invokeLater(() -> {
                dropAgent();
                close();
            });
        }
    };

    private static final class DataSourceItem {
        final Long id;
        final String label;

        DataSourceItem(Long id, String label) {
            this.id = id;
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private AgentTopComponent() {
        setName("sLLM 브라우저 분석");
        setToolTipText("LLM 과 대화하며 브라우저 아티팩트를 분석합니다");
        buildUi();
        setState(State.IDLE);
    }

    static synchronized AgentTopComponent getInstance() {
        if (instance == null) {
            instance = new AgentTopComponent();
        }
        return instance;
    }

    static void openWindow() {
        AgentTopComponent tc = getInstance();
        if (!tc.isOpened()) {
            Mode m = WindowManager.getDefault().findMode(MODE);
            if (m != null) {
                m.dockInto(tc);
            }
            tc.open();
        }
        tc.requestActive();
    }

    @Override
    public int getPersistenceType() {
        return TopComponent.PERSISTENCE_NEVER;
    }

    @Override
    protected String preferredID() {
        return PREFERRED_ID;
    }

    @Override
    protected void componentOpened() {
        Case.addEventTypeSubscriber(EnumSet.of(Case.Events.CURRENT_CASE), caseListener);
        loadDataSources();
        if (transcript.component().getDocument().getLength() == 0) {
            transcript.block(Transcript.Kind.SYSTEM,
                    "Recent Activity 인제스트가 만든 웹 아티팩트(방문 기록·검색어·다운로드·북마크·쿠키·캐시)를 "
                    + "코드가 집계하고, LLM 이 그 집계와 조회 도구로 질문에 답합니다.\n"
                    + "1) LLM 서버를 준비하고(직접 띄우거나 '서버 ▾ → llama-server 시작')  2) '분석 시작'  3) 질문하세요.\n"
                    + "예: \"3월 11일 밤에 무슨 일이 있었어?\", \"mega.nz 관련 기록 정리해줘\", \"기록 삭제 정황이 있어?\"");
        }
    }

    @Override
    protected void componentClosed() {
        Case.removeEventTypeSubscriber(EnumSet.of(Case.Events.CURRENT_CASE), caseListener);
        dropAgent();
    }

    // ------------------------------------------------------------------ UI

    private void buildUi() {
        setLayout(new BorderLayout());

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        top.add(new JLabel("데이터 소스"));
        top.add(dataSources);
        top.add(startButton);
        top.add(stopButton);
        top.add(resetButton);
        top.add(serverButton);
        top.add(settingsButton);
        thinking.setToolTipText("추론 모델(Qwen3 등)이 답하기 전에 생각하게 하고 그 과정을 보여 줍니다. 정확해질 수 있지만 몇 배 느립니다.");
        top.add(thinking);

        JPanel north = new JPanel(new BorderLayout());
        north.add(top, BorderLayout.NORTH);
        status.setBorder(BorderFactory.createEmptyBorder(0, 8, 4, 8));
        north.add(status, BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);

        add(new JScrollPane(transcript.component()), BorderLayout.CENTER);

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        JPanel south = new JPanel(new BorderLayout(6, 0));
        south.setBorder(BorderFactory.createEmptyBorder(6, 8, 8, 8));
        south.add(new JScrollPane(input), BorderLayout.CENTER);
        south.add(sendButton, BorderLayout.EAST);
        south.add(new JLabel("<html><small>Enter 보내기 · Shift+Enter 줄바꿈. 답변은 모델의 해석이므로 "
                + "근거 기록을 Autopsy 에서 확인하세요.</small></html>"), BorderLayout.SOUTH);
        add(south, BorderLayout.SOUTH);

        startButton.addActionListener(e -> startAnalysis());
        stopButton.addActionListener(e -> {
            ChatAgent a = agent;
            if (a != null) {
                a.cancel();
            }
        });
        resetButton.addActionListener(e -> {
            if (agent != null && state == State.READY) {
                agent.reset();
                transcript.block(Transcript.Kind.SYSTEM, "── 새 대화 (자료는 그대로) ──");
            }
        });
        settingsButton.addActionListener(e -> SllmSettings.showDialog(this));
        sendButton.addActionListener(e -> sendQuestion());
        input.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER && !e.isShiftDown()) {
                    e.consume();
                    sendQuestion();
                } else if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    e.consume();
                    input.insert("\n", input.getCaretPosition());
                }
            }
        });

        JPopupMenu serverMenu = new JPopupMenu();
        JMenuItem startServer = new JMenuItem("llama-server 시작");
        JMenuItem checkServer = new JMenuItem("연결 확인");
        JMenuItem stopServer = new JMenuItem("llama-server 중지");
        startServer.addActionListener(e -> startServer());
        checkServer.addActionListener(e -> checkServer());
        stopServer.addActionListener(e -> {
            if (!ServerLauncher.isRunning()) {
                transcript.block(Transcript.Kind.SYSTEM, "이 창에서 띄운 llama-server 가 없습니다.");
                return;
            }
            ServerLauncher.stop();
            transcript.block(Transcript.Kind.SYSTEM, "llama-server 를 중지했습니다.");
        });
        serverMenu.add(startServer);
        serverMenu.add(checkServer);
        serverMenu.add(stopServer);
        serverButton.addActionListener(e -> serverMenu.show(serverButton, 0, serverButton.getHeight()));
    }

    private void setState(State s) {
        state = s;
        boolean busy = s == State.PREPARING || s == State.GENERATING;
        startButton.setEnabled(!busy);
        dataSources.setEnabled(!busy);
        settingsButton.setEnabled(!busy);
        stopButton.setEnabled(s == State.GENERATING);
        resetButton.setEnabled(s == State.READY);
        sendButton.setEnabled(s == State.READY);
        input.setEnabled(s == State.READY);
        if (s == State.READY) {
            input.requestFocusInWindow();
        }
    }

    private void loadDataSources() {
        dataSources.removeAllItems();
        dataSources.addItem(new DataSourceItem(null, "전체"));
        try {
            for (Content ds : Case.getCurrentCaseThrows().getDataSources()) {
                dataSources.addItem(new DataSourceItem(ds.getId(), ds.getName()));
            }
        } catch (NoCurrentCaseException | TskCoreException ex) {
            LOG.log(Level.WARNING, "sLLM: data source list failed", ex);
        }
    }

    private static LlmClient newClient() {
        return new LlmClient(SllmSettings.serverUrl(), SllmSettings.apiKey());
    }

    // ------------------------------------------------------------ 서버

    private void startServer() {
        if (!SllmSettings.canLaunchServer()) {
            JOptionPane.showMessageDialog(this, "설정에서 llama-server.exe 와 모델(.gguf) 경로를 지정하세요.",
                    "sLLM", JOptionPane.WARNING_MESSAGE);
            SllmSettings.showDialog(this);
            if (!SllmSettings.canLaunchServer()) {
                return;
            }
        }
        if (!SllmSettings.isLocalUrl()) {
            JOptionPane.showMessageDialog(this, "서버 주소가 이 PC(127.0.0.1)를 가리킬 때만 직접 띄울 수 있습니다.",
                    "sLLM", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (newClient().health() == 200) {
            transcript.block(Transcript.Kind.SYSTEM, SllmSettings.serverUrl() + " 에 이미 서버가 떠 있습니다.");
            return;
        }
        serverButton.setEnabled(false);
        transcript.block(Transcript.Kind.SYSTEM, "llama-server 시작: "
                + Paths.get(SllmSettings.ggufPath()).getFileName() + " · 컨텍스트 " + SllmSettings.contextSize()
                + " · 포트 " + SllmSettings.port());
        new SwingWorker<Void, String>() {
            @Override
            protected Void doInBackground() throws Exception {
                ServerLauncher.start(this::publish);
                return null;
            }

            @Override
            protected void process(List<String> chunks) {
                status.setText(chunks.get(chunks.size() - 1));
            }

            @Override
            protected void done() {
                serverButton.setEnabled(true);
                try {
                    get();
                    transcript.block(Transcript.Kind.SYSTEM, "llama-server 준비 완료.");
                    status.setText("서버 준비됨");
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    transcript.block(Transcript.Kind.ERROR, "llama-server 시작 실패: " + t.getMessage());
                    status.setText("서버 시작 실패");
                }
            }
        }.execute();
    }

    private void checkServer() {
        status.setText("연결 확인 중…");
        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                LlmClient c = newClient();
                String model = c.firstModel();
                int ctx = c.contextSize();
                return c.baseUrl() + " 연결됨 — 모델 " + (model.isEmpty() ? "(이름 없음)" : model)
                        + (ctx > 0 ? " · 컨텍스트 " + ctx : "");
            }

            @Override
            protected void done() {
                try {
                    transcript.block(Transcript.Kind.SYSTEM, get());
                    status.setText("연결됨");
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    transcript.block(Transcript.Kind.ERROR, SllmSettings.serverUrl() + " 에 연결할 수 없습니다: "
                            + t.getMessage());
                    status.setText("연결 실패");
                }
            }
        }.execute();
    }

    // --------------------------------------------------------------- 분석

    private static final class Prepared {
        ChatAgent agent;
        BrowsingAnalysis data;
        String model;
        int ctx;
        Map<String, Integer> counts;
        boolean systemTooLarge;
    }

    private void startAnalysis() {
        final Case c;
        try {
            c = Case.getCurrentCaseThrows();
        } catch (NoCurrentCaseException ex) {
            JOptionPane.showMessageDialog(this, "열린 케이스가 없습니다.", "sLLM", JOptionPane.WARNING_MESSAGE);
            return;
        }
        dropAgent();
        DataSourceItem ds = (DataSourceItem) dataSources.getSelectedItem();
        final Long dsId = ds == null ? null : ds.id;
        setState(State.PREPARING);
        status.setText("LLM 서버 확인 중…");
        if (!SllmSettings.isLocalUrl()) {
            transcript.block(Transcript.Kind.ERROR, "주의: 서버 주소가 이 PC 밖(" + SllmSettings.serverUrl()
                    + ")입니다. 집계와 조회 결과가 그 서버로 전송됩니다.");
        }

        new SwingWorker<Prepared, String>() {
            @Override
            protected Prepared doInBackground() throws Exception {
                LlmClient client = newClient();
                String model = SllmSettings.modelName();
                String served;
                try {
                    served = client.firstModel();
                } catch (IOException ex) {
                    throw new IOException(client.baseUrl() + " 에 연결할 수 없습니다 (" + ex.getMessage() + ").\n"
                            + "→ LLM 서버를 띄우거나 '서버 ▾ → llama-server 시작' 을 쓰세요. 주소는 '설정' 에서 바꿉니다.");
                }
                Prepared p = new Prepared();
                p.model = model.isEmpty() ? served : model;
                int ctx = client.contextSize();
                p.ctx = ctx > 0 ? ctx : SllmSettings.contextSize();

                BlackboardLoader loader = new BlackboardLoader(c, dsId);
                List<WebRecord> records = loader.load(this::publish, SllmSettings.maxRowsPerType());
                p.counts = loader.counts;
                if (records.isEmpty()) {
                    return p;
                }
                publish("집계 · 룰 탐지 중…");
                ZoneId zone = TimeZoneUtils.getTimeZone().toZoneId();
                p.data = new BrowsingAnalysis(records, zone);
                String template = null;
                if (!SllmSettings.promptFile().isEmpty()) {
                    template = new String(Files.readAllBytes(Paths.get(SllmSettings.promptFile())),
                            StandardCharsets.UTF_8);
                }
                String system = p.data.systemPrompt(template);
                p.agent = new ChatAgent(client, p.data, model, system, p.ctx, SllmSettings.temperature());
                p.systemTooLarge = p.agent.systemTooLarge(p.ctx);
                return p;
            }

            @Override
            protected void process(List<String> chunks) {
                status.setText(chunks.get(chunks.size() - 1));
            }

            @Override
            protected void done() {
                Prepared p;
                try {
                    p = get();
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: prepare failed", t);
                    transcript.block(Transcript.Kind.ERROR, "준비 실패: " + t.getMessage());
                    status.setText("준비 실패");
                    setState(State.IDLE);
                    return;
                }
                if (p.agent == null) {
                    transcript.block(Transcript.Kind.ERROR,
                            "웹 아티팩트가 없습니다. 데이터 소스에 Recent Activity 인제스트 모듈을 먼저 돌리세요.");
                    status.setText("웹 아티팩트 없음");
                    setState(State.IDLE);
                    return;
                }
                agent = p.agent;
                transcript.block(Transcript.Kind.SYSTEM, "준비 완료 — 모델 " + (p.model.isEmpty() ? "(서버 기본)" : p.model)
                        + " · 컨텍스트 " + p.ctx + " · " + p.data.inventory() + " · 시간대 " + p.data.digest.zoneId
                        + " · 룰 탐지 " + p.data.findings.size() + "건");
                if (p.systemTooLarge) {
                    transcript.block(Transcript.Kind.ERROR, "집계가 컨텍스트(" + p.ctx + ")에 비해 큽니다. "
                            + "대화가 길어지면 실패할 수 있으니 서버 컨텍스트를 늘리세요(-c).");
                }
                transcript.block(Transcript.Kind.REPORT, p.data.report().trim());
                status.setText("질문하세요");
                setState(State.READY);
            }
        }.execute();
    }

    private void sendQuestion() {
        String q = input.getText().trim();
        ChatAgent a = agent;
        if (q.isEmpty() || state != State.READY || a == null) {
            return;
        }
        input.setText("");
        transcript.user(q);
        inReasoning = false;
        gotAnswer = false;
        setState(State.GENERATING);
        status.setText("생각 중…");
        final boolean useThinking = thinking.isSelected();

        ChatAgent.Listener ui = new ChatAgent.Listener() {
            @Override
            public void onReasoning(String text) {
                SwingUtilities.invokeLater(() -> {
                    status.setText("생각 중…");
                    if (useThinking) {
                        transcript.endAnswer();
                        if (!inReasoning) {
                            transcript.block(Transcript.Kind.REASONING, "");
                            inReasoning = true;
                        }
                        transcript.append(Transcript.Kind.REASONING, text);
                    }
                });
            }

            @Override
            public void onToken(String text) {
                SwingUtilities.invokeLater(() -> {
                    inReasoning = false;
                    status.setText("답변 중…");
                    if (!text.trim().isEmpty()) {
                        gotAnswer = true;
                    }
                    transcript.answerToken(text);
                });
            }

            @Override
            public void onTool(String name, Object args) {
                SwingUtilities.invokeLater(() -> {
                    transcript.endAnswer();
                    inReasoning = false;
                    status.setText("기록 조회 중: " + name);
                    transcript.block(Transcript.Kind.TOOL, "▶ " + name + " " + describeArgs(args));
                });
            }

            @Override
            public void onToolResult(String name, String summary) {
                SwingUtilities.invokeLater(() -> transcript.append(Transcript.Kind.TOOL, "  → " + summary + "\n"));
            }
        };

        new SwingWorker<ChatAgent.Outcome, Void>() {
            @Override
            protected ChatAgent.Outcome doInBackground() throws Exception {
                return a.ask(q, useThinking, ui);
            }

            @Override
            protected void done() {
                transcript.endAnswer();
                if (agent != a) {
                    return; // 그 사이 분석을 새로 시작했거나 창을 닫음
                }
                try {
                    if (get() == ChatAgent.Outcome.CANCELLED) {
                        transcript.block(Transcript.Kind.SYSTEM, "(중지했습니다. 이 질문은 대화 기록에 남지 않습니다)");
                    } else if (!gotAnswer) {
                        transcript.block(Transcript.Kind.SYSTEM, "(모델이 빈 답을 냈습니다. 질문을 바꿔 다시 물어보세요)");
                    }
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: chat failed", t);
                    transcript.block(Transcript.Kind.ERROR, "오류: " + t.getMessage()
                            + (t instanceof java.net.ConnectException ? "\n→ LLM 서버가 꺼졌습니다." : ""));
                }
                status.setText("질문하세요");
                setState(State.READY);
            }
        }.execute();
    }

    @SuppressWarnings("unchecked")
    private static String describeArgs(Object args) {
        if (!(args instanceof Map)) {
            return args == null ? "" : String.valueOf(args);
        }
        StringBuilder b = new StringBuilder();
        ((Map<String, Object>) args).forEach((k, v) -> {
            if (b.length() > 0) {
                b.append(", ");
            }
            b.append(k).append('=').append(v);
        });
        return b.toString();
    }

    private void dropAgent() {
        ChatAgent a = agent;
        agent = null;
        if (a != null) {
            a.cancel();
        }
        setState(State.IDLE);
    }
}
