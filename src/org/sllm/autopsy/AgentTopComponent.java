package org.sllm.autopsy;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Insets;
import java.awt.Window;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.beans.PropertyChangeListener;
import java.io.File;
import java.io.IOException;
import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.ListSelectionModel;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import org.openide.util.Lookup;
import org.openide.windows.Mode;
import org.openide.windows.TopComponent;
import org.openide.windows.WindowManager;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.autopsy.casemodule.NoCurrentCaseException;
import org.sleuthkit.autopsy.coreutils.TimeZoneUtils;
import org.sleuthkit.autopsy.directorytree.DirectoryTreeTopComponent;
import org.sleuthkit.autopsy.ingest.IngestManager;
import org.sleuthkit.autopsy.ingest.events.DataSourceAnalysisEvent;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.OsAccount;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * sLLM 분석 도우미 창. 열면 알아서 준비한다:
 * 서버 연결(필요하면 llama-server 실행) → 아티팩트 읽기 · 집계 → 질문 대기.
 */
public final class AgentTopComponent extends TopComponent {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = Logger.getLogger(AgentTopComponent.class.getName());
    private static final String PREFERRED_ID = "SllmAgentTopComponent";
    private static final String MODE = "sllmAgent";
    private static final String[] QUICK = {
        "전체 활동을 요약해줘",
        "기록 삭제나 은폐 정황이 있어?",
        "가장 많이 방문한 사이트는?",
        "다운로드한 파일을 정리해줘",
        "검색어를 정리해줘",
    };
    private static AgentTopComponent instance;

    private enum State { SETUP, BUSY, READY, GENERATING, PROBLEM }

    private final Transcript transcript = new Transcript();
    private final JComboBox<DataSourceItem> dataSources = new JComboBox<>();
    private final JComboBox<String> models = new JComboBox<>();
    private final JButton downloadModelButton = new JButton("모델 다운로드…");
    private final JButton settingsButton = new JButton("⚙ 연결 설정");
    private final JLabel statusDot = new JLabel("●");
    private final JLabel statusText = new JLabel(" ");
    private final JButton statusAction = new JButton();
    private final JPanel quickPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
    private final JTextArea input = new JTextArea(3, 40);
    private final JButton sendButton = new JButton("보내기");
    private final JButton newChatButton = new JButton("새 대화");
    private final JButton historyButton = new JButton("지난 대화…");
    private final JCheckBox thinking = new JCheckBox("생각 모드");

    private State state = State.SETUP;
    private Runnable statusRunnable;
    private String readyDetail = "";
    private volatile String semanticNote = "";
    /** RAG 색인은 한 번에 하나씩(임베딩 서버를 같이 쓴다). */
    private static final ExecutorService SEMANTIC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "sllm-semantic");
        t.setDaemon(true);
        return t;
    });
    private boolean quiet; // 콤보를 코드로 채우는 중
    private int epoch;     // 준비 작업 번호. 늦게 끝난 옛 작업은 버린다
    private LlmClient client;
    private ChatAgent agent;
    private BrowsingAnalysis analysis;
    private final Map<Long, BrowsingAnalysis> analyses = new HashMap<>(); // 데이터 소스별(전체=-1)
    private boolean inReasoning;
    private boolean gotAnswer;
    /** 이번 질문에 받은 답변 글(근거 아티팩트를 고를 때 쓴다). */
    private final StringBuilder answerText = new StringBuilder();
    /** 이번 질문에 화면에 보인 도구 줄 {줄, 결과 요약}. 대화 DB 에 함께 저장한다. */
    private final List<String[]> turnTools = new ArrayList<>();
    /** 케이스 폴더의 대화 DB. 처음 쓸 때 연다. */
    private ConversationStore store;
    private boolean storeWarned;
    /** 지금 대화의 DB id(0 = 아직 저장 안 함)와 그 데이터 소스. */
    private long conversationId;
    private long conversationDs = Long.MIN_VALUE;

    private final PropertyChangeListener caseListener = evt -> {
        if (Case.Events.DATA_SOURCE_ADDED.toString().equals(evt.getPropertyName())) {
            SwingUtilities.invokeLater(this::loadDataSources); // 새 데이터 소스를 목록에
        } else if (evt.getNewValue() == null) { // 케이스 닫힘
            SwingUtilities.invokeLater(this::close);
        }
    };
    /** 데이터 소스 하나의 인제스트가 끝나면(취소 포함) 그 자료를 다시 읽는다. */
    private final PropertyChangeListener ingestListener = evt -> {
        if (evt instanceof DataSourceAnalysisEvent) {
            Content ds = ((DataSourceAnalysisEvent) evt).getDataSource();
            if (ds != null) {
                long id = ds.getId();
                SwingUtilities.invokeLater(() -> ingestFinished(id));
            }
        }
    };
    private static final EnumSet<Case.Events> CASE_EVENTS = EnumSet.of(Case.Events.CURRENT_CASE, Case.Events.DATA_SOURCE_ADDED);
    private static final EnumSet<IngestManager.IngestJobEvent> INGEST_EVENTS =
            EnumSet.of(IngestManager.IngestJobEvent.DATA_SOURCE_ANALYSIS_COMPLETED);
    /** 답변 · 준비 중에 인제스트가 끝났다: 그 일이 끝나면 다시 읽는다. */
    private boolean reloadPending;
    /** 이번 준비는 인제스트 뒤 다시 읽기다: 새 에이전트가 지난 대화를 이어받는다. */
    private boolean carryConversation;

    private static final class DataSourceItem {
        final long key; // -1 = 전체
        final String label;

        DataSourceItem(long key, String label) {
            this.key = key;
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    private AgentTopComponent() {
        setName("sLLM 분석 도우미");
        setToolTipText("LLM 과 대화하며 케이스 아티팩트를 분석합니다");
        buildUi();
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
        // 따로 뜨는 창이 Autopsy 본 창 뒤에 숨지 않게 앞으로 가져온다
        SwingUtilities.invokeLater(() -> {
            Window w = SwingUtilities.getWindowAncestor(tc);
            if (w != null && w != WindowManager.getDefault().getMainWindow()) {
                w.toFront();
            }
        });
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
        Case.addEventTypeSubscriber(CASE_EVENTS, caseListener);
        IngestManager.getInstance().addIngestJobEventListener(INGEST_EVENTS, ingestListener);
        reloadPending = false;
        carryConversation = false;
        transcript.clear();
        transcript.block(Transcript.Kind.SYSTEM,
                "Autopsy 가 찾은 아티팩트(웹 기록 · 프로그램 실행 · USB · 설치 프로그램 · 최근 문서 등)를 LLM 에게 물어볼 수 있습니다.\n"
                + "데이터 소스에 Recent Activity 인제스트가 돌아 있어야 합니다. 자료는 기본적으로 이 PC 밖으로 나가지 않습니다.");
        loadDataSources();
        SwingUtilities.invokeLater(() -> {
            if (!SllmSettings.configured() && !SettingsDialog.show(this)) {
                showSetupNeeded();
                return;
            }
            prepare();
        });
    }

    @Override
    protected void componentClosed() {
        Case.removeEventTypeSubscriber(CASE_EVENTS, caseListener);
        IngestManager.getInstance().removeIngestJobEventListener(INGEST_EVENTS, ingestListener);
        epoch++;
        if (agent != null) {
            agent.cancel();
        }
        agent = null;
        analysis = null;
        conversationId = 0;
        if (store != null) {
            store.close();
            store = null;
        }
        analyses.values().forEach(a -> {
            if (a.semantic != null) {
                a.semantic.cancel();
            }
        });
        analyses.clear();
        semanticNote = "";
        stopServerAsync(); // 창을 닫으면 GPU 메모리를 돌려준다
    }

    private static void stopServerAsync() {
        new Thread(ServerLauncher::stopAll, "sllm-server-stop").start();
    }

    // ------------------------------------------------------------------ UI

    private void buildUi() {
        setLayout(new BorderLayout());

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        bar.add(new JLabel("데이터 소스"));
        bar.add(dataSources);
        bar.add(new JLabel("  모델"));
        models.setPrototypeDisplayValue("Qwen_Qwen3.5-9B-Q4_K_M.gguf····");
        bar.add(models);
        bar.add(downloadModelButton);
        bar.add(settingsButton);

        JPanel status = new JPanel(new BorderLayout(6, 0));
        status.setBorder(BorderFactory.createEmptyBorder(2, 10, 6, 10));
        statusDot.setFont(statusDot.getFont().deriveFont(Font.BOLD, 14f));
        status.add(statusDot, BorderLayout.WEST);
        status.add(statusText, BorderLayout.CENTER);
        statusAction.setVisible(false);
        status.add(statusAction, BorderLayout.EAST);

        JPanel north = new JPanel(new BorderLayout());
        north.add(bar, BorderLayout.NORTH);
        north.add(status, BorderLayout.SOUTH);
        add(north, BorderLayout.NORTH);

        add(new JScrollPane(transcript.component()), BorderLayout.CENTER);
        transcript.onArtifact(this::openArtifact);

        quickPanel.add(new JLabel("예시:"));
        for (String q : QUICK) {
            JButton b = new JButton(q);
            b.setMargin(new Insets(1, 6, 1, 6));
            b.setFont(b.getFont().deriveFont(b.getFont().getSize2D() - 1f));
            b.addActionListener(e -> ask(q));
            quickPanel.add(b);
        }

        input.setLineWrap(true);
        input.setWrapStyleWord(true);
        JPanel inputRow = new JPanel(new BorderLayout(6, 0));
        inputRow.add(new JScrollPane(input), BorderLayout.CENTER);
        sendButton.setPreferredSize(new Dimension(90, 48));
        inputRow.add(sendButton, BorderLayout.EAST);

        JPanel options = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        options.add(newChatButton);
        historyButton.setToolTipText("이 데이터 소스에서 전에 나눈 대화를 열어 이어 갑니다(케이스 폴더에 저장됨)");
        options.add(historyButton);
        thinking.setToolTipText("추론 모델(Qwen3 등)이 답하기 전에 생각하고 그 과정을 보여 줍니다. 몇 배 느립니다.");
        options.add(thinking);
        options.add(new JLabel("<html><small>Enter 보내기 · Shift+Enter 줄바꿈 · 답변의 근거 기록은 Autopsy 에서 확인하세요</small></html>"));

        JPanel south = new JPanel(new BorderLayout(0, 4));
        south.setBorder(BorderFactory.createEmptyBorder(4, 8, 8, 8));
        south.add(quickPanel, BorderLayout.NORTH);
        south.add(inputRow, BorderLayout.CENTER);
        south.add(options, BorderLayout.SOUTH);
        add(south, BorderLayout.SOUTH);

        sendButton.addActionListener(e -> {
            if (state == State.GENERATING) {
                if (agent != null) {
                    agent.cancel();
                }
            } else {
                ask(input.getText());
            }
        });
        input.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER) {
                    e.consume();
                    if (e.isShiftDown()) {
                        input.insert("\n", input.getCaretPosition());
                    } else {
                        ask(input.getText());
                    }
                }
            }
        });
        newChatButton.addActionListener(e -> {
            if (agent != null && state == State.READY) {
                agent.reset();
                if (analysis != null) {
                    analysis.resetEvidence();
                }
                conversationId = 0;
                transcript.block(Transcript.Kind.SYSTEM, "── 새 대화 ──");
            }
        });
        historyButton.addActionListener(e -> showHistory());
        settingsButton.addActionListener(e -> {
            if (SettingsDialog.show(this)) {
                client = null;
                agent = null;
                prepare();
            }
        });
        downloadModelButton.addActionListener(e -> {
            String dir = SllmSettings.modelDir();
            if (!dir.isEmpty() && ModelDownloadDialog.show(downloadModelButton, new File(dir))) {
                prepare();
            }
        });
        dataSources.addActionListener(e -> {
            if (!quiet) {
                prepare();
            }
        });
        models.addActionListener(e -> {
            if (!quiet) {
                modelChosen();
            }
        });
        statusAction.addActionListener(e -> {
            if (statusRunnable != null) {
                statusRunnable.run();
            }
        });
        setState(State.SETUP);
    }

    private void setState(State s) {
        state = s;
        boolean ready = s == State.READY;
        boolean idle = s != State.BUSY && s != State.GENERATING;
        dataSources.setEnabled(idle);
        models.setEnabled(idle && models.getItemCount() > 0);
        downloadModelButton.setVisible(SllmSettings.isLocal() && !SllmSettings.modelDir().isEmpty());
        downloadModelButton.setEnabled(idle);
        settingsButton.setEnabled(idle);
        newChatButton.setEnabled(ready);
        historyButton.setEnabled(ready);
        input.setEnabled(ready);
        for (Component c : quickPanel.getComponents()) {
            c.setEnabled(ready);
        }
        sendButton.setText(s == State.GENERATING ? "중지" : "보내기");
        sendButton.setEnabled(ready || s == State.GENERATING);
        if (ready) {
            input.requestFocusInWindow();
        }
    }

    /** 상태 줄. action 이 있으면 오른쪽에 버튼을 띄운다. */
    private void status(Color color, String text, String actionLabel, Runnable action) {
        statusDot.setForeground(color);
        statusText.setText(text);
        statusRunnable = action;
        statusAction.setVisible(action != null);
        if (actionLabel != null) {
            statusAction.setText(actionLabel);
        }
    }

    private static final Color GREEN = new Color(0x1b7f3b);
    private static final Color AMBER = new Color(0xc77700);
    private static final Color RED = new Color(0xb00020);
    private static final Color GRAY = Color.GRAY;

    private void showSetupNeeded() {
        setState(State.SETUP);
        status(GRAY, "LLM 연결 방법을 정하면 바로 시작합니다.", "연결 설정", () -> {
            if (SettingsDialog.show(this)) {
                prepare();
            }
        });
    }

    /** 데이터 소스 목록을 채운다. 고른 것이 있으면 그대로 둔다(데이터 소스를 새로 추가했을 때도 부른다). */
    private void loadDataSources() {
        DataSourceItem sel = (DataSourceItem) dataSources.getSelectedItem();
        quiet = true;
        try {
            dataSources.removeAllItems();
            dataSources.addItem(new DataSourceItem(-1, "전체"));
            for (Content ds : Case.getCurrentCaseThrows().getDataSources()) {
                DataSourceItem it = new DataSourceItem(ds.getId(), ds.getName());
                dataSources.addItem(it);
                if (sel != null && sel.key == it.key) {
                    dataSources.setSelectedItem(it);
                }
            }
        } catch (NoCurrentCaseException | TskCoreException ex) {
            LOG.log(Level.WARNING, "sLLM: data source list failed", ex);
        } finally {
            quiet = false;
        }
    }

    /**
     * 데이터 소스 하나의 인제스트가 끝났다. 그 데이터 소스와 '전체' 의 읽어 둔 자료를 버리고, 지금 보고 있는 자료면
     * 다시 읽는다(대화는 이어진다). 답변 · 준비 중이면 끝난 뒤에 읽는다.
     */
    private void ingestFinished(long dsId) {
        for (long key : new long[]{dsId, -1}) {
            BrowsingAnalysis old = analyses.remove(key);
            if (old != null && old.semantic != null && !old.semantic.ready()) {
                old.semantic.cancel();
            }
        }
        DataSourceItem sel = (DataSourceItem) dataSources.getSelectedItem();
        long cur = sel == null ? -1 : sel.key;
        if (!isOpened() || (cur != dsId && cur != -1)) {
            return;
        }
        if (state == State.GENERATING || state == State.BUSY) {
            reloadPending = true;
        } else if (state == State.READY || state == State.PROBLEM) {
            reloadAfterIngest();
        }
    }

    private void reloadAfterIngest() {
        reloadPending = false;
        boolean busy = IngestManager.getInstance().isIngestRunning();
        transcript.block(Transcript.Kind.SYSTEM, "인제스트가 끝나 아티팩트를 다시 읽습니다. 대화는 이어집니다."
                + (busy ? " (다른 인제스트가 아직 돌고 있어, 끝나면 한 번 더 읽습니다)" : ""));
        carryConversation = agent != null && analysis != null;
        prepare();
    }

    /** 미뤄 둔 다시 읽기가 있으면 한다(답변 · 준비가 끝난 뒤 부른다). */
    private void runPendingReload() {
        if (reloadPending && isOpened() && (state == State.READY || state == State.PROBLEM)) {
            reloadAfterIngest();
        }
    }

    // ------------------------------------------------------------ 준비

    /** 준비 결과: 서버 연결 + 그 데이터 소스의 분석(웹 기록이 없으면 null). */
    private static final class Prepared {
        Connector.Connection conn;
        BrowsingAnalysis data;
    }

    /** 서버 연결 → (필요하면 서버 실행) → 자료 읽기. 어디서 불러도 된다. */
    private void prepare() {
        if (!SllmSettings.configured()) {
            showSetupNeeded();
            return;
        }
        final Case c;
        try {
            c = Case.getCurrentCaseThrows();
        } catch (NoCurrentCaseException ex) {
            return;
        }
        final int my = ++epoch;
        if (agent != null) {
            agent.cancel();
        }
        DataSourceItem ds = (DataSourceItem) dataSources.getSelectedItem();
        final long dsKey = ds == null ? -1 : ds.key;
        final BrowsingAnalysis cached = analyses.get(dsKey);
        final LlmClient oldClient = client;
        setState(State.BUSY);
        status(AMBER, "LLM 서버 확인 중…", null, null);

        new SwingWorker<Prepared, String>() {
            @Override
            protected Prepared doInBackground() throws Exception {
                Prepared p = new Prepared();
                p.conn = Connector.connect(oldClient, this::publish);
                p.data = cached != null ? cached : readCase(c, dsKey, this::publish);
                return p;
            }

            @Override
            protected void process(List<String> chunks) {
                if (my == epoch) {
                    status(AMBER, chunks.get(chunks.size() - 1), null, null);
                }
            }

            @Override
            protected void done() {
                if (my != epoch) {
                    if (!isOpened()) {
                        stopServerAsync(); // 모델을 불러오는 사이 창을 닫았다 — 늦게 뜬 서버도 끈다
                    }
                    return;
                }
                Prepared p;
                try {
                    p = get();
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: prepare failed", t);
                    if (SllmSettings.isLocal() && models.getItemCount() == 0) {
                        // 처음 띄운 모델이 실패해도 다른 모델을 고를 수 있게 목록은 채운다
                        List<String> local = SllmSettings.localModels();
                        fillModels(local, local.contains(SllmSettings.localModel()) ? SllmSettings.localModel() : "");
                    }
                    carryConversation = false;
                    setState(State.PROBLEM);
                    status(RED, "준비하지 못했습니다 — 아래 메시지를 보세요."
                            + (models.getItemCount() > 1 ? " 다른 모델은 위 '모델' 목록에서 고를 수 있습니다." : ""), "다시 시도", AgentTopComponent.this::prepare);
                    transcript.block(Transcript.Kind.ERROR, t.getMessage());
                    return;
                }
                ready(p, dsKey);
            }
        }.execute();
    }

    /** 케이스에서 웹 아티팩트와 그 밖의 아티팩트를 읽어 분석한다. 둘 다 없으면 null. 백그라운드 스레드용. */
    private static BrowsingAnalysis readCase(Case c, long dsKey, Consumer<String> progress) throws TskCoreException {
        Long ds = dsKey < 0 ? null : dsKey;
        BlackboardLoader web = new BlackboardLoader(c, ds);
        ArtifactLoader other = new ArtifactLoader(c, ds);
        List<WebRecord> records = web.load(progress, SllmSettings.maxRowsPerType());
        List<CaseRecord> others = other.load(progress, SllmSettings.maxRowsPerType());
        try {
            progress.accept("OS 계정 읽는 중…");
            others.addAll(other.loadOsAccounts());
        } catch (TskCoreException | RuntimeException ex) {
            LOG.log(Level.INFO, "OS 계정을 읽지 못함", ex);
        }
        if (records.isEmpty() && others.isEmpty() && web.hidden.isEmpty()) {
            return null;
        }
        progress.accept("집계 · 룰 탐지 중…");
        BrowsingAnalysis a = new BrowsingAnalysis(records, others, TimeZoneUtils.getTimeZone().toZoneId());
        List<ArtifactLoader.Cut> cuts = new ArrayList<>(web.cuts);
        cuts.addAll(other.cuts);
        cuts.forEach(x -> a.noteLoadCut(x.label, x.read, x.total));
        a.attachHidden(web.hidden, web::fetch);
        return a;
    }

    /** 모델 목록을 채운다. 코드가 채우는 동안에는 선택 이벤트를 무시한다. */
    private void fillModels(List<String> list, String selected) {
        quiet = true;
        try {
            models.removeAllItems();
            for (String m : list) {
                models.addItem(m);
            }
            if (!selected.isEmpty()) {
                models.setSelectedItem(selected);
            }
        } finally {
            quiet = false;
        }
    }

    private void ready(Prepared p, long dsKey) {
        Connector.Connection conn = p.conn;
        fillModels(conn.models, conn.model);
        conn.notes.forEach(n -> transcript.block(Transcript.Kind.SYSTEM, n));

        if (p.data == null) {
            carryConversation = false;
            setState(State.PROBLEM);
            status(RED, IngestManager.getInstance().isIngestRunning()
                    ? "아직 아티팩트가 없습니다. 인제스트가 끝나면 자동으로 다시 읽습니다."
                    : "이 데이터 소스에 아티팩트가 없습니다. Recent Activity 등 인제스트를 돌린 뒤 다시 읽으세요.",
                    "다시 읽기", () -> {
                        analyses.remove(dsKey);
                        prepare();
                    });
            runPendingReload();
            return;
        }
        analyses.put(dsKey, p.data);
        boolean newAgent = agent == null || analysis != p.data || client != conn.client;
        client = conn.client;
        if (newAgent) {
            analysis = p.data;
            String template = null;
            try {
                if (!SllmSettings.promptFile().isEmpty()) {
                    template = new String(Files.readAllBytes(Paths.get(SllmSettings.promptFile())),
                            StandardCharsets.UTF_8);
                }
            } catch (IOException ex) {
                transcript.block(Transcript.Kind.ERROR, "지시문 파일을 읽지 못해 기본 지시문을 씁니다: " + ex.getMessage());
            }
            long systemChars = ChatAgent.systemBudgetChars(conn.contextTokens,
                    MiniJson.stringify(analysis.toolDefinitions()).length());
            ChatAgent previous = carryConversation ? agent : null;
            agent = new ChatAgent(client, analysis, conn.model, analysis.systemPrompt(template, systemChars),
                    conn.contextTokens, SllmSettings.temperature());
            if (previous != null) {
                agent.carryOver(previous);
            }
            DataSourceItem ds = (DataSourceItem) dataSources.getSelectedItem();
            transcript.block(Transcript.Kind.SYSTEM, "자료: " + (ds == null ? "전체" : ds.label) + " — "
                    + analysis.inventory() + " · 시간대 " + analysis.digest.zoneId);
            if (systemChars < analysis.systemPrompt(template).length()) {
                transcript.block(Transcript.Kind.SYSTEM, "컨텍스트(" + conn.contextTokens + " 토큰)에 맞춰 집계 목록을 "
                        + "상위 항목만 남겼습니다. 나머지는 질문하면 도구로 조회합니다.");
            }
            if (agent.systemTooLarge(conn.contextTokens)) {
                transcript.block(Transcript.Kind.ERROR, "집계가 모델 컨텍스트(" + conn.contextTokens + ")에 비해 큽니다. "
                        + "고급 설정에서 컨텍스트를 늘리세요.");
            }
            transcript.block(Transcript.Kind.REPORT, analysis.report().trim());
            if (previous == null) {
                conversationId = 0;
            }
            int saved = previous != null ? 0 : savedCount(ds == null ? -1 : ds.key);
            if (saved > 0) {
                transcript.block(Transcript.Kind.SYSTEM, "이 데이터 소스에 저장된 대화가 " + saved
                        + "개 있습니다. '지난 대화…' 로 열어 이어 갈 수 있습니다.");
            }
        } else {
            agent.setModel(conn.model);
        }
        if (!SllmSettings.isLocalAddress()) {
            transcript.block(Transcript.Kind.ERROR, "주의: 서버가 이 PC 밖(" + client.baseUrl()
                    + ")입니다. 질문과 조회 결과가 그 서버로 전송됩니다.");
        }
        if (IngestManager.getInstance().isIngestRunning()) {
            transcript.block(Transcript.Kind.SYSTEM, "인제스트가 아직 진행 중입니다. 지금까지 나온 아티팩트로 답하고, "
                    + "인제스트가 끝나면 자동으로 다시 읽습니다.");
        }
        carryConversation = false;
        showReady(analysis.inventory());
        startSemantic(analysis);
        runPendingReload();
    }

    /** 준비됨 상태와 초록 상태 줄. detail 은 모델 이름 뒤에 붙인다. */
    private void showReady(String detail) {
        setState(State.READY);
        readyDetail = detail;
        String m = agent == null ? "" : agent.model();
        String sem = semanticNote;
        status(GREEN, "준비됨 — " + (m.isEmpty() ? "서버 기본 모델" : m) + " · " + detail
                + (sem.isEmpty() ? "" : " · " + sem), null, null);
    }

    /**
     * RAG 색인을 뒤에서 만든다(이 PC 실행일 때만). 임베딩 모델을 받고 → 임베딩 서버를 GPU 로 띄워 색인하고 →
     * 대화 모델에 GPU 메모리를 돌려주도록 CPU 로 다시 띄운다(질문 하나는 CPU 로도 금방). 실패해도 다른 기능은 그대로.
     */
    private void startSemantic(BrowsingAnalysis a) {
        if (!SllmSettings.isLocal() || !SllmSettings.semanticSearch() || a.semantic != null) {
            return;
        }
        SemanticIndex idx = new SemanticIndex(a.records, a.others.records);
        if (idx.size() == 0) {
            return;
        }
        File cache;
        try {
            cache = new File(Case.getCurrentCaseThrows().getModuleDirectory(), "sLLM" + File.separator + "semantic-cache.bin");
        } catch (NoCurrentCaseException ex) {
            return;
        }
        // 다른 데이터 소스의 색인이 아직 만들어지는 중이면 멈춘다(다시 고르면 캐시로 금방 이어진다)
        analyses.values().forEach(o -> {
            if (o != a && o.semantic != null && !o.semantic.ready()) {
                o.semantic.cancel();
            }
        });
        a.semantic = idx;
        List<String> ragDirs = SllmSettings.ragModelDirs();
        semanticProgress("RAG 준비 중");
        SEMANTIC.submit(() -> {
            try {
                if (idx.cancelled()) {
                    detach(a, idx);
                    return;
                }
                File model = EngineInstaller.embeddingModel(ragDirs, this::semanticProgress);
                ServerLauncher e = ServerLauncher.EMBED;
                e.start(model, this::semanticProgress, false);
                idx.build(new LlmClient("http://127.0.0.1:" + e.port(), "")::embed, cache, model.getName(),
                        this::semanticProgress);
                if (idx.cancelled()) {
                    detach(a, idx);
                    return;
                }
                e.start(model, x -> { }, true);
                semanticProgress("RAG 켜짐 (" + idx.size() + "종"
                        + (idx.totalDocs() > idx.size() ? " — 전체 " + idx.totalDocs() + "종 중 고르게 추림" : "") + ")");
            } catch (Exception ex) {
                detach(a, idx);
                if (idx.cancelled()) {
                    return;
                }
                LOG.log(Level.WARNING, "sLLM: semantic index failed", ex);
                String msg = ex.getMessage();
                SwingUtilities.invokeLater(() -> {
                    if (isOpened()) {
                        transcript.block(Transcript.Kind.SYSTEM,
                                "RAG를 켜지 못했습니다(다른 기능은 그대로 됩니다): " + msg);
                    }
                });
                semanticProgress("");
            }
        });
    }

    /** 끝내지 못한 색인을 떼어 낸다(도구가 사라지고, 다음에 그 자료를 열면 다시 만든다). */
    private static void detach(BrowsingAnalysis a, SemanticIndex idx) {
        if (a.semantic == idx) {
            a.semantic = null;
        }
    }

    private void semanticProgress(String note) {
        semanticNote = note;
        SwingUtilities.invokeLater(() -> {
            if (state == State.READY) {
                showReady(readyDetail);
            }
        });
    }

    private void modelChosen() {
        String m = (String) models.getSelectedItem();
        if (m == null) {
            return;
        }
        if (SllmSettings.isLocal()) {
            if (!SllmSettings.localModels().contains(m)) {
                return; // 직접 띄운 외부 서버 항목
            }
            SllmSettings.saveModel(m);
            transcript.block(Transcript.Kind.SYSTEM, "모델을 " + m + " 로 바꿉니다. 대화는 이어집니다.");
            prepare(); // 서버를 그 모델로 다시 띄운다
        } else {
            SllmSettings.saveModel(m);
            if (agent != null) {
                agent.setModel(m);
                transcript.block(Transcript.Kind.SYSTEM, "모델을 " + m + " 로 바꿉니다. 대화는 이어집니다.");
                showReady(analysis.inventory());
            }
        }
    }

    // ------------------------------------------------------------ 질문

    private void ask(String text) {
        String q = text == null ? "" : text.trim();
        ChatAgent a = agent;
        if (q.isEmpty() || state != State.READY || a == null) {
            return;
        }
        input.setText("");
        transcript.user(q);
        inReasoning = false;
        gotAnswer = false;
        answerText.setLength(0);
        turnTools.clear();
        final DataSourceItem askedDs = (DataSourceItem) dataSources.getSelectedItem();
        final BrowsingAnalysis data = analysis;
        final int shownBefore = data == null ? 0 : data.shownCount();
        setState(State.GENERATING);
        status(AMBER, "답변 만드는 중…", null, null);
        final boolean useThinking = thinking.isSelected();
        final int my = epoch;
        final long started = System.currentTimeMillis();

        ChatAgent.Listener ui = new ChatAgent.Listener() {
            @Override
            public void onReasoning(String t) {
                SwingUtilities.invokeLater(() -> {
                    status(AMBER, "생각 중…", null, null);
                    if (useThinking) {
                        transcript.endAnswer();
                        if (!inReasoning) {
                            transcript.block(Transcript.Kind.REASONING, "");
                            inReasoning = true;
                        }
                        transcript.append(Transcript.Kind.REASONING, t);
                    }
                });
            }

            @Override
            public void onToken(String t) {
                SwingUtilities.invokeLater(() -> {
                    inReasoning = false;
                    if (!t.trim().isEmpty()) {
                        gotAnswer = true;
                    }
                    answerText.append(t);
                    transcript.answerToken(t);
                });
            }

            @Override
            public void onTool(String name, Object args) {
                SwingUtilities.invokeLater(() -> {
                    transcript.endAnswer();
                    inReasoning = false;
                    status(AMBER, "기록 조회 중…", null, null);
                    String line = "🔎 " + describeTool(name, args, data);
                    turnTools.add(new String[]{line, "", name, MiniJson.stringify(args)});
                    transcript.block(Transcript.Kind.TOOL, line);
                });
            }

            @Override
            public void onToolResult(String name, String summary) {
                SwingUtilities.invokeLater(() -> {
                    if (!turnTools.isEmpty()) {
                        turnTools.get(turnTools.size() - 1)[1] = summary;
                    }
                    transcript.append(Transcript.Kind.TOOL, "  → " + summary + "\n");
                });
            }

            @Override
            public void onNotice(String text) {
                SwingUtilities.invokeLater(() -> transcript.block(Transcript.Kind.SYSTEM, text));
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
                if (my != epoch || agent != a) {
                    return; // 그 사이 다시 준비함
                }
                try {
                    if (get() == ChatAgent.Outcome.CANCELLED) {
                        transcript.block(Transcript.Kind.SYSTEM, "(중지했습니다)");
                    } else if (!gotAnswer) {
                        transcript.block(Transcript.Kind.SYSTEM, "(모델이 빈 답을 냈습니다. 질문을 바꾸거나 다른 모델로 물어보세요)");
                    } else if (data != null) {
                        List<Evidence.Item> ev = data.evidence(answerText.toString());
                        saveTurn(askedDs, new ConversationStore.Turn(q, answerText.toString(), new ArrayList<>(turnTools),
                                ev, a.model(), started, System.currentTimeMillis()));
                        if (!ev.isEmpty()) {
                            transcript.evidence(ev);
                        } else if (data.shownCount() == shownBefore) {
                            transcript.block(Transcript.Kind.REASONING, "근거 아티팩트 없음 — 기록을 조회하지 않고 미리 계산한 "
                                    + "집계(전체 통계)로 답했습니다. 개별 기록을 보려면 사이트 · 날짜 · 검색어를 넣어 물어보세요.");
                        } else {
                            transcript.block(Transcript.Kind.REASONING, "근거 아티팩트 없음 — 답에 조회한 기록의 시각이나 "
                                    + "값(검색어 · 파일 이름 · 프로그램 이름 등)이 나오지 않았습니다.");
                        }
                    }
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: chat failed", t);
                    transcript.block(Transcript.Kind.ERROR, "오류: " + t.getMessage());
                    if (t instanceof ConnectException) {
                        setState(State.PROBLEM);
                        status(RED, "LLM 서버와 연결이 끊겼습니다.", "다시 연결", AgentTopComponent.this::prepare);
                        return;
                    }
                }
                showReady(String.format("마지막 답변 %.1f초", (System.currentTimeMillis() - started) / 1000.0));
                runPendingReload();
            }
        }.execute();
    }

    // ------------------------------------------------------------ 대화 기록(케이스 폴더의 conversations.db)

    /**
     * Autopsy 가 쓰는 SQLite 드라이버. core 모듈이 org.sqlite 를 공개하지 않아 import 할 수 없으므로,
     * 그 jar 를 가진 클래스 로더(데이터 모델과 같은 로더)에서 받아 java.sql 로만 쓴다.
     */
    private static java.sql.Driver sqliteDriver() throws java.sql.SQLException {
        ClassLoader[] loaders = {AgentTopComponent.class.getClassLoader(), SleuthkitCase.class.getClassLoader(),
            Lookup.getDefault().lookup(ClassLoader.class)};
        for (ClassLoader cl : loaders) {
            if (cl == null) {
                continue;
            }
            try {
                return (java.sql.Driver) Class.forName("org.sqlite.JDBC", true, cl).getDeclaredConstructor().newInstance();
            } catch (ReflectiveOperationException | LinkageError | ClassCastException ex) {
                // 다음 로더
            }
        }
        throw new java.sql.SQLException("Autopsy 의 SQLite 드라이버(org.sqlite.JDBC)를 찾지 못했습니다");
    }

    /** 이 케이스의 대화 DB. 열지 못하면 한 번 알리고 null. */
    private ConversationStore store() {
        try {
            File f = new File(Case.getCurrentCaseThrows().getModuleDirectory(),
                    "sLLM" + File.separator + "conversations.db");
            if (store != null && store.file.equals(f)) {
                return store;
            }
            if (store != null) {
                store.close();
            }
            store = ConversationStore.open(f, sqliteDriver());
            return store;
        } catch (Exception ex) {
            LOG.log(Level.WARNING, "sLLM: conversation db", ex);
            if (!storeWarned) {
                storeWarned = true;
                transcript.block(Transcript.Kind.ERROR, "대화 기록을 저장할 수 없습니다(대화는 그대로 됩니다): " + ex.getMessage());
            }
            return null;
        }
    }

    private int savedCount(long dsKey) {
        ConversationStore s = store();
        try {
            return s == null ? 0 : s.list(dsKey).size();
        } catch (java.sql.SQLException ex) {
            LOG.log(Level.WARNING, "sLLM: conversation list", ex);
            return 0;
        }
    }

    /** 답을 받은 질문 하나를 지금 대화에 저장한다(대화가 없으면 만든다). */
    private void saveTurn(DataSourceItem ds, ConversationStore.Turn turn) {
        ConversationStore s = store();
        if (s == null) {
            return;
        }
        long key = ds == null ? -1 : ds.key;
        try {
            if (conversationId == 0 || conversationDs != key) {
                conversationId = s.create(key, ds == null ? "전체" : ds.label, turn.started);
                conversationDs = key;
            }
            s.add(conversationId, turn);
        } catch (java.sql.SQLException ex) {
            LOG.log(Level.WARNING, "sLLM: save turn", ex);
            transcript.block(Transcript.Kind.ERROR, "대화 기록을 저장하지 못했습니다: " + ex.getMessage());
        }
    }

    private static String when(long epochMs) {
        return java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")
                .format(java.time.Instant.ofEpochMilli(epochMs).atZone(java.time.ZoneId.systemDefault()));
    }

    /** 이 데이터 소스의 지난 대화 목록 창. 열기 · 삭제. */
    private void showHistory() {
        ConversationStore s = store();
        DataSourceItem ds = (DataSourceItem) dataSources.getSelectedItem();
        if (s == null || state != State.READY) {
            return;
        }
        List<ConversationStore.Summary> list;
        try {
            list = s.list(ds == null ? -1L : ds.key);
        } catch (java.sql.SQLException ex) {
            transcript.block(Transcript.Kind.ERROR, "대화 기록을 읽지 못했습니다: " + ex.getMessage());
            return;
        }
        if (list.isEmpty()) {
            JOptionPane.showMessageDialog(this, "이 데이터 소스(" + (ds == null ? "전체" : ds.label) + ")에 저장된 대화가 없습니다.\n"
                    + "질문에 답을 받으면 케이스 폴더에 저장됩니다:\n" + s.file, "지난 대화", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        JList<ConversationStore.Summary> view = new JList<>(list.toArray(new ConversationStore.Summary[0]));
        view.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        view.setSelectedIndex(0);
        view.setCellRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean sel, boolean focus) {
                ConversationStore.Summary c = (ConversationStore.Summary) v;
                String text = "<html><b>" + escape(c.title) + "</b><br><small>" + when(c.updated) + " · 질문 " + c.turns
                        + "개" + (c.id == conversationId ? " · 지금 대화" : "") + "</small></html>";
                return super.getListCellRendererComponent(l, text, i, sel, focus);
            }
        });
        JDialog d = new JDialog(SwingUtilities.getWindowAncestor(this), "지난 대화 — " + (ds == null ? "전체" : ds.label),
                java.awt.Dialog.ModalityType.APPLICATION_MODAL);
        JButton open = new JButton("열어서 이어 가기");
        JButton delete = new JButton("삭제");
        JButton close = new JButton("닫기");
        Runnable openSel = () -> {
            ConversationStore.Summary c = view.getSelectedValue();
            if (c != null) {
                d.dispose();
                openConversation(s, c);
            }
        };
        open.addActionListener(e -> openSel.run());
        view.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mouseClicked(java.awt.event.MouseEvent e) {
                if (e.getClickCount() == 2) {
                    openSel.run();
                }
            }
        });
        delete.addActionListener(e -> {
            ConversationStore.Summary c = view.getSelectedValue();
            if (c == null || JOptionPane.showConfirmDialog(d, "'" + c.title + "' 대화(질문 " + c.turns + "개)를 지웁니다. "
                    + "되돌릴 수 없습니다.", "대화 삭제", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE)
                    != JOptionPane.OK_OPTION) {
                return;
            }
            try {
                s.delete(c.id);
                if (c.id == conversationId) {
                    conversationId = 0;
                }
            } catch (java.sql.SQLException ex) {
                JOptionPane.showMessageDialog(d, "지우지 못했습니다: " + ex.getMessage());
            }
            try {
                List<ConversationStore.Summary> rest = s.list(ds == null ? -1L : ds.key);
                view.setListData(rest.toArray(new ConversationStore.Summary[0]));
                view.setSelectedIndex(0);
                open.setEnabled(!rest.isEmpty());
                delete.setEnabled(!rest.isEmpty());
            } catch (java.sql.SQLException ex) {
                d.dispose();
            }
        });
        close.addActionListener(e -> d.dispose());
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 6));
        buttons.add(delete);
        buttons.add(open);
        buttons.add(close);
        JPanel body = new JPanel(new BorderLayout(0, 6));
        body.setBorder(BorderFactory.createEmptyBorder(8, 8, 0, 8));
        JLabel where = new JLabel("<html><small>저장 위치: 케이스 폴더\\ModuleOutput\\sLLM\\" + s.file.getName()
                + "</small></html>");
        where.setToolTipText(s.file.getPath());
        body.add(where, BorderLayout.NORTH);
        body.add(new JScrollPane(view), BorderLayout.CENTER);
        body.add(buttons, BorderLayout.SOUTH);
        d.setContentPane(body);
        d.getRootPane().setDefaultButton(open);
        d.setSize(560, 420);
        d.setLocationRelativeTo(this);
        d.setVisible(true);
    }

    /** 지난 대화를 화면에 다시 그리고, 모델 기록을 되살려 이어 간다. */
    private void openConversation(ConversationStore s, ConversationStore.Summary c) {
        List<ConversationStore.Turn> turns;
        try {
            turns = s.turns(c.id);
        } catch (java.sql.SQLException ex) {
            transcript.block(Transcript.Kind.ERROR, "대화를 읽지 못했습니다: " + ex.getMessage());
            return;
        }
        transcript.block(Transcript.Kind.SYSTEM, "── 지난 대화: " + c.title + " (" + when(c.created) + " ~ " + when(c.updated)
                + ", 질문 " + turns.size() + "개) ──");
        List<String[]> qa = new ArrayList<>();
        for (ConversationStore.Turn t : turns) {
            transcript.user(t.question);
            for (String[] tool : t.tools) {
                transcript.block(Transcript.Kind.TOOL, tool[0]);
                if (!tool[1].isEmpty()) {
                    transcript.append(Transcript.Kind.TOOL, "  → " + tool[1] + "\n");
                }
            }
            transcript.answerToken(t.answer);
            transcript.endAnswer();
            if (!t.evidence.isEmpty()) {
                transcript.evidence(t.evidence);
            }
            qa.add(new String[]{t.question, t.answer});
        }
        List<List<String[]>> calls = new ArrayList<>();
        for (ConversationStore.Turn t : turns) {
            List<String[]> past = new ArrayList<>();
            for (String[] tool : t.tools) {
                if (tool.length > 3 && !tool[2].isEmpty()) {
                    past.add(new String[]{tool[2], tool[3], tool[1]});
                }
            }
            calls.add(past);
        }
        if (agent != null) {
            agent.restore(qa, calls);
        }
        if (analysis != null) {
            analysis.resetEvidence();
        }
        conversationId = c.id;
        conversationDs = c.dataSource;
        transcript.block(Transcript.Kind.SYSTEM, "── 여기서부터 이어서 물어보면 이 대화에 저장됩니다 ──");
    }

    private static String escape(String s) {
        return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /** 근거 아티팩트를 Autopsy 트리에서 연다(결과 목록에서 그 행이 선택된다). 음수 ID 는 OS 계정. */
    private void openArtifact(long artifactId) {
        if (artifactId < 0) {
            openOsAccount(-artifactId);
            return;
        }
        new SwingWorker<BlackboardArtifact, Void>() {
            @Override
            protected BlackboardArtifact doInBackground() throws Exception {
                return Case.getCurrentCaseThrows().getSleuthkitCase().getArtifactByArtifactId(artifactId);
            }

            @Override
            protected void done() {
                try {
                    BlackboardArtifact art = get();
                    if (art == null) {
                        transcript.block(Transcript.Kind.ERROR, "그 아티팩트를 케이스에서 찾지 못했습니다(ID " + artifactId + ").");
                        return;
                    }
                    DirectoryTreeTopComponent tree = DirectoryTreeTopComponent.findInstance();
                    tree.viewArtifact(art);
                    tree.requestActive();
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: open artifact failed", t);
                    transcript.block(Transcript.Kind.ERROR, "Autopsy 에서 열지 못했습니다: " + t.getMessage());
                }
            }
        }.execute();
    }

    /** 근거의 OS 계정을 Autopsy 트리의 OS Accounts 에서 연다. */
    private void openOsAccount(long objectId) {
        new SwingWorker<OsAccount, Void>() {
            @Override
            protected OsAccount doInBackground() throws Exception {
                return Case.getCurrentCaseThrows().getSleuthkitCase().getOsAccountManager()
                        .getOsAccountByObjectId(objectId);
            }

            @Override
            protected void done() {
                try {
                    OsAccount acc = get();
                    if (acc == null) {
                        transcript.block(Transcript.Kind.ERROR, "그 OS 계정을 케이스에서 찾지 못했습니다(ID " + objectId + ").");
                        return;
                    }
                    DirectoryTreeTopComponent tree = DirectoryTreeTopComponent.findInstance();
                    tree.viewOsAccount(acc);
                    tree.requestActive();
                } catch (Exception ex) {
                    Throwable t = ex.getCause() == null ? ex : ex.getCause();
                    LOG.log(Level.WARNING, "sLLM: open OS account failed", t);
                    transcript.block(Transcript.Kind.ERROR, "Autopsy 에서 열지 못했습니다: " + t.getMessage());
                }
            }
        }.execute();
    }

    /** 도구 호출을 사람이 읽는 문장으로. 종류는 Autopsy 트리에 보이는 이름으로 바꾼다. */
    @SuppressWarnings("unchecked")
    private static String describeTool(String name, Object args, BrowsingAnalysis data) {
        Map<String, Object> m = args instanceof Map ? (Map<String, Object>) args : new HashMap<>();
        switch (name) {
            case "search_records": {
                StringBuilder b = new StringBuilder("기록 검색");
                appendKind(b, m, "artifact", data);
                appendArg(b, m, "keyword", "키워드");
                appendArg(b, m, "host", "사이트");
                if (m.get("time_from") != null || m.get("time_to") != null) {
                    b.append(" · 기간 ").append(m.getOrDefault("time_from", "처음")).append(" ~ ")
                            .append(m.getOrDefault("time_to", "끝"));
                }
                return b.toString();
            }
            case "host_activity":
                return "사이트 기록 모으기 · " + m.getOrDefault("host", "");
            case "top_visited": {
                Object u = m.get("unit");
                StringBuilder b = new StringBuilder("방문 순위 · ").append(
                        "domain".equals(u) ? "도메인 단위" : "page".equals(u) ? "사이트·페이지(URL) 단위" : "도메인 + 사이트·페이지(URL)");
                appendArg(b, m, "host", "사이트");
                if (m.get("time_from") != null || m.get("time_to") != null) {
                    b.append(" · 기간 ").append(m.getOrDefault("time_from", "처음")).append(" ~ ")
                            .append(m.getOrDefault("time_to", "끝"));
                }
                return b.append(" · 상위 ").append(m.getOrDefault("limit", 10)).toString();
            }
            case "search_terms": {
                StringBuilder b = new StringBuilder("검색어 모아 보기");
                appendArg(b, m, "keyword", "키워드");
                if (m.get("time_from") != null || m.get("time_to") != null) {
                    b.append(" · 기간 ").append(m.getOrDefault("time_from", "처음")).append(" ~ ")
                            .append(m.getOrDefault("time_to", "끝"));
                }
                return b.toString();
            }
            case "get_findings":
                return "안티포렌식 룰 탐지 결과 확인";
            case "semantic_search": {
                StringBuilder b = new StringBuilder("RAG 검색 · ").append(m.getOrDefault("query", ""));
                appendKind(b, m, "artifact", data);
                return b.toString();
            }
            case "search_artifacts": {
                StringBuilder b = new StringBuilder("아티팩트 검색");
                appendKind(b, m, "type", data);
                appendArg(b, m, "keyword", "키워드");
                if (m.get("time_from") != null || m.get("time_to") != null) {
                    b.append(" · 기간 ").append(m.getOrDefault("time_from", "처음")).append(" ~ ")
                            .append(m.getOrDefault("time_to", "끝"));
                }
                return b.toString();
            }
            case "timeline":
                return "타임라인 · " + m.getOrDefault("time_from", "") + " ~ " + m.getOrDefault("time_to", "");
            default:
                return name + " " + m;
        }
    }

    /** 종류 인자(history · prog_run 등)를 Autopsy 이름(Web History · Run Programs 등)으로 붙인다. */
    private static void appendKind(StringBuilder b, Map<String, Object> m, String key, BrowsingAnalysis data) {
        Object v = m.get(key);
        String s = v == null ? "" : String.valueOf(v).trim();
        if (s.isEmpty() || "any".equalsIgnoreCase(s)) {
            return;
        }
        b.append(" · 종류 ").append(data == null ? s : data.artifactLabel(s));
    }

    private static void appendArg(StringBuilder b, Map<String, Object> m, String key, String label) {
        Object v = m.get(key);
        if (v != null && !String.valueOf(v).isEmpty() && !"any".equals(v)) {
            b.append(" · ").append(label).append(' ').append(v);
        }
    }
}
