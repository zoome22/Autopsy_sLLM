package org.sllm.autopsy;

import java.io.File;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * 대화 기록 DB(SQLite). 케이스 폴더의 ModuleOutput/sLLM/conversations.db 에 RAG 캐시와 나란히 둔다.
 * 케이스 DB(autopsy.db)에는 쓰지 않는다. Autopsy 가 쓰는 sqlite-jdbc 드라이버를 받아 java.sql 로만 다룬다.
 * <p>
 * 질문 하나가 turns 의 한 행이다: 질문 · 답 · 부른 도구(화면에 보인 줄) · 근거 아티팩트 ID · 모델 · 시각.
 * 대화를 다시 열면 질문과 답으로 모델 기록을 되살리고, 도구 줄과 근거는 화면에만 다시 그린다.
 */
final class ConversationStore implements AutoCloseable {

    /** 저장된 대화 하나의 목록 줄. */
    static final class Summary {
        final long id;
        final long dataSource;
        final String dataSourceName;
        final String title;
        final long created;
        final long updated;
        final int turns;

        Summary(long id, long dataSource, String dataSourceName, String title, long created, long updated, int turns) {
            this.id = id;
            this.dataSource = dataSource;
            this.dataSourceName = dataSourceName;
            this.title = title;
            this.created = created;
            this.updated = updated;
            this.turns = turns;
        }
    }

    /** 질문 하나. tools 는 {화면 줄, 결과 요약, 도구 이름, 인자 JSON}(뒤 둘은 다시 조회할 때 쓴다). */
    static final class Turn {
        final String question;
        final String answer;
        final List<String[]> tools;
        final List<Evidence.Item> evidence;
        final String model;
        final long started;
        final long finished;

        Turn(String question, String answer, List<String[]> tools, List<Evidence.Item> evidence, String model,
                long started, long finished) {
            this.question = question;
            this.answer = answer;
            this.tools = tools;
            this.evidence = evidence;
            this.model = model == null ? "" : model;
            this.started = started;
            this.finished = finished;
        }
    }

    private static final int SCHEMA = 1;
    private final Connection db;
    final File file;

    private ConversationStore(Connection db, File file) {
        this.db = db;
        this.file = file;
    }

    /** DB 를 열고(없으면 만들고) 표를 준비한다. */
    static ConversationStore open(File file, Driver driver) throws SQLException {
        File dir = file.getAbsoluteFile().getParentFile();
        if (dir != null && !dir.isDirectory() && !dir.mkdirs()) {
            throw new SQLException("폴더를 만들 수 없습니다: " + dir);
        }
        Connection c = driver.connect("jdbc:sqlite:" + file.getAbsolutePath(), new Properties());
        if (c == null) {
            throw new SQLException("SQLite 드라이버가 주소를 받지 않았습니다");
        }
        try (Statement s = c.createStatement()) {
            s.execute("PRAGMA foreign_keys = ON");
            s.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)");
            s.execute("CREATE TABLE IF NOT EXISTS conversations ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, data_source INTEGER NOT NULL, data_source_name TEXT, "
                    + "title TEXT, created INTEGER NOT NULL, updated INTEGER NOT NULL)");
            s.execute("CREATE TABLE IF NOT EXISTS turns ("
                    + "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    + "conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE, "
                    + "seq INTEGER NOT NULL, question TEXT NOT NULL, answer TEXT NOT NULL, "
                    + "tools TEXT, evidence TEXT, model TEXT, started INTEGER, finished INTEGER)");
            s.execute("CREATE INDEX IF NOT EXISTS turns_conv ON turns(conversation_id, seq)");
            s.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('schema', '" + SCHEMA + "')");
        } catch (SQLException ex) {
            c.close();
            throw ex;
        }
        return new ConversationStore(c, file);
    }

    /** 새 대화를 만들고 id 를 돌려준다. 제목은 첫 질문으로 정해진다. */
    synchronized long create(long dataSource, String dataSourceName, long now) throws SQLException {
        try (PreparedStatement p = db.prepareStatement(
                "INSERT INTO conversations(data_source, data_source_name, title, created, updated) VALUES (?, ?, '', ?, ?)",
                Statement.RETURN_GENERATED_KEYS)) {
            p.setLong(1, dataSource);
            p.setString(2, dataSourceName);
            p.setLong(3, now);
            p.setLong(4, now);
            p.executeUpdate();
            try (ResultSet k = p.getGeneratedKeys()) {
                if (k.next()) {
                    return k.getLong(1);
                }
            }
        }
        try (Statement s = db.createStatement(); ResultSet r = s.executeQuery("SELECT last_insert_rowid()")) {
            r.next();
            return r.getLong(1);
        }
    }

    /** 질문 하나를 대화 끝에 더한다. */
    synchronized void add(long conversation, Turn t) throws SQLException {
        int seq;
        try (PreparedStatement p = db.prepareStatement("SELECT COALESCE(MAX(seq), 0) + 1 FROM turns WHERE conversation_id = ?")) {
            p.setLong(1, conversation);
            try (ResultSet r = p.executeQuery()) {
                r.next();
                seq = r.getInt(1);
            }
        }
        try (PreparedStatement p = db.prepareStatement("INSERT INTO turns(conversation_id, seq, question, answer, tools, "
                + "evidence, model, started, finished) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            p.setLong(1, conversation);
            p.setInt(2, seq);
            p.setString(3, t.question);
            p.setString(4, t.answer);
            p.setString(5, toolsJson(t.tools));
            p.setString(6, evidenceJson(t.evidence));
            p.setString(7, t.model);
            p.setLong(8, t.started);
            p.setLong(9, t.finished);
            p.executeUpdate();
        }
        try (PreparedStatement p = db.prepareStatement("UPDATE conversations SET updated = ?, "
                + "title = CASE WHEN title = '' THEN ? ELSE title END WHERE id = ?")) {
            p.setLong(1, t.finished);
            p.setString(2, title(t.question));
            p.setLong(3, conversation);
            p.executeUpdate();
        }
    }

    /** 대화 목록(최근 것부터). dataSource 가 null 이면 모든 데이터 소스. 질문이 없는 대화는 뺀다. */
    synchronized List<Summary> list(Long dataSource) throws SQLException {
        String sql = "SELECT c.id, c.data_source, c.data_source_name, c.title, c.created, c.updated, COUNT(t.id) "
                + "FROM conversations c JOIN turns t ON t.conversation_id = c.id "
                + (dataSource == null ? "" : "WHERE c.data_source = ? ")
                + "GROUP BY c.id ORDER BY c.updated DESC, c.id DESC";
        List<Summary> out = new ArrayList<>();
        try (PreparedStatement p = db.prepareStatement(sql)) {
            if (dataSource != null) {
                p.setLong(1, dataSource);
            }
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    out.add(new Summary(r.getLong(1), r.getLong(2), r.getString(3), r.getString(4), r.getLong(5),
                            r.getLong(6), r.getInt(7)));
                }
            }
        }
        return out;
    }

    /** 대화의 질문들(순서대로). */
    synchronized List<Turn> turns(long conversation) throws SQLException {
        List<Turn> out = new ArrayList<>();
        try (PreparedStatement p = db.prepareStatement("SELECT question, answer, tools, evidence, model, started, finished "
                + "FROM turns WHERE conversation_id = ? ORDER BY seq")) {
            p.setLong(1, conversation);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    out.add(new Turn(r.getString(1), r.getString(2), parseTools(r.getString(3)),
                            parseEvidence(r.getString(4)), r.getString(5), r.getLong(6), r.getLong(7)));
                }
            }
        }
        return out;
    }

    synchronized void delete(long conversation) throws SQLException {
        try (PreparedStatement p = db.prepareStatement("DELETE FROM turns WHERE conversation_id = ?")) {
            p.setLong(1, conversation);
            p.executeUpdate();
        }
        try (PreparedStatement p = db.prepareStatement("DELETE FROM conversations WHERE id = ?")) {
            p.setLong(1, conversation);
            p.executeUpdate();
        }
    }

    @Override
    public synchronized void close() {
        try {
            db.close();
        } catch (SQLException ignored) {
            // 닫는 중 오류는 무시한다
        }
    }

    static String title(String question) {
        String q = question.replaceAll("\\s+", " ").trim();
        return q.length() <= 60 ? q : q.substring(0, 60) + "…";
    }

    private static String toolsJson(List<String[]> tools) {
        List<Object> l = new ArrayList<>();
        for (String[] t : tools) {
            l.add(MiniJson.obj("line", t[0], "result", at(t, 1), "name", at(t, 2), "args", at(t, 3)));
        }
        return MiniJson.stringify(l);
    }

    private static String at(String[] a, int i) {
        return a.length > i && a[i] != null ? a[i] : "";
    }

    private static String evidenceJson(List<Evidence.Item> items) {
        List<Object> l = new ArrayList<>();
        for (Evidence.Item e : items) {
            l.add(MiniJson.obj("artifactId", e.artifactId, "time", e.time, "label", e.label, "text", e.text));
        }
        return MiniJson.stringify(l);
    }

    @SuppressWarnings("unchecked")
    private static List<String[]> parseTools(String json) {
        List<String[]> out = new ArrayList<>();
        for (Object o : list(json)) {
            if (o instanceof Map) {
                Map<String, Object> m = (Map<String, Object>) o;
                out.add(new String[]{String.valueOf(m.get("line")), String.valueOf(m.getOrDefault("result", "")),
                    String.valueOf(m.getOrDefault("name", "")), String.valueOf(m.getOrDefault("args", ""))});
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Evidence.Item> parseEvidence(String json) {
        List<Evidence.Item> out = new ArrayList<>();
        for (Object o : list(json)) {
            if (o instanceof Map) {
                Map<String, Object> m = (Map<String, Object>) o;
                out.add(new Evidence.Item(num(m.get("artifactId")), num(m.get("time")),
                        String.valueOf(m.get("label")), String.valueOf(m.get("text"))));
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(String json) {
        if (json == null || json.isEmpty()) {
            return List.of();
        }
        try {
            Object v = MiniJson.parse(json);
            return v instanceof List ? (List<Object>) v : List.of();
        } catch (RuntimeException ex) {
            return List.of();
        }
    }

    private static long num(Object o) {
        return o instanceof Number ? ((Number) o).longValue() : 0;
    }
}
