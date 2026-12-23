package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.sleuthkit.autopsy.casemodule.Case;
import org.sleuthkit.datamodel.BlackboardArtifact;
import org.sleuthkit.datamodel.BlackboardAttribute;
import org.sleuthkit.datamodel.BlackboardAttribute.TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE;
import org.sleuthkit.datamodel.Content;
import org.sleuthkit.datamodel.OsAccount;
import org.sleuthkit.datamodel.SleuthkitCase;
import org.sleuthkit.datamodel.TskCoreException;

/**
 * 웹 아티팩트(BlackboardLoader 가 읽는 6종)를 뺀 나머지 블랙보드 아티팩트를 CaseRecord 로 읽는다.
 * 종류를 미리 정해 두지 않고 케이스에 실제로 있는 종류를 모두 읽으므로, 다른 인제스트 모듈이 만든 종류도 들어온다.
 */
final class ArtifactLoader {

    /** BlackboardLoader 가 따로 읽는 종류와, 뜻이 없거나 너무 큰 종류. */
    private static final Set<String> SKIP = Set.of(
            "TSK_WEB_HISTORY", "TSK_WEB_SEARCH_QUERY", "TSK_WEB_DOWNLOAD", "TSK_WEB_BOOKMARK",
            "TSK_WEB_COOKIE", "TSK_WEB_CACHE",
            "TSK_GEN_INFO", "TSK_TL_EVENT", "TSK_ASSOCIATED_OBJECT", "TSK_TOOL_OUTPUT");
    /** 대표 시각으로 쓸 속성(앞의 것 우선). 없으면 처음 나온 시각 속성. */
    private static final String[] TIME_ORDER = {
        "TSK_DATETIME_ACCESSED", "TSK_DATETIME_START", "TSK_DATETIME", "TSK_DATETIME_SENT", "TSK_DATETIME_RCVD",
        "TSK_DATETIME_CREATED", "TSK_DATETIME_MODIFIED", "TSK_DATETIME_END"};
    private static final int MAX_VALUE = 300; // 메일 본문 같은 긴 값은 앞부분만
    /** 속성을 한 번에 읽을 아티팩트 수. 아티팩트마다 DB 를 부르면 100만 건에 100만 번이라 묶어서 읽는다. */
    private static final int BATCH = 2000;

    /** 종류 하나를 다 읽지 못하고 추렸을 때: 읽은 행 / 케이스에 있는 행. */
    static final class Cut {
        final String label;
        final int read;
        final long total;

        Cut(String label, int read, long total) {
            this.label = label;
            this.read = read;
            this.total = total;
        }
    }

    interface ArtifactFn {
        void accept(BlackboardArtifact a) throws TskCoreException;
    }

    /**
     * max 개를 넘으면 고르게 추린다(앞에서부터 자르면 아티팩트 ID 순, 즉 인제스트가 넣은 순서로 뒤쪽이 통째로 빠진다).
     * 돌려준 목록은 고칠 수 있는 새 목록이라 다 쓴 칸을 비워 메모리를 돌려줄 수 있다.
     */
    static List<BlackboardArtifact> pick(List<BlackboardArtifact> all, int max) {
        int n = all.size();
        if (n <= max) {
            return new ArrayList<>(all);
        }
        List<BlackboardArtifact> out = new ArrayList<>(max);
        for (int i = 0; i < max; i++) {
            out.add(all.get((int) ((long) i * n / max)));
        }
        return out;
    }

    /** BATCH 개씩 속성을 한꺼번에 읽고 fn 에 넘긴다. 넘긴 칸은 비워 속성이 메모리에 쌓이지 않게 한다. */
    static void eachWithAttributes(SleuthkitCase skCase, List<BlackboardArtifact> arts, String label,
            Consumer<String> progress, ArtifactFn fn) throws TskCoreException {
        int n = arts.size();
        for (int from = 0; from < n; from += BATCH) {
            int to = Math.min(n, from + BATCH);
            List<BlackboardArtifact> batch = arts.subList(from, to);
            skCase.getBlackboard().loadBlackboardAttributes(batch);
            for (int i = from; i < to; i++) {
                fn.accept(arts.get(i));
                arts.set(i, null);
            }
            if (n > BATCH) {
                progress.accept(label + " 읽는 중… " + to + " / " + n + "건");
            }
        }
    }

    private final SleuthkitCase skCase;
    private final Long dataSourceId; // null = 전체
    private final Map<Long, String> sourcePathCache = new HashMap<>();
    /** 다 읽지 못한 종류. */
    final List<Cut> cuts = new ArrayList<>();

    ArtifactLoader(Case c, Long dataSourceId) {
        this.skCase = c.getSleuthkitCase();
        this.dataSourceId = dataSourceId;
    }

    List<CaseRecord> load(Consumer<String> progress, int maxPerType) throws TskCoreException {
        List<CaseRecord> out = new ArrayList<>();
        List<BlackboardArtifact.Type> types = dataSourceId == null
                ? skCase.getArtifactTypesInUse()
                : skCase.getBlackboard().getArtifactTypesInUse(dataSourceId);
        for (BlackboardArtifact.Type t : types) {
            if (SKIP.contains(t.getTypeName())) {
                continue;
            }
            progress.accept(t.getDisplayName() + " 읽는 중…");
            List<BlackboardArtifact> all = dataSourceId == null
                    ? skCase.getBlackboardArtifacts(t.getTypeID())
                    : skCase.getBlackboard().getArtifacts(t.getTypeID(), dataSourceId);
            long total = all.size();
            List<BlackboardArtifact> arts = pick(all, maxPerType);
            all = null; // 추린 목록만 남긴다
            if (arts.size() < total) {
                cuts.add(new Cut(t.getDisplayName(), arts.size(), total));
            }
            eachWithAttributes(skCase, arts, t.getDisplayName(), progress, a -> out.add(map(t, a)));
        }
        return out;
    }

    /** OS 계정 종류 이름. 4.23 에서 OS 계정은 블랙보드 아티팩트가 아니라 따로 읽는다. */
    static final String OS_ACCOUNT_TYPE = "TSK_OS_ACCOUNT";
    static final String OS_ACCOUNT_LABEL = "OS Accounts";

    /**
     * OS 계정(사용자 · 서비스 계정)을 CaseRecord 로. 아티팩트가 아니라 artifactId 에 -객체 ID 를 넣는다
     * (근거를 누르면 OS 계정으로 연다).
     * 대표 시각은 마지막 로그인, 없으면 생성 시각.
     */
    List<CaseRecord> loadOsAccounts() throws TskCoreException {
        List<CaseRecord> out = new ArrayList<>();
        List<OsAccount> accounts = dataSourceId == null
                ? skCase.getOsAccountManager().getOsAccounts()
                : skCase.getOsAccountManager().getOsAccountsByDataSourceObjId(dataSourceId);
        for (OsAccount acc : accounts) {
            Map<String, String> fields = new LinkedHashMap<>();
            Map<String, Long> times = new LinkedHashMap<>();
            acc.getLoginName().ifPresent(v -> fields.put("Login Name", v));
            acc.getFullName().filter(v -> !v.trim().isEmpty()).ifPresent(v -> fields.put("Full Name", v));
            acc.getAddr().ifPresent(v -> fields.put("Address", v));
            acc.getOsAccountType().ifPresent(v -> fields.put("Type", v.getName()));
            acc.getOsAccountStatus().ifPresent(v -> fields.put("Status", v.getName()));
            long lastLogin = 0;
            try {
                for (OsAccount.OsAccountAttribute x : acc.getExtendedOsAccountAttributes()) {
                    BlackboardAttribute.Type at = x.getAttributeType();
                    String name = at.getDisplayName();
                    if (at.getValueType() == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME) {
                        long v = x.getValueLong();
                        if (v > 0) {
                            if ("TSK_DATETIME_ACCESSED".equals(at.getTypeName()) && lastLogin == 0) {
                                lastLogin = v;
                            }
                            put(times, name, v);
                        }
                        continue;
                    }
                    if (at.getValueType() == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.BYTE) {
                        continue;
                    }
                    String v = x.getDisplayString();
                    if (v != null && !v.trim().isEmpty()) {
                        put(fields, name, CaseRecord.repairAnsi(v).replaceAll("\\s+", " ").trim());
                    }
                }
            } catch (TskCoreException ex) {
                // 확장 속성을 못 읽어도 기본 값은 남긴다
            }
            long created = acc.getCreationTime().orElse(0L);
            long time = 0;
            String timeName = "";
            if (lastLogin > 0) {
                time = lastLogin;
                for (Map.Entry<String, Long> e : times.entrySet()) {
                    if (e.getValue() == lastLogin) {
                        timeName = e.getKey();
                        break;
                    }
                }
                times.remove(timeName);
                if (created > 0) {
                    put(times, "Date Created", created);
                }
            } else if (created > 0) {
                time = created;
                timeName = "Date Created";
            }
            out.add(new CaseRecord(OS_ACCOUNT_TYPE, OS_ACCOUNT_LABEL, time, timeName, fields, times, "", -acc.getId()));
        }
        return out;
    }

    private CaseRecord map(BlackboardArtifact.Type t, BlackboardArtifact a) throws TskCoreException {
        Map<String, String> fields = new LinkedHashMap<>();
        Map<String, Long> times = new LinkedHashMap<>();
        Map<String, Long> timeByType = new HashMap<>();
        String firstTimeName = "";
        for (BlackboardAttribute x : a.getAttributes()) {
            BlackboardAttribute.Type at = x.getAttributeType();
            String name = at.getDisplayName();
            if (at.getValueType() == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.DATETIME) {
                long v = x.getValueLong();
                if (v > 0) {
                    timeByType.putIfAbsent(at.getTypeName(), v);
                    put(times, name, v);
                    if (firstTimeName.isEmpty()) {
                        firstTimeName = name;
                    }
                }
                continue;
            }
            if (at.getValueType() == TSK_BLACKBOARD_ATTRIBUTE_VALUE_TYPE.BYTE) {
                continue;
            }
            String v = x.getDisplayString();
            if (v == null || v.trim().isEmpty()) {
                continue;
            }
            v = CaseRecord.repairAnsi(v).replaceAll("\\s+", " ").trim();
            put(fields, name, v.length() <= MAX_VALUE ? v : v.substring(0, MAX_VALUE) + "…");
        }
        long time = 0;
        String timeName = "";
        for (String k : TIME_ORDER) {
            Long v = timeByType.get(k);
            if (v != null) {
                time = v;
                break;
            }
        }
        if (time == 0 && !times.isEmpty()) {
            timeName = firstTimeName;
            time = times.get(firstTimeName);
        }
        // 대표 시각은 times 에서 빼서 한 번만 보이게 한다
        if (time > 0) {
            for (Map.Entry<String, Long> e : times.entrySet()) {
                if (e.getValue() == time) {
                    timeName = e.getKey();
                    break;
                }
            }
            times.remove(timeName);
        }
        return new CaseRecord(t.getTypeName(), t.getDisplayName(), time, timeName, fields, times,
                sourcePath(a), a.getArtifactID());
    }

    /** 같은 이름이 또 나오면(예: 실행 시각 여러 개) "이름 (2)" 로. */
    private static <V> void put(Map<String, V> m, String name, V v) {
        String k = name;
        for (int i = 2; m.containsKey(k); i++) {
            k = name + " (" + i + ")";
        }
        m.put(k, v);
    }

    private String sourcePath(BlackboardArtifact a) {
        return sourcePathCache.computeIfAbsent(a.getObjectID(), id -> {
            try {
                Content parent = a.getParent();
                return parent == null ? "" : parent.getUniquePath();
            } catch (TskCoreException ex) {
                return "";
            }
        });
    }
}
