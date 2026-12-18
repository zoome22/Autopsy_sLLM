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

    private final SleuthkitCase skCase;
    private final Long dataSourceId; // null = 전체
    private final Map<Long, String> sourcePathCache = new HashMap<>();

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
            List<BlackboardArtifact> arts = dataSourceId == null
                    ? skCase.getBlackboardArtifacts(t.getTypeID())
                    : skCase.getBlackboard().getArtifacts(t.getTypeID(), dataSourceId);
            int n = 0;
            for (BlackboardArtifact a : arts) {
                if (n >= maxPerType) {
                    break;
                }
                out.add(map(t, a));
                n++;
            }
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
