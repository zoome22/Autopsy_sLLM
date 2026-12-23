package org.sllm.autopsy;

import java.nio.charset.Charset;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 브라우저 밖 아티팩트 한 행(프로그램 실행 · USB · 설치 프로그램 · 최근 문서 · 메일 · 메시지 · 키워드 적중 등).
 * 종류마다 속성이 달라서 "속성 이름 → 값" 으로 그대로 들고 다닌다. 이 클래스는 Autopsy API 를 쓰지 않는다.
 */
final class CaseRecord {

    final String type;    // TSK_PROG_RUN 같은 Autopsy 종류 이름
    final String label;   // Autopsy 가 보여 주는 이름(예: Run Programs)
    final long time;      // epoch 초, 없으면 0
    final String timeName; // time 을 가져온 속성 이름
    /** 시각이 아닌 속성(이름 → 값). 순서는 Autopsy 가 준 대로. */
    final Map<String, String> fields;
    /** time 말고 다른 시각 속성(이름 → epoch 초). 보여 줄 때 시간대에 맞춰 쓴다. */
    final Map<String, Long> times;
    final String source;  // 아티팩트가 달린 파일의 경로
    final String user;
    /** 블랙보드 아티팩트 ID. 음수면 OS 계정(-객체 ID, 아티팩트가 아님), 0 이면 열 대상 없음. */
    final long artifactId;
    private final String hay;

    CaseRecord(String type, String label, long time, String timeName, Map<String, String> fields,
            Map<String, Long> times, String source, long artifactId) {
        this.type = nz(type);
        this.label = nz(label).isEmpty() ? this.type : nz(label);
        this.time = time;
        this.timeName = nz(timeName);
        this.fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
        this.times = Collections.unmodifiableMap(new LinkedHashMap<>(times));
        this.source = nz(source);
        this.user = WebRecord.userFromPath(this.source);
        this.artifactId = artifactId;
        StringBuilder b = new StringBuilder(this.type).append('\n').append(this.label).append('\n');
        this.fields.values().forEach(v -> b.append(v).append('\n'));
        this.hay = b.append(this.source).toString().toLowerCase(Locale.ROOT);
    }

    private static String nz(String s) {
        return s == null ? "" : s.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').trim();
    }

    /** 속성 값 · 종류 · 원본 경로 어디든 keyword(소문자)가 들어 있으면 true. */
    boolean contains(String lowerKeyword) {
        return lowerKeyword.isEmpty() || hay.contains(lowerKeyword);
    }

    /** "TSK_PROG_RUN" → "prog_run". 도구 인자로 짧게 쓰는 이름. */
    String shortType() {
        return shortType(type);
    }

    static String shortType(String type) {
        String t = type.toLowerCase(Locale.ROOT);
        return t.startsWith("tsk_") ? t.substring(4) : t;
    }

    /** 원본 경로의 파일 이름(없으면 ""). */
    String sourceName() {
        String p = source.replace('\\', '/');
        return p.substring(p.lastIndexOf('/') + 1);
    }

    private static Charset ansi;

    /**
     * Autopsy 의 바로 가기(.lnk) 파서 등은 ANSI(CP949) 바이트를 부호 있는 byte → char 로 옮겨
     * '장'(C0 E5) 을 U+FFC0 U+FFE5 로 저장한다. 그런 글자(U+FF80~U+FFFF)와 ASCII 로만 된 값이면 하위 바이트를
     * CP949 로 다시 읽는다. 다른 값이나 CP949 로 읽히지 않는 값은 그대로 둔다.
     */
    static String repairAnsi(String s) {
        if (s == null || s.isEmpty()) {
            return s;
        }
        boolean broken = false;
        byte[] b = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 0xFF80) {
                broken = true;
            } else if (c >= 0x80) {
                return s;
            }
            b[i] = (byte) c;
        }
        if (!broken) {
            return s;
        }
        try {
            if (ansi == null) {
                ansi = Charset.forName(Charset.isSupported("x-windows-949") ? "x-windows-949" : "EUC-KR");
            }
            return ansi.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException | RuntimeException ex) {
            return s;
        }
    }
}
