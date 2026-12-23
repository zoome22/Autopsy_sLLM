package org.sllm.autopsy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.LongFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 여러 아티팩트를 엮어 보는 탐지 룰. 한 종류만 봐서는 안 보이는 정황(USB 를 꽂고 그 드라이브의 파일을 열었다,
 * 받은 파일을 실행했다, 정리 도구를 돌린 뒤 웹 기록이 비었다)을 코드가 결정론적으로 찾는다. Autopsy API 를 쓰지 않는다.
 */
final class CrossRules {

    /** 룰 하나의 결과. rows 는 근거가 된 행(WebRecord · CaseRecord) — get_findings 로 보여 주면 근거 아티팩트로 이어진다. */
    static final class Hit {
        final String id;
        final String severity;
        final String title;
        final String detail;
        final List<String> evidence;
        final String alternative;
        final List<Object> rows;

        Hit(String id, String severity, String title, String detail, List<String> evidence, String alternative,
                List<Object> rows) {
            this.id = id;
            this.severity = severity;
            this.title = title;
            this.detail = detail;
            this.evidence = evidence;
            this.alternative = alternative;
            this.rows = rows;
        }
    }

    /** 흔적을 지우는 도구(실행 파일 이름에 들어가는 말). */
    static final List<String> CLEANER_TOOLS = Arrays.asList(
            "ccleaner", "bleachbit", "eraser", "sdelete", "privazer", "wipe", "shredder", "evidence eliminator",
            "evidenceeliminator", "secure delete", "securedelete", "diskclean", "glary", "timestomp", "setmace",
            "dban", "killdisk", "fileshredder");
    private static final Pattern EXECUTABLE = Pattern.compile("(?i).+\\.(exe|msi|bat|cmd|ps1|scr|com|vbs|jar)$");
    private static final Pattern INSTALLER = Pattern.compile("(?i)setup|install|unins");
    /** C: 가 아닌 드라이브 문자로 시작하는 경로(E:\… · E:/…). */
    private static final Pattern OTHER_DRIVE = Pattern.compile("^([A-Za-z]):[\\\\/]");
    /** USB 연결 시각 앞뒤로 이만큼 안의 다른 드라이브 열람을 묶는다. 연결 시각은 마지막 연결 한 번만 남는 일이 많다. */
    static final long USB_BEFORE = 3600;
    static final long USB_AFTER = 12 * 3600;
    /** 받은 뒤 이만큼 안에 실행했으면 '받아서 실행' 으로 본다. */
    static final long RUN_WITHIN = 7L * 86400;
    /** 정리 도구 실행을 사이에 둔 웹 기록 공백이 이만큼 넘으면 정황으로 본다. */
    static final long GAP_MIN = 24 * 3600;
    private static final int MAX_EVIDENCE = 10;

    private final List<WebRecord> web;
    private final List<CaseRecord> other;
    private final LongFunction<String> fmt;

    CrossRules(List<WebRecord> web, List<CaseRecord> other, LongFunction<String> fmt) {
        this.web = web;
        this.other = other;
        this.fmt = fmt;
    }

    List<Hit> run() {
        List<Hit> out = new ArrayList<>();
        add(out, usbExfil());
        add(out, downloadThenRun());
        add(out, cleanerGap());
        return out;
    }

    private static void add(List<Hit> out, Hit h) {
        if (h != null) {
            out.add(h);
        }
    }

    // ------------------------------------------------------------ SYS-002 USB 연결 + 다른 드라이브 열람

    Hit usbExfil() {
        List<String> ev = new ArrayList<>();
        List<Object> rows = new ArrayList<>();
        int devices = 0;
        int opened = 0;
        TreeSet<String> letters = new TreeSet<>();
        // 다른 드라이브 경로를 연 행(최근 문서 · Shellbags · 점프 리스트)을 한 번만 골라 둔다
        List<CaseRecord> opens = new ArrayList<>();
        for (CaseRecord r : other) {
            if (r.time > 0 && (isType(r, "recent_obj") || isType(r, "shellbag") || isType(r, "jump"))
                    && otherDrive(r) != null) {
                opens.add(r);
            }
        }
        if (opens.isEmpty()) {
            return null;
        }
        for (CaseRecord usb : other) {
            if (!isType(usb, "device_attached") || usb.time <= 0) {
                continue;
            }
            List<CaseRecord> near = new ArrayList<>();
            for (CaseRecord r : opens) {
                if (r.time >= usb.time - USB_BEFORE && r.time <= usb.time + USB_AFTER) {
                    near.add(r);
                    letters.add(otherDrive(r));
                }
            }
            if (near.isEmpty()) {
                continue;
            }
            devices++;
            opened += near.size();
            rows.add(usb);
            if (ev.size() < MAX_EVIDENCE) {
                ev.add(fmt.apply(usb.time) + " USB 연결: " + values(usb, 3));
            }
            for (CaseRecord r : near) {
                rows.add(r);
                if (ev.size() < MAX_EVIDENCE) {
                    ev.add("    " + fmt.apply(r.time) + " [" + r.label + "] " + clip(pathOf(r), 120));
                }
            }
        }
        if (devices == 0) {
            return null;
        }
        return new Hit("SYS-002", "중", "USB 연결 전후 다른 드라이브의 파일 · 폴더 열람",
                "USB " + devices + "회 연결 시각(앞 1시간 ~ 뒤 12시간)에 " + String.join(" · ", letters)
                + " 드라이브 경로 열람 " + opened + "건", ev,
                "D: · E: 는 내장 디스크 · 광학 드라이브 · 네트워크 드라이브일 수도 있다. USB 연결 시각은 마지막 연결 한 번만 "
                + "남는 경우가 많고, 열람 기록만으로 파일 복사(반출)를 증명하지는 못한다. 장치 시리얼 · 볼륨 이름으로 맞춰 볼 것.",
                rows);
    }

    // ------------------------------------------------------------ SYS-003 받은 실행 파일을 실행

    Hit downloadThenRun() {
        List<String> ev = new ArrayList<>();
        List<Object> rows = new ArrayList<>();
        int exes = 0;
        int ran = 0;
        boolean cleaner = false;
        Map<String, Boolean> seen = new LinkedHashMap<>();
        // 실행 기록을 이름으로 색인(다운로드마다 전부 훑지 않게). Prefetch 이름은 29자에서 잘려 앞 25자로도 찾는다.
        Map<String, List<CaseRecord>> runs = new java.util.HashMap<>();
        for (CaseRecord r : other) {
            if (isType(r, "prog_run")) {
                String n = programName(r).toUpperCase(Locale.ROOT);
                runs.computeIfAbsent(n, k -> new ArrayList<>()).add(r);
                if (n.length() >= 25) {
                    runs.computeIfAbsent("#" + n.substring(0, 25), k -> new ArrayList<>()).add(r);
                }
            }
        }
        if (runs.isEmpty()) {
            return null;
        }
        for (WebRecord d : web) {
            if (d.kind != WebRecord.Kind.DOWNLOAD || d.time <= 0) {
                continue;
            }
            String name = fileName(d.text.isEmpty() ? d.url : d.text);
            if (!EXECUTABLE.matcher(name).matches() || seen.containsKey(name.toLowerCase(Locale.ROOT))) {
                continue;
            }
            seen.put(name.toLowerCase(Locale.ROOT), true);
            exes++;
            CaseRecord run = null;
            long runAt = 0;
            String up = name.toUpperCase(Locale.ROOT);
            List<CaseRecord> cand = new ArrayList<>(runs.getOrDefault(up, List.of()));
            if (up.length() >= 25) {
                cand.addAll(runs.getOrDefault("#" + up.substring(0, 25), List.of()));
            }
            for (CaseRecord r : cand) {
                if (!sameProgram(programName(r), name)) {
                    continue;
                }
                for (long t : times(r)) {
                    if (t >= d.time - 60 && t <= d.time + RUN_WITHIN && (runAt == 0 || t < runAt)) {
                        runAt = t;
                        run = r;
                    }
                }
            }
            if (run == null) {
                continue;
            }
            ran++;
            boolean c = isCleaner(name);
            cleaner |= c;
            rows.add(d);
            rows.add(run);
            if (ev.size() < MAX_EVIDENCE) {
                ev.add(fmt.apply(d.time) + " 다운로드 " + name + (d.host.isEmpty() ? "" : " (" + d.host + ")") + " → "
                        + fmt.apply(runAt) + " 실행 (" + after(runAt - d.time) + " 뒤)" + (c ? "  ← 정리 도구" : ""));
            }
        }
        if (ran == 0) {
            return null;
        }
        return new Hit("SYS-003", cleaner ? "중" : "하", "받은 실행 파일을 실행",
                "웹에서 받은 실행 파일 " + exes + "개 중 " + ran + "개를 받은 뒤 7일 안에 실행(Prefetch)", ev,
                "설치 파일을 받아 실행하는 것은 일상적이다. 무엇을 · 언제 받아 실행했는지가 다른 정황(기록 공백 · USB)과 "
                + "맞물리는지 볼 것. Prefetch 이름은 29자에서 잘려 비슷한 이름과 섞일 수 있다.",
                rows);
    }

    // ------------------------------------------------------------ SYS-004 정리 도구 실행 + 웹 기록 공백

    Hit cleanerGap() {
        long[] hist = web.stream().filter(r -> r.kind == WebRecord.Kind.HISTORY && r.time > 0)
                .mapToLong(r -> r.time).sorted().toArray();
        if (hist.length == 0) {
            return null;
        }
        long firstOther = other.stream().filter(r -> r.time > 0 && !isType(r, "installed_prog"))
                .mapToLong(r -> r.time).min().orElse(0);
        List<String> ev = new ArrayList<>();
        List<Object> rows = new ArrayList<>();
        TreeSet<Long> done = new TreeSet<>();
        String worst = "하";
        for (CaseRecord r : other) {
            String prog = programName(r);
            if (!isType(r, "prog_run") || !isCleaner(prog) || INSTALLER.matcher(prog).find()) {
                continue; // 설치 · 제거 프로그램 실행은 정리가 아니다
            }
            for (long t : times(r)) {
                Long near = done.floor(t + 3600);
                if (near != null && near > t - 3600) {
                    continue; // 한 시간 안의 실행은 한 번으로
                }
                int i = Arrays.binarySearch(hist, t);
                int nextAt = i >= 0 ? i : -i - 1; // t 보다 늦은 첫 기록
                int prevAt = (i >= 0 ? i : -i - 1) - 1;
                String line = null;
                if (prevAt < 0 && firstOther > 0 && firstOther < t - 86400) {
                    line = fmt.apply(t) + " " + programName(r) + " 실행 — 그 전의 웹 기록이 하나도 없음(웹 기록은 "
                            + fmt.apply(hist[0]) + " 부터, 다른 아티팩트는 " + fmt.apply(firstOther) + " 부터 있음)";
                    worst = "상";
                } else if (prevAt >= 0) {
                    long next = nextAt < hist.length ? hist[nextAt] : 0;
                    long gap = (next == 0 ? t : next) - hist[prevAt];
                    if (gap >= GAP_MIN) {
                        line = fmt.apply(t) + " " + programName(r) + " 실행 — 웹 기록 공백 " + fmt.apply(hist[prevAt]) + " ~ "
                                + (next == 0 ? "(이후 기록 없음)" : fmt.apply(next)) + " (" + after(gap) + ")";
                        if (worst.equals("하")) {
                            worst = "중";
                        }
                    }
                }
                if (line != null) {
                    done.add(t);
                    rows.add(r);
                    if (ev.size() < MAX_EVIDENCE) {
                        ev.add(line);
                    }
                }
            }
        }
        if (done.isEmpty()) {
            return null;
        }
        return new Hit("SYS-004", worst, "정리 도구 실행과 웹 기록 공백이 맞물림",
                "정리 도구 실행 " + done.size() + "회가 웹 기록이 비는 구간(" + (GAP_MIN / 3600) + "시간 이상) 안이거나, "
                + "그 전의 웹 기록이 없음", ev,
                "PC 를 쓰지 않은 기간(휴가 · 출장)이나 브라우저를 바꾼 경우에도 공백이 생긴다. 정리 도구의 설정(브라우저 기록 "
                + "삭제 여부)과 다른 브라우저 · 아티팩트의 같은 기간 기록을 함께 볼 것.",
                rows);
    }

    // ------------------------------------------------------------ 도움

    static boolean isType(CaseRecord r, String part) {
        return r.type.toLowerCase(Locale.ROOT).contains(part);
    }

    static boolean isCleaner(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        for (String t : CLEANER_TOOLS) {
            if (n.contains(t)) {
                return true;
            }
        }
        return false;
    }

    /** 실행 기록의 프로그램 이름(없으면 값 중 실행 파일처럼 보이는 것, 그것도 없으면 원본 파일 이름). */
    static String programName(CaseRecord r) {
        String v = r.fields.get("Program Name");
        if (v != null && !v.isEmpty()) {
            return fileName(v);
        }
        for (String x : r.fields.values()) {
            if (EXECUTABLE.matcher(x).matches()) {
                return fileName(x);
            }
        }
        return r.sourceName();
    }

    /**
     * Prefetch 의 이름은 대문자이고 29자에서 잘린다. 같은 이름이거나, 잘린 이름이 받은 파일 이름의 앞부분이면 같은 프로그램.
     */
    static boolean sameProgram(String prefetchName, String downloaded) {
        String a = prefetchName.toUpperCase(Locale.ROOT);
        String b = downloaded.toUpperCase(Locale.ROOT);
        return !a.isEmpty() && (a.equals(b) || (a.length() >= 25 && b.startsWith(a)));
    }

    /** 대표 시각과 다른 시각 속성(Prefetch 의 지난 실행 시각 등) 모두. */
    static List<Long> times(CaseRecord r) {
        List<Long> t = new ArrayList<>();
        if (r.time > 0) {
            t.add(r.time);
        }
        r.times.values().forEach(t::add);
        return t;
    }

    /** 값 중 경로(드라이브 문자로 시작)가 C: 가 아니면 그 드라이브 문자("E:"), 아니면 null. */
    static String otherDrive(CaseRecord r) {
        String p = pathOf(r);
        Matcher m = OTHER_DRIVE.matcher(p);
        if (!m.find()) {
            return null;
        }
        String d = m.group(1).toUpperCase(Locale.ROOT);
        return d.equals("C") ? null : d + ":";
    }

    static String pathOf(CaseRecord r) {
        String v = r.fields.get("Path");
        if (v != null && !v.isEmpty()) {
            return v;
        }
        for (String x : r.fields.values()) {
            if (OTHER_DRIVE.matcher(x).find()) {
                return x;
            }
        }
        return "";
    }

    static String fileName(String p) {
        String s = p.trim();
        int q = s.indexOf('?');
        if (q >= 0 && s.contains("://")) {
            s = s.substring(0, q);
        }
        return s.substring(Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/')) + 1);
    }

    private static String values(CaseRecord r, int n) {
        List<String> v = new ArrayList<>();
        for (String x : r.fields.values()) {
            if (v.size() < n && !x.isEmpty()) {
                v.add(x);
            }
        }
        return String.join(" · ", v);
    }

    /** 걸린 시간을 사람이 읽게("11분", "3시간 5분", "2일 4시간"). */
    static String after(long sec) {
        if (sec < 3600) {
            return Math.max(0, sec / 60) + "분";
        }
        if (sec < 86400) {
            return (sec / 3600) + "시간 " + (sec % 3600 / 60) + "분";
        }
        return (sec / 86400) + "일 " + (sec % 86400 / 3600) + "시간";
    }

    private static String clip(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }
}
