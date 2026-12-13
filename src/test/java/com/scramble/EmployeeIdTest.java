package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/** Employee IDs (EMPLOYEE_ID): detection, replacement, propagation, the gate and config. Synthetic values only. */
class EmployeeIdTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final DetectionEngine ENGINE = new DetectionEngine(CONFIG);
    private static final Pattern BAN_ID = Pattern.compile("(?i)(?<![A-Za-z0-9])BAN[0-9]{6}(?![A-Za-z0-9])");

    private static List<String> employeeIds(DetectionEngine engine, String text) {
        return engine.detect(text).stream().filter(d -> d.type() == EntityType.EMPLOYEE_ID).map(Detection::value).toList();
    }

    private static List<String> employeeIds(String text) {
        return employeeIds(ENGINE, text);
    }

    private static ScrambleConfig withEmployeeIds(String safePrefix, List<EmployeeIdPattern> patterns) {
        return new ScrambleConfig(CONFIG.brandTerms(), CONFIG.projectCodenames(), CONFIG.bankDomains(),
                CONFIG.internalDomainSuffixes(), CONFIG.propagationMinLength(), CONFIG.propagationMinLengthSecret(),
                CONFIG.defaultExcludes(), CONFIG.ifscBrandPrefixes(), safePrefix, patterns);
    }

    // --- detection ---

    @Test
    void banIdsAreFoundInAnyCaseWithoutAKeyword() {
        assertEquals(List.of("BAN448045", "ban448045", "Ban448045"),
                employeeIds("x BAN448045 then ban448045 and (Ban448045)\n"));
        for (String no : List.of("BANK123456", "BAN4480456", "BAN12345", "urban448045", "BAN448045x", "1BAN448045")) {
            assertEquals(List.of(), employeeIds("value " + no + " end\n"), no);
        }
    }

    @Test
    void eightDigitIdsNeedAKeywordNearby() {
        assertEquals(List.of("90051503"), employeeIds("employee id: 90051503\n"));
        assertEquals(List.of("90051503"), employeeIds("empId=90051503\n"));
        assertEquals(List.of("90051503"), employeeIds("{\"emp_id\": \"90051503\"}\n"));
        assertEquals(List.of("90051503"), employeeIds("\"empId\": \"90051503\",\n"));
        assertEquals(List.of("90051503"), employeeIds("employee_id=90051503\n"));
        assertEquals(List.of("90051503"), employeeIds("empId: 90051503\n"));
        assertEquals(List.of("90051503"), employeeIds("Created By\n\n\nrow 90051503\n"), "keyword three lines before");
        assertEquals(List.of(), employeeIds("Created By\n\n\n\nrow 90051503\n"), "keyword four lines before");
        assertEquals(List.of(), employeeIds("order ref 90051503 shipped\n"), "no keyword");
        assertEquals(List.of(), employeeIds("temp_id=90051503\n"), "temp_id is not emp_id");
        assertEquals(List.of(), employeeIds("emp id: 900515031\n"), "nine digits");
        assertEquals(List.of(), employeeIds("emp id: v1.90051503\n"), "part of a version");
    }

    @Test
    void anEightDigitDateNeedsTheKeywordOnItsOwnLine() {
        assertEquals(List.of(), employeeIds("emp id\nvalid till 20241231\n"));
        assertEquals(List.of("20241231"), employeeIds("emp id 20241231\n"));
        assertEquals(List.of("20241399"), employeeIds("emp id\nvalue 20241399\n"), "month 13 is not a date");
        assertTrue(PatternDetector.plausibleDate("19900101"));
        assertTrue(PatternDetector.plausibleDate("21001231"));
        assertFalse(PatternDetector.plausibleDate("19891231"));
        assertFalse(PatternDetector.plausibleDate("20240001"));
        assertFalse(PatternDetector.plausibleDate("20240132"));
    }

    // --- masking, propagation and the gate ---

    @Test
    void banIdsKeepEachPrefixCaseAndShareTheNewDigits() {
        String out = new MaskingJob(CONFIG, KEY).mask(Map.of("a.txt",
                "BAN448045 ban448045 Ban448045\nBANK123456 BAN4480456 BAN12345 urban448045\n")).get("a.txt");
        String[] lines = out.split("\n");
        String[] ids = lines[0].split(" ");
        assertEquals(3, ids.length);
        String digits = ids[0].substring(3);
        assertTrue(digits.matches("[1-9][0-9]{5}"), "six digits, first non-zero");
        assertNotEquals("448045", digits);
        assertEquals("BAN" + digits, ids[0]);
        assertEquals("ban" + digits, ids[1]);
        assertEquals("Ban" + digits, ids[2]);
        assertEquals("BANK123456 BAN4480456 BAN12345 urban448045", lines[1], "near misses are left alone");
    }

    @Test
    void eightDigitIdsAreReplacedWithEightDigitsFirstNonZero() {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(Map.of(
                "a.json", "{\"emp_id\": \"90051503\"}\n",
                "b.properties", "empId=90051503\nemployee id: 01234567\n",
                "c.txt", "order ref 70051503 shipped\n"));
        String json = out.get("a.json");
        assertFalse(json.contains("90051503"));
        Matcher m = Pattern.compile("\"emp_id\": \"([0-9]{8})\"").matcher(json);
        assertTrue(m.find(), json);
        String replacement = m.group(1);
        assertNotEquals('0', replacement.charAt(0));
        assertTrue(out.get("b.properties").startsWith("empId=" + replacement + "\n"), "same original, same replacement");
        String zeroLed = out.get("b.properties").split("\n")[1].substring("employee id: ".length());
        assertTrue(zeroLed.matches("[1-9][0-9]{7}"), "first digit non-zero even for a 0-led original");
        assertEquals("order ref 70051503 shipped\n", out.get("c.txt"), "a bare number with no keyword is not masked");
    }

    private static Map<String, String> spreadAcrossFiles() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("conf/hr.properties", "employee id: 90051503\n");
        files.put("logs/run.log", "ref 90051503 approved\n");
        files.put("reports/90051503_summary.txt", "total 3\n");
        files.put("reports/ban448045/notes.txt", "see BAN448045 and Ban448045\n");
        return files;
    }

    @Test
    void anIdFoundOnceIsMaskedInOtherFilesAndFileNames() {
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(spreadAcrossFiles());
        String hr = out.get("conf/hr.properties");
        String replacement = hr.substring("employee id: ".length(), hr.length() - 1);
        String ban = job.mapper().replacementFor(EntityType.EMPLOYEE_ID, "BAN448045");
        assertTrue(ban.matches("BAN[0-9]{6}") && !ban.equals("BAN448045"));
        assertEquals("ref " + replacement + " approved\n", out.get("logs/run.log"), "bare occurrence in another file");
        assertTrue(out.containsKey("reports/" + replacement + "_summary.txt"), out.keySet().toString());
        String folder = "reports/ban" + ban.substring(3) + "/notes.txt";
        assertEquals("see " + ban + " and Ban" + ban.substring(3) + "\n", out.get(folder), out.keySet().toString());
        for (Map.Entry<String, String> e : out.entrySet()) {
            String all = (e.getKey() + "\n" + e.getValue()).toLowerCase(Locale.ROOT);
            assertFalse(all.contains("90051503") || all.contains("ban448045"), e.getKey());
        }
        assertEquals(2, job.mapper().distinctValues().get(EntityType.EMPLOYEE_ID),
                "two originals: 90051503 and one BAN ID whatever its case");
    }

    @Test
    void theGateFailsWhenPropagationIsSwitchedOff() {
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        job.propagate = false;
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> job.mask(Map.of("conf/hr.properties", "employee id: 90051503\n",
                        "logs/run.log", "line one\nref 90051503 approved\n")));
        assertTrue(e.getMessage().contains("logs/run.log:2"), e.getMessage());
        assertFalse(e.getMessage().contains("90051503"), "the value is never printed");

        // In a file name: the gate names the output path, which here still holds the ID because propagation is off.
        MaskingJob paths = new MaskingJob(CONFIG, KEY);
        paths.propagate = false;
        MaskingJob.VerificationFailedException p = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> paths.mask(Map.of("conf/hr.properties", "employee id: 90051503\n",
                        "reports/90051503_summary.txt", "total 3\n")));
        assertTrue(p.getMessage().contains("(file name)"), "found in the path");
    }

    // --- replacement guarantees ---

    @Test
    void sameOriginalSameReplacementNoCollisionAndInputWordsAvoided() {
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        Set<String> originals = new HashSet<>();
        for (int i = 0; i < 3000; i++) {
            String id = String.valueOf(90_000_000 + i * 7);
            originals.add(id);
            m.register(EntityType.EMPLOYEE_ID, id);
        }
        m.register(EntityType.EMPLOYEE_ID, "BAN448045");
        m.register(EntityType.EMPLOYEE_ID, "ban448045");
        // The first candidate for 90051503 is an input word: it must not be used.
        String firstCandidate = new Scrambler(KEY).generate(EntityType.EMPLOYEE_ID, "90051503", 0);
        m.register(EntityType.EMPLOYEE_ID, "90051503");
        TokenSet words = new TokenSet();
        words.addTokens("unrelated " + firstCandidate + " text");
        m.inputWords(words);
        m.allocate();

        assertNotEquals(firstCandidate, m.replacementFor(EntityType.EMPLOYEE_ID, "90051503"));
        Set<String> issued = new HashSet<>();
        for (String id : originals) {
            String r = m.replacementFor(EntityType.EMPLOYEE_ID, id);
            assertTrue(r.matches("[1-9][0-9]{7}"), "shape");
            assertFalse(originals.contains(r), "never another original");
            assertTrue(issued.add(r), "never shared");
            assertEquals(r, m.replacementFor(EntityType.EMPLOYEE_ID, id), "stable");
        }
        String upper = m.replacementFor(EntityType.EMPLOYEE_ID, "BAN448045");
        assertEquals("ban" + upper.substring(3), m.replacementFor(EntityType.EMPLOYEE_ID, "ban448045"));
        assertEquals(2 + originals.size(), m.distinctValues().get(EntityType.EMPLOYEE_ID), "the BAN ID counts once");
        assertEquals("Ban448045", m.restore(EntityType.EMPLOYEE_ID, "Ban" + upper.substring(3)));
    }

    @Test
    void aSafePrefixStartsEveryDigitPart() {
        ScrambleConfig config = withEmployeeIds("99", List.of());
        MaskingJob job = new MaskingJob(config, KEY);
        Map<String, String> out = job.mask(Map.of("a.txt", "emp no 90051503\nowner BAN448045\n"));
        String[] lines = out.get("a.txt").split("\n");
        assertTrue(lines[0].matches("emp no 99[0-9]{6}"), "8-digit ID");
        assertTrue(lines[1].matches("owner BAN99[0-9]{4}"), "BAN ID");
    }

    @Test
    void aBadSafePrefixIsRejectedAtLoadWithACleanError(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("scramble.properties");
        Files.writeString(config, "employee.id.safe.prefix=987654\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ScrambleConfig.load(config));
        assertTrue(e.getMessage().startsWith("employee.id.safe.prefix must be shorter"), e.getMessage());
        assertFalse(e.getMessage().contains("987654"));

        Files.writeString(config, "employee.id.safe.prefix=9a\n");
        assertThrows(IllegalArgumentException.class, () -> ScrambleConfig.load(config));

        Files.writeString(config, "employee.id.safe.prefix=98765\n");
        assertEquals("98765", ScrambleConfig.load(config).employeeIdSafePrefix(), "five digits are allowed");

        Files.writeString(config, "employee.id.safe.prefix=987654\n");
        Files.createDirectories(tmp.resolve("in"));
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);
        int status = Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("out").toString(), config.toString()},
                KEY_BASE64, ps, ps);
        assertEquals(1, status);
        assertTrue(log.toString().contains("ERROR: config: employee.id.safe.prefix must be shorter"), log.toString());
        assertFalse(log.toString().contains("987654"));
        assertFalse(log.toString().contains("\tat "), "no stack trace");
    }

    // --- employee.id.patterns ---

    @Test
    void aConfiguredPatternIsDetectedWithItsKeywordAndKeepsItsShape(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("scramble.properties");
        Files.writeString(config, "employee.id.patterns=EM-[A-Z]{2}[a-z][0-9]{4,5}|staff ref;sref, ZQ[0-9]{6}\n");
        ScrambleConfig loaded = ScrambleConfig.load(config);
        assertEquals(2, loaded.employeeIdPatterns().size(), "the comma inside {4,5} does not split the entry");
        assertEquals(List.of("staff ref", "sref"), loaded.employeeIdPatterns().get(0).keywords());
        assertEquals(List.of(), loaded.employeeIdPatterns().get(1).keywords());

        DetectionEngine engine = new DetectionEngine(loaded);
        assertEquals(List.of("EM-ABc12345"), employeeIds(engine, "Staff Ref\nEM-ABc12345\n"));
        assertEquals(List.of(), employeeIds(engine, "code EM-ABc12345\n"), "keyword required");
        assertEquals(List.of("ZQ123456"), employeeIds(engine, "x ZQ123456\n"), "no keyword needed");

        String out = new MaskingJob(loaded, KEY).mask(Map.of("a.txt", "sref EM-ABc12345\n")).get("a.txt");
        String r = out.substring("sref ".length(), out.length() - 1);
        assertTrue(r.matches("[A-Z]{2}-[A-Z]{2}[a-z][0-9]{5}"), "same shape");
        assertNotEquals("EM-ABc12345", r);
    }

    @Test
    void aBadPatternIsRejectedNamingOnlyTheEntryIndex(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("scramble.properties");
        Files.writeString(config, "employee.id.patterns=EMP[0-9]{6}|emp, SECRETPART(unclosed|kw\n");
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> ScrambleConfig.load(config));
        assertEquals("employee.id.patterns entry 2: not a valid regular expression", e.getMessage());
        assertNull(e.getCause(), "the cause would quote the regex");

        Files.writeString(config, "employee.id.patterns=[0-9]*\n");
        assertEquals("employee.id.patterns entry 1: the regular expression matches the empty string",
                assertThrows(IllegalArgumentException.class, () -> ScrambleConfig.load(config)).getMessage());

        Files.writeString(config, "employee.id.patterns=SECRETPART(unclosed\n");
        Files.createDirectories(tmp.resolve("in"));
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);
        assertEquals(1, Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("out").toString(),
                config.toString()}, KEY_BASE64, ps, ps));
        assertTrue(log.toString().contains("ERROR: config: employee.id.patterns entry 1:"), log.toString());
        assertFalse(log.toString().contains("SECRETPART"));
    }

    @Test
    void theSummaryListsEmployeeIdsUnderPii(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Files.createDirectories(in);
        Files.writeString(in.resolve("a.txt"), "approved by 90051503\nowner ban448045 BAN448045\n");
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);
        assertEquals(0, Main.run(new String[]{in.toString(), tmp.resolve("out").toString()}, KEY_BASE64, ps, ps),
                log.toString());
        assertTrue(log.toString().matches("(?s).*PII\\s+EMPLOYEE_ID\\s+3 / 2\n.*"), log.toString());
        assertFalse(log.toString().contains("90051503") || log.toString().toLowerCase(Locale.ROOT).contains("ban448045"));
        assertTrue(BAN_ID.matcher(Files.readString(tmp.resolve("out/a.txt"))).find());

        log.reset();
        Files.createDirectories(in.resolve("ban448045"));
        Files.writeString(in.resolve("ban448045/b.txt"), "x\n");
        assertEquals(0, Main.run(new String[]{"--dry-run", in.toString(), tmp.resolve("out2").toString()}, null, ps, ps),
                log.toString());
        assertFalse(log.toString().toLowerCase(Locale.ROOT).contains("ban448045"), log.toString());
    }
}
