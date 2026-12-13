package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The five detection leaks found by running the tool on synthetic data: brands inside longer words, passwords with
 * symbols in URLs and JDBC strings, more password keywords, short secrets, and an exhausted value space.
 * Every value here is synthetic.
 */
class DetectionLeaksTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);

    /** Synthetic dictionaries: a long brand, a 3-letter brand, a codename, and the internal suffixes. */
    private static final ScrambleConfig CONFIG = new ScrambleConfig(
            List.of("Zenbank", "Zbx"), List.of("Kestrel"), List.of("zenbank.com"),
            List.of("corp", "internal", "local"));
    private static final FixedMappings MAPPINGS = FixedMappings.parse(List.of(
            "[brands]", "!ZNB=QXB", "[projects]", "Falcon=Orion"));

    private static Map<String, String> files(String... pathAndText) {
        Map<String, String> files = new LinkedHashMap<>();
        for (int i = 0; i < pathAndText.length; i += 2) {
            files.put(pathAndText[i], pathAndText[i + 1]);
        }
        return files;
    }

    private record Run(int status, String out, String err) {
        String all() {
            return out + err;
        }
    }

    private static Run main(String... args) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int status = Main.run(args, KEY_BASE64, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Run(status, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static void write(Path file, String content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    // --- 1. brands inside longer words ---

    @Test
    void aLongBrandIsReplacedInsideLongerWordsKeepingTheRestOfTheWord() {
        MaskingJob job = new MaskingJob(CONFIG, KEY, MAPPINGS, MaskingJob.Options.defaults());
        Map<String, String> out = job.mask(files("a.txt",
                "The Zenbanking portal\nsee myzenbank\nvisit zenbankonline.com\nZENBANKDIRECT\n"));
        String title = job.mapper().replacementFor(EntityType.BRAND, "Zenbank");
        String lower = job.mapper().replacementFor(EntityType.BRAND, "zenbank");
        String upper = job.mapper().replacementFor(EntityType.BRAND, "ZENBANK");
        assertEquals(title.toLowerCase(Locale.ROOT), lower, "one original, one replacement, in the occurrence's case");
        assertEquals("The " + title + "ing portal\nsee my" + lower + "\nvisit " + lower + "online.com\n"
                + upper + "DIRECT\n", out.get("a.txt"));
        assertFalse(out.get("a.txt").toLowerCase(Locale.ROOT).contains("zenbank"));
    }

    @Test
    void theSameBrandGetsTheSameReplacementAsAWholeWordAndInsideAWord() {
        MaskingJob job = new MaskingJob(CONFIG, KEY, MAPPINGS, MaskingJob.Options.defaults());
        Map<String, String> out = job.mask(files("com/zenbank/ZenbankApp.java", "class ZenbankApp {} // Zenbanking\n",
                "b.txt", "zenbankonline.com\n"));
        String lower = job.mapper().replacementFor(EntityType.BRAND, "zenbank");
        String title = job.mapper().replacementFor(EntityType.BRAND, "Zenbank");
        assertEquals("class " + title + "App {} // " + title + "ing\n",
                out.get("com/" + lower + "/" + title + "App.java"), out.keySet().toString());
        assertEquals(lower + "online.com\n", out.get("b.txt"));
    }

    @Test
    void aFixedEntryOfFiveOrMoreCharactersMatchesInsideWordsWithItsCaseStyle() {
        Map<String, String> out = new MaskingJob(CONFIG, KEY, MAPPINGS, MaskingJob.Options.defaults())
                .mask(files("a.txt", "Falconry and FALCONS and myfalcon\n"));
        assertEquals("Orionry and ORIONS and myorion\n", out.get("a.txt"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Zbxtra", "myzbx", "ZNBank", "theZNB", "ZNBX"})
    void shortTermsAndStrictEntriesAreNotMatchedInsideLongerWords(String word) {
        DetectionEngine engine = new DetectionEngine(CONFIG, MAPPINGS);
        assertEquals(List.of(), engine.detect("value " + word + " here"), word);
    }

    @Test
    void shortTermsAndStrictEntriesStillMatchAsWholeWords() {
        DetectionEngine engine = new DetectionEngine(CONFIG, MAPPINGS);
        assertEquals(List.of("Zbx", "ZNB"), engine.detect("Zbx and ZNB").stream().map(Detection::value).toList());
    }

    @Test
    void theDryRunTableShowsHitsPerConfigTermWithoutItsValue(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("scramble.properties");
        Files.writeString(config, "brand.terms=Zenbank,Zbx\nproject.codenames=Kestrel\nbank.domains=zenbank.com\n");
        write(tmp.resolve("in/a.txt"), "Zenbanking myzenbank Zenbank\nKestrels\n");
        write(tmp.resolve("in/b.txt"), "zenbankonline.com\n");
        Run run = main("--dry-run", tmp.resolve("in").toString(), tmp.resolve("out").toString(), config.toString());
        assertEquals(0, run.status(), run.all());
        assertTrue(run.out().matches("(?s).*brand\\.terms #1\\s+4\\s+2\\n.*"), run.out());
        assertTrue(run.out().matches("(?s).*brand\\.terms #2\\s+0\\s+0\\n.*"), run.out());
        assertTrue(run.out().matches("(?s).*project\\.codenames #1\\s+1\\s+1\\n.*"), run.out());
        String lower = run.all().toLowerCase(Locale.ROOT);
        assertFalse(lower.contains("zenbank") || lower.contains("zbx") || lower.contains("kestrel"), run.all());
    }

    // --- 2. passwords with symbols in URL and JDBC strings ---

    /** Shape, text with {s} where the symbol goes, and the masked values: SECRET values, then the INTERNAL_HOST. */
    static Stream<Arguments> credentialShapes() {
        List<Arguments> out = new ArrayList<>();
        for (String symbol : List.of("#", "$", "%", "!", "&", "*", "^", "~")) {
            out.add(Arguments.of("url userinfo", "url=https://svcuser:Ab{s}cd12@app01.payments.corp/api",
                    List.of("svcuser", "Ab{s}cd12"), "app01.payments.corp", symbol));
            out.add(Arguments.of("jdbc thin", "jdbc:oracle:thin:svc_core/Ti{s}ger2024@db01.core.internal:1521/CORE",
                    List.of("svc_core", "Ti{s}ger2024"), "db01.core.internal", symbol));
            out.add(Arguments.of("jdbc query",
                    "jdbc:mysql://db03.core.internal:3306/cards?user=cardsvc&password=My{s}qlPass1",
                    List.of("My{s}qlPass1"), "db03.core.internal", symbol));
            out.add(Arguments.of("mongodb", "mongodb://appuser:Mo{s}ngo2024@mongo1.core.internal:27017/db",
                    List.of("appuser", "Mo{s}ngo2024"), "mongo1.core.internal", symbol));
            out.add(Arguments.of("postgres", "postgres://pgsvc:Pg{s}Pass77@db02.core.internal:5432/ledger",
                    List.of("pgsvc", "Pg{s}Pass77"), "db02.core.internal", symbol));
            out.add(Arguments.of("mysql", "mysql://rootsvc:My{s}Root9@db04.core.internal/app",
                    List.of("rootsvc", "My{s}Root9"), "db04.core.internal", symbol));
            out.add(Arguments.of("redis", "redis://:Re{s}dis55@cache1.core.internal:6379/0",
                    List.of("Re{s}dis55"), "cache1.core.internal", symbol));
            out.add(Arguments.of("amqp", "amqp://mquser:Mq{s}Pass66@mq1.core.internal:5672/vhost",
                    List.of("mquser", "Mq{s}Pass66"), "mq1.core.internal", symbol));
            out.add(Arguments.of("bare userinfo", "dsn = svcuser:Bu{s}re2024@db05.core.internal",
                    List.of("Bu{s}re2024"), "db05.core.internal", symbol));
        }
        return out.stream();
    }

    @ParameterizedTest(name = "{0} with {4}")
    @MethodSource("credentialShapes")
    void aPasswordWithASymbolIsMaskedInFullAndTheHostSeparately(String shape, String template, List<String> secrets,
                                                                String host, String symbol) {
        String line = template.replace("{s}", symbol);
        List<String> values = secrets.stream().map(v -> v.replace("{s}", symbol)).toList();

        List<Detection> found = new DetectionEngine(CONFIG).detect(line);
        for (String v : values) {
            assertTrue(found.stream().anyMatch(d -> d.type() == EntityType.SECRET && d.value().equals(v)),
                    shape + ": the whole password or user is one secret: " + found);
        }
        assertTrue(found.stream().anyMatch(d -> d.type() == EntityType.INTERNAL_HOST && d.value().equals(host)),
                shape + ": the host is detected separately: " + found);
        assertTrue(found.stream().noneMatch(d -> d.type() == EntityType.EMAIL), shape + ": no email: " + found);

        MaskingJob job = new MaskingJob(CONFIG, KEY); // the gate runs; it throws if anything is left
        String masked = job.mask(Map.of("a.properties", line + "\n")).get("a.properties");
        String expected = line;
        for (String v : values) {
            String r = job.mapper().replacementFor(EntityType.SECRET, v);
            assertEquals(v.length(), r.length());
            assertEquals(v.indexOf(symbol), r.indexOf(symbol), "the symbol keeps its place");
            expected = expected.replace(v, r);
        }
        expected = expected.replace(host, job.mapper().replacementFor(EntityType.INTERNAL_HOST, host));
        assertEquals(expected + "\n", masked, shape + ": every character of the password is replaced");
    }

    @Test
    void aMailtoAddressIsStillNotACredential() {
        String mailto = "mailto:asha.k@mailbox-synth.in";
        assertFalse(PatternDetector.credentialAt(mailto, mailto.indexOf('@')));
        assertTrue(new DetectionEngine(CONFIG).detect("mailto:asha.k@mailbox-synth.in").stream()
                .noneMatch(d -> d.type() == EntityType.SECRET));
    }

    // --- 3. more password keywords ---

    static Stream<Arguments> keywordForms() {
        return Stream.of(
                Arguments.of("String pass = \"Hunter2#xyz\";", "Hunter2#xyz"),
                Arguments.of("var pwd = \"CsPwd#2024\";", "CsPwd#2024"),
                Arguments.of("string passcode = @\"CsVerb#99\";", "CsVerb#99"),
                Arguments.of("val pass: String = \"KtPass#2024\"", "KtPass#2024"),
                Arguments.of("private val dbPw: String = \"KtPw#77x\"", "KtPw#77x"),
                Arguments.of("props: password=Hunter3#xyz", "Hunter3#xyz"),
                Arguments.of("spring: datasource: pass=Yml#Pass9", "Yml#Pass9"),
                Arguments.of("db.pass=Prop#Pass1", "Prop#Pass1"),
                Arguments.of("passwd=Pwd#2024x", "Pwd#2024x"),
                Arguments.of("passcode: Pc#2024x", "Pc#2024x"),
                Arguments.of("passphrase = \"long phrase 42\"", "long phrase 42"),
                Arguments.of("card.pin=4821", "4821"),
                Arguments.of("CARD_PIN=7359", "7359"),
                Arguments.of("userPass=Camel#9x", "Camel#9x"),
                Arguments.of("pw: Pw#2024ab", "Pw#2024ab"),
                Arguments.of("password=Hunter4xyz;", "Hunter4xyz"),
                Arguments.of("DB_PW=Shell#Pw99;", "Shell#Pw99"),
                Arguments.of("export DB_PASS=Exp#Pass1", "Exp#Pass1"));
    }

    @ParameterizedTest
    @MethodSource("keywordForms")
    void eachKeywordFormMasksTheValueButNotTheKey(String line, String value) {
        List<Detection> found = new DetectionEngine(CONFIG).detect(line);
        assertEquals(List.of(value), found.stream().map(Detection::value).toList(), line);
        assertEquals(EntityType.SECRET, found.get(0).type());
        String key = line.substring(0, line.indexOf(value)).replaceAll("[\\s\"=:@]+$", "");
        String masked = new MaskingJob(CONFIG, KEY).mask(Map.of("a.txt", line)).get("a.txt");
        assertTrue(masked.startsWith(line.substring(0, line.indexOf(value))), "the key is kept: " + key);
        assertFalse(masked.contains(value), line);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pass=${DB_PASS}",
            "pwd: null",
            "pin=****",
            "pw: ${PW}",
            "passcode=true",
            "password=<your-password>",
            "pass: \"{{ vault_pass }}\"",
            "bypass=Value123",
            "spin=Value123",
            "compass = \"NorthEast1\"",
            "    password = pwd;",
            "this.pin = pin;",
            "int pin=readPin();",
            "fun login(pass: String) {",
            "String pass = request.getParameter(\"p\");",
    })
    void placeholdersAndCodeAreNotMasked(String line) {
        assertEquals(List.of(), new DetectionEngine(CONFIG).detect(line), line);
    }

    // --- 4. short secrets ---

    @Test
    void shortSecretsAreListedByFileAndLineNeverByValue(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.properties"), "user.name=demo\npwd=q7x\n");
        write(tmp.resolve("in/conf/c.yml"), "db:\n  url: x\n  pw: ab9\n");
        write(tmp.resolve("in/notes.txt"), "the values q7x and ab9 again\n");
        Path out = tmp.resolve("out");
        Run run = main(tmp.resolve("in").toString(), out.toString());
        assertEquals(0, run.status(), run.all());
        assertTrue(run.out().contains("Short secrets not propagated: 2"), run.out());
        assertTrue(run.out().contains("  a.properties:2\n"), run.out());
        assertTrue(run.out().contains("  conf/c.yml:3\n"), run.out());
        assertFalse(run.all().contains("q7x") || run.all().contains("ab9"), "a value was printed");

        String warnings = Files.readString(out.resolve("warnings.txt"));
        assertEquals(List.of("a.properties:2", "conf/c.yml:3"), warnings.lines().skip(1).toList());
        assertFalse(warnings.contains("q7x") || warnings.contains("ab9"));
        // Masked where found, not propagated: the documented behaviour this warning exists for.
        assertFalse(Files.readString(out.resolve("a.properties")).contains("q7x"));
        assertEquals("the values q7x and ab9 again\n", Files.readString(out.resolve("notes.txt")));
    }

    @Test
    void theConsoleListsAtMost200LocationsAndWarningsTxtHasThemAll(@TempDir Path tmp) throws Exception {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < 205; i++) {
            text.append("pwd=k").append(i % 10).append('z').append('\n');
        }
        write(tmp.resolve("in/many.properties"), text.toString());
        Path out = tmp.resolve("out");
        Run run = main(tmp.resolve("in").toString(), out.toString());
        assertEquals(0, run.status(), run.all());
        assertTrue(run.out().contains("Short secrets not propagated: 205"), run.out());
        assertTrue(run.out().contains("  many.properties:200\n"), run.out());
        assertFalse(run.out().contains("  many.properties:201\n"), run.out());
        assertTrue(run.out().contains("... and 5 more"), run.out());
        assertEquals(205, Files.readString(out.resolve("warnings.txt")).lines().skip(1).count());
    }

    @Test
    void aWarningsFileNeverOverwritesAnInputFile(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/warnings.txt"), "project notes\n");
        write(tmp.resolve("in/a.properties"), "pwd=q7x\n");
        Path out = tmp.resolve("out");
        Run run = main(tmp.resolve("in").toString(), out.toString());
        assertEquals(0, run.status(), run.all());
        assertEquals("project notes\n", Files.readString(out.resolve("warnings.txt")));
        assertTrue(Files.readString(out.resolve("scramble-warnings.txt")).contains("a.properties:1"));
        assertTrue(run.out().contains("scramble-warnings.txt"), run.out());
    }

    @Test
    void strictSecretsFailsAndWritesNothing(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.properties"), "pwd=q7x\n");
        Path out = tmp.resolve("out");
        Run run = main("--strict-secrets", tmp.resolve("in").toString(), out.toString());
        assertEquals(1, run.status(), run.all());
        assertTrue(run.err().contains("ERROR: Short secrets not propagated: 1"), run.err());
        assertTrue(run.err().contains("a.properties:1"), run.err());
        assertFalse(run.all().contains("q7x"));
        assertFalse(Files.exists(out));
    }

    @Test
    void withoutShortSecretsThereIsNoWarningAndNoWarningsFile(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.properties"), "password=LongEnough#1\n");
        Path out = tmp.resolve("out");
        Run run = main("--strict-secrets", tmp.resolve("in").toString(), out.toString());
        assertEquals(0, run.status(), run.all());
        assertFalse(run.all().contains("Short secrets"), run.all());
        assertFalse(Files.exists(out.resolve("warnings.txt")));
    }

    // --- 5. exhausted value space ---

    @Test
    void anExhaustedValueSpacePrintsOneCleanLineAndWritesNothing(@TempDir Path tmp) throws Exception {
        StringBuilder letters = new StringBuilder();
        for (char c = 'A'; c <= 'Z'; c++) {
            letters.append(letters.isEmpty() ? "" : ",").append(c);
        }
        Path config = tmp.resolve("scramble.properties");
        Files.writeString(config, "brand.terms=" + letters + "\nbank.domains=\ninternal.domain.suffixes=\n");
        write(tmp.resolve("in/letters.txt"), letters.toString().replace(',', ' ') + "\n");
        Path out = tmp.resolve("out");
        Run run = main(tmp.resolve("in").toString(), out.toString(), config.toString());
        assertEquals(1, run.status(), run.all());
        assertEquals("ERROR: no unique replacement left for entity type BRAND; the value space is exhausted",
                run.err().strip());
        assertEquals("", run.out());
        assertFalse(Files.exists(out));
    }
}
