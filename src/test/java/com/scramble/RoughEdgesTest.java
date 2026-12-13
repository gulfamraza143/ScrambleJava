package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Errors without stack traces, sanitised console paths, sibling lists, input-word checks and added exclusions. Synthetic data only. */
class RoughEdgesTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final byte[] MARKED_BINARY = "SYNTHCONTENT\0\0\0\1\2\3\0\0".getBytes(StandardCharsets.ISO_8859_1);

    private static void write(Path file, byte[] content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.write(file, content);
    }

    private static void write(Path file, String content) throws Exception {
        write(file, content.getBytes(StandardCharsets.UTF_8));
    }

    private record Cli(int status, String stdout, String stderr) {
        String all() {
            return stdout + stderr;
        }
    }

    private static Cli cli(String... args) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int status = Main.run(args, KEY_BASE64, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Cli(status, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    private static void noStackTrace(Cli c) {
        assertFalse(c.all().contains("\tat ") || c.all().contains("Exception"), c.all());
    }

    private static List<String> errorLines(Cli c) {
        return c.all().lines().filter(l -> l.startsWith("ERROR")).toList();
    }

    private static List<String> outputFiles(Path out) throws Exception {
        try (Stream<Path> s = Files.walk(out)) {
            return s.filter(Files::isRegularFile).map(p -> out.relativize(p).toString()).sorted().toList();
        }
    }

    // --- 1. two files, one sanitised path ---

    @Test
    void twoFilesThatCollapseToOneSanitisedPathGiveOneErrorLine(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("Zorgco.txt"), "x\n");
        write(in.resolve("Qwertyco.txt"), "y\n");
        Path mappings = tmp.resolve("m.properties");
        write(mappings, "[brands]\nZorgco=Qwertyco\n");

        Cli c = cli("--mappings", mappings.toString(), "--allow-existing-replacements", in.toString(),
                tmp.resolve("out").toString());
        assertEquals(1, c.status(), c.all());
        assertEquals(List.of("ERROR: two files map to the same sanitized path: Qwertyco.txt"), errorLines(c));
        assertFalse(c.all().contains("Zorgco"), "the original is never printed");
        noStackTrace(c);
        assertFalse(Files.exists(tmp.resolve("out")));
    }

    // --- 2. a fixed replacement equal to a detected value ---

    @Test
    void aFixedReplacementEqualToADetectedValueNamesTheMappingsLineOnly(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("a.txt"), "ICICI branch\npan ABCPE1234F\n");
        Path mappings = tmp.resolve("m.properties");
        write(mappings, "# synthetic\n[brands]\nICICI=ABCPE1234F\n");

        Cli c = cli("--mappings", mappings.toString(), "--allow-existing-replacements", in.toString(),
                tmp.resolve("out").toString());
        assertEquals(1, c.status(), c.all());
        List<String> errors = errorLines(c);
        assertEquals(1, errors.size(), c.all());
        assertTrue(errors.get(0).startsWith("ERROR: Mappings file line 3:"), errors.get(0));
        assertFalse(c.all().contains("ABCPE1234F") || c.all().contains("ICICI"), c.all());
        noStackTrace(c);
        assertFalse(Files.exists(tmp.resolve("out")));
        assertFalse(Files.exists(tmp.resolve("out-excluded-files.txt")) || Files.exists(tmp.resolve("out-unprocessed-files.txt")));
    }

    // --- 3. sanitised console paths, original paths only in sibling files ---

    @Test
    void noRealValueReachesTheConsoleAndTheSiblingFilesHoldTheOriginalPaths(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("README.md"), "Contact ravi.k@mailbox-synth.in\n");
        write(in.resolve("img/ICICI_ABCPE1234F.png"), MARKED_BINARY);
        write(in.resolve("docs/ravi.k@mailbox-synth.in.txt"), "notes\n");
        write(in.resolve("certs/ICICI-prod.pem"), "SYNTHCONTENT\n");
        write(tmp.resolve("outside/t.txt"), "SYNTHCONTENT\n");
        Files.createDirectories(in.resolve("links"));
        Files.createSymbolicLink(in.resolve("links/ICICI-ABCPE1234F"), tmp.resolve("outside/t.txt"));
        List<String> values = List.of("icici", "abcpe1234f", "ravi.k@");

        Cli stop = cli(in.toString(), tmp.resolve("o1").toString());
        assertEquals(1, stop.status(), stop.all());
        assertTrue(stop.all().contains("img/[BRAND]_[PAN].png (binary)"), stop.all());
        for (String v : values) {
            assertFalse(stop.all().toLowerCase(Locale.ROOT).contains(v), v + " on the console: " + stop.all());
        }
        assertFalse(Files.exists(tmp.resolve("o1")));
        assertTrue(stop.all().contains("o1-unprocessed-files.txt"), "the stop names the sensitive list: " + stop.all());

        Path out = tmp.resolve("o2");
        Cli run = cli("--skip-unprocessable", in.toString(), out.toString());
        assertEquals(0, run.status(), run.all());
        noStackTrace(run);
        for (String v : values) {
            assertFalse(run.all().toLowerCase(Locale.ROOT).contains(v), v + " on the console: " + run.all());
        }
        assertTrue(run.all().contains("SENSITIVE"), run.all());

        String unprocessed = Files.readString(tmp.resolve("o2-unprocessed-files.txt"));
        assertTrue(unprocessed.contains("img/ICICI_ABCPE1234F.png (binary)") && unprocessed.contains("links/ICICI-ABCPE1234F"),
                unprocessed);
        String excluded = Files.readString(tmp.resolve("o2-excluded-files.txt"));
        assertTrue(excluded.contains("certs/ICICI-prod.pem"), excluded);
        assertFalse(unprocessed.contains("SYNTHCONTENT") || excluded.contains("SYNTHCONTENT"), "paths only, never contents");

        for (String f : outputFiles(out)) {
            for (String v : values) {
                assertFalse(f.toLowerCase(Locale.ROOT).contains(v), "output path " + f);
            }
            assertFalse(f.contains("unprocessed") || f.contains("excluded"), "nothing about them inside the output: " + f);
        }
    }

    @Test
    void existingReplacementFilesAreListedWithSanitisedPaths(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("ICICI/Qwertyco.txt"), "Qwertyco\n");
        write(in.resolve("a.txt"), "Zorgco\n");
        Path mappings = tmp.resolve("m.properties");
        write(mappings, "[brands]\nZorgco=Qwertyco\n");

        Cli c = cli("--mappings", mappings.toString(), in.toString(), tmp.resolve("out").toString());
        assertEquals(1, c.status(), c.all());
        assertTrue(c.all().contains("/Qwertyco.txt"), c.all());
        assertFalse(c.all().toLowerCase(Locale.ROOT).contains("icici"), c.all());
        noStackTrace(c);
    }

    @Test
    void anEmailOrIpOnlyInAFileNameIsMaskedInTheOutputPathAndOnTheConsole(@TempDir Path tmp) throws Exception {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("docs/asha.n@mailbox-synth.in.txt", "hello\n");
        files.put("asha.n@mailbox-synth.in/notes.md", "hi\n");
        files.put("logs/host-10.20.30.40.log", "ok\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        String email = job.mapper().replacementFor(EntityType.EMAIL, "asha.n@mailbox-synth.in");
        String ip = job.mapper().replacementFor(EntityType.IP_ADDRESS, "10.20.30.40");
        assertEquals(List.of("docs/" + email + ".txt", email + "/notes.md", "logs/host-" + ip + ".log"),
                List.copyOf(out.keySet()));

        Path in = tmp.resolve("in");
        write(in.resolve("docs/asha.n@mailbox-synth.in.txt"), "hello\n");
        write(tmp.resolve("t.txt"), "x\n");
        Files.createSymbolicLink(in.resolve("asha.n@mailbox-synth.in.lnk"), tmp.resolve("t.txt"));
        Cli c = cli(in.toString(), tmp.resolve("out").toString());
        assertEquals(0, c.status(), c.all());
        assertFalse(c.all().contains("asha.n"), c.all());
        assertTrue(c.all().contains(".lnk"), "the symlink is listed: " + c.all());
    }

    // --- 4. random replacements never equal an input word ---

    @Test
    void aRandomReplacementNeverEqualsAnUnrelatedWordInTheInput() {
        Scrambler scrambler = new Scrambler(KEY);
        String first = scrambler.generate(EntityType.BRAND, "icici", 0).toLowerCase(Locale.ROOT);

        // Without that word in the input, attempt 0 is the replacement: the seed really forces the collision.
        MaskingJob plain = new MaskingJob(CONFIG, KEY);
        plain.mask(Map.of("a.txt", "ICICI\n"));
        assertEquals(first, plain.mapper().replacementFor(EntityType.BRAND, "icici").toLowerCase(Locale.ROOT));

        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.txt", "ICICI\n");
        files.put("b.txt", "an unrelated word: " + first + "\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        String replacement = job.mapper().replacementFor(EntityType.BRAND, "icici").toLowerCase(Locale.ROOT);
        assertNotEquals(first, replacement);
        assertEquals("an unrelated word: " + first + "\n", out.get("b.txt"), "the word itself is untouched");

        GlobalValueMapper m = new GlobalValueMapper(KEY);
        m.register(EntityType.BRAND, "icici");
        TokenSet words = new TokenSet();
        words.addTokens("x " + first.toUpperCase(Locale.ROOT) + " y");
        m.inputWords(words);
        m.allocate();
        assertEquals(scrambler.generate(EntityType.BRAND, "icici", 1).toLowerCase(Locale.ROOT),
                m.replacementFor(EntityType.BRAND, "icici").toLowerCase(Locale.ROOT), "the next attempt is used");
    }

    @Test
    void theWordCapIsHonouredWithoutCrashing() {
        TokenSet words = new TokenSet(3);
        words.addTokens("alpha be beta gamma delta epsilon");
        assertEquals(3, words.size());
        assertTrue(words.full());
        assertTrue(words.contains("ALPHA") && words.contains("gamma"));
        assertFalse(words.contains("delta"), "beyond the cap the check covers the first entries only");
        assertFalse(words.contains("be"), "shorter than 3");
        assertFalse(words.contains("al-pha"), "not one token");

        StringBuilder many = new StringBuilder();
        for (int i = 0; i < 50_000; i++) {
            many.append("word").append(i).append(' ');
        }
        TokenSet big = new TokenSet();
        big.addTokens(many.toString());
        assertEquals(50_000, big.size());
        assertTrue(big.contains("word49999"));

        MaskingJob job = new MaskingJob(CONFIG, KEY);
        job.tokenCap = 2;
        Map<String, String> out = job.mask(Map.of("a.txt", many + "\npassword=\"Synth9Pass\" ICICI\n"));
        assertFalse(out.get("a.txt").contains("Synth9Pass") || out.get("a.txt").contains("ICICI"));
    }

    // --- 5. added exclusions ---

    @Test
    void theAddedBuiltInExclusionsAreExcludedAndListed(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve(".mvn/jvm.config"), "-Xmx1g\n");
        for (String f : List.of(".tox/py/x.txt", "web/bower_components/a.js", ".mvn/wrapper/maven-wrapper.properties",
                ".pytest_cache/v/x", "sub/.mypy_cache/x.json")) {
            write(in.resolve(f), "x\n");
        }
        for (String f : List.of("lib/app.ear", "lib/libx.dylib", "obj2/main.o", "lib/libz.a")) {
            write(in.resolve(f), MARKED_BINARY);
        }
        MaskingJob.Summary summary = new MaskingJob(CONFIG, KEY).run(in, tmp.resolve("out"));
        assertEquals(List.of(".mvn/wrapper/", ".pytest_cache/", ".tox/", "sub/.mypy_cache/", "web/bower_components/"),
                summary.exclusions().paths(Exclusions.Reason.DEPENDENCY_FOLDER));
        assertEquals(List.of("lib/app.ear", "lib/libx.dylib", "lib/libz.a", "obj2/main.o"),
                summary.exclusions().paths(Exclusions.Reason.COMPILED));
        String section = summary.exclusions().describe(Exclusions.SUMMARY_LIMIT);
        assertTrue(section.contains("dependency and tool folders: 5") && section.contains("compiled files: 4"), section);
        assertEquals(List.of(".mvn/jvm.config", "App.java"), outputFiles(tmp.resolve("out")));
    }
}
