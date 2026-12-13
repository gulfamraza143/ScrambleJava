package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Fail-closed behaviour: propagation, encodings, unprocessable files, symlinks, the output gate and the key. Synthetic data only. */
class FailClosedTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final String SECRET_LINE = "password=\"Utf16Secret1\" ICICI\n";

    private static MaskingJob job(MaskingJob.Options options) {
        return new MaskingJob(CONFIG, KEY, FixedMappings.empty(), options);
    }

    private static MaskingJob.Options options(List<String> allowBinaries, boolean skipUnprocessable) {
        return new MaskingJob.Options(false, allowBinaries, skipUnprocessable, true);
    }

    private static void write(Path file, byte[] content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.write(file, content);
    }

    private static void write(Path file, String content) throws Exception {
        write(file, content.getBytes(StandardCharsets.UTF_8));
    }

    // --- 1. cross-file propagation ---

    @Test
    void bareValueInASecondFileIsMaskedWithTheSameReplacement() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "account_no=123456789012\n");
        files.put("b.csv", "id,value\n1,123456789012\n");
        files.put("c.java", "String s = \"Pa55wordX\";\n");
        files.put("d.properties", "db.password=Pa55wordX\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);

        String account = job.mapper().replacementFor(EntityType.ACCOUNT, "123456789012");
        String secret = job.mapper().replacementFor(EntityType.SECRET, "Pa55wordX");
        assertEquals("account_no=" + account + "\n", out.get("a.properties"));
        assertEquals("id,value\n1," + account + "\n", out.get("b.csv"));
        assertEquals("String s = \"" + secret + "\";\n", out.get("c.java"));
        assertEquals("db.password=" + secret + "\n", out.get("d.properties"));
    }

    @Test
    void separatedAndPlainFormsOfOneCardShareTheReplacement() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.txt", "card = \"4111 1111 1111 1111\"\n");
        files.put("b.txt", "ref 4111111111111111 end\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        String spaced = job.mapper().replacementFor(EntityType.CARD, "4111 1111 1111 1111");
        assertEquals("ref " + spaced.replace(" ", "") + " end\n", out.get("b.txt"));
    }

    @Test
    void theSameDigitsInsideALongerNumberAreNotMasked() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "account_no=123456789012\n");
        files.put("b.txt", "order 91234567890123 and 1234567890125\n");
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(files);
        assertEquals("order 91234567890123 and 1234567890125\n", out.get("b.txt"));
    }

    @Test
    void valuesShorterThanTheMinimumAreNotPropagated() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "spring.datasource.password=tig3r\n");
        files.put("b.txt", "the tig3r ran\n");
        // Secrets have their own minimum (default 4); set it to 8 here so this 5-character one is below it.
        ScrambleConfig secretMin8 = new ScrambleConfig(CONFIG.brandTerms(), CONFIG.projectCodenames(),
                CONFIG.bankDomains(), CONFIG.internalDomainSuffixes(), 8, 8, List.of());
        Map<String, String> out = new MaskingJob(secretMin8, KEY).mask(files);
        assertEquals("the tig3r ran\n", out.get("b.txt"));

        ScrambleConfig shortMin = new ScrambleConfig(CONFIG.brandTerms(), CONFIG.projectCodenames(),
                CONFIG.bankDomains(), CONFIG.internalDomainSuffixes(), 4);
        assertFalse(new MaskingJob(shortMin, KEY).mask(files).get("b.txt").contains("tig3r"));
    }

    @Test
    void aShortSecretIsPropagatedAsAWholeTokenOnly() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "db.password=tig3r\n");
        files.put("b.txt", "login tig3r ok\n(tig3r)\ntig3rs my_tig3r xtig3r tig3r9\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        String r = job.mapper().replacementFor(EntityType.SECRET, "tig3r");
        assertEquals("login " + r + " ok\n(" + r + ")\ntig3rs my_tig3r xtig3r tig3r9\n", out.get("b.txt"));
    }

    @Test
    void theGateFailsWhenAShortSecretIsLeftAsAWholeToken() {
        // The fixed replacement "Qwert5 Ltd" puts the 6-character password back into the output as a whole token.
        FixedMappings mappings = FixedMappings.parse(List.of("[brands]", "Zorgco=Qwert5 Ltd"));
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "password=Qwert5\n");
        files.put("b.txt", "x\nZorgco\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(CONFIG, KEY, mappings, MaskingJob.Options.defaults()).mask(files));
        assertTrue(e.getMessage().contains("b.txt:2"), e.getMessage());
        assertFalse(e.getMessage().contains("Qwert5"), "the value is never printed");

        // With the secret minimum at 8 the same output passes the gate: the short secret would be missed.
        ScrambleConfig secretMin8 = new ScrambleConfig(CONFIG.brandTerms(), CONFIG.projectCodenames(),
                CONFIG.bankDomains(), CONFIG.internalDomainSuffixes(), 8, 8, List.of());
        assertTrue(new MaskingJob(secretMin8, KEY, mappings, MaskingJob.Options.defaults()).mask(files)
                .get("b.txt").contains("Qwert5"));
    }

    @Test
    void shortSecretsAreMaskedInContentsButNeverRenamePaths() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("config/app.properties", "password=test\nsecret.token=Pa55wordX\n");
        files.put("src/test/java/AppTest.java", "class AppTest { String p = \"test\"; }\n");
        files.put("data/Pa55wordX.txt", "x\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);

        String shortSecret = job.mapper().replacementFor(EntityType.SECRET, "test");
        assertEquals("class AppTest { String p = \"" + shortSecret + "\"; }\n", out.get("src/test/java/AppTest.java"),
                "the path keeps src/test; the contents are masked");
        String longSecret = job.mapper().replacementFor(EntityType.SECRET, "Pa55wordX");
        assertTrue(out.containsKey("data/" + longSecret + ".txt"), "secrets of 8 or more still apply to paths: " + out.keySet());
        assertFalse(out.containsKey("data/Pa55wordX.txt"));
    }

    @Test
    void theGateChecksStrictOriginalsAsExactWholeWords() {
        // The fixed replacement of Foo puts the '!' original Zeta back into the output: as a whole word it fails ...
        FixedMappings wholeWord = FixedMappings.parse(List.of("[brands]", "!Zeta=Omega", "Foo=Zeta Corp"));
        Map<String, String> files = Map.of("a.txt", "Zeta\nFoo\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(CONFIG, KEY, wholeWord, MaskingJob.Options.defaults()).mask(files));
        assertTrue(e.getMessage().contains("a.txt:2"), e.getMessage());
        assertFalse(e.getMessage().contains("Zeta"), "the value is never printed");

        // ... inside a longer word, or in another case, it does not.
        FixedMappings insideWord = FixedMappings.parse(List.of("[brands]", "!Zeta=Omega", "Foo=Zetax Corp"));
        assertEquals("Omega\nZetax Corp\n",
                new MaskingJob(CONFIG, KEY, insideWord, MaskingJob.Options.defaults()).mask(files).get("a.txt"));
        // A fixed replacement takes the occurrence's case: FOO becomes ZETA CORP, which is not the exact-case Zeta.
        assertEquals("Omega\nZETA CORP\n", new MaskingJob(CONFIG, KEY, wholeWord, MaskingJob.Options.defaults())
                .mask(Map.of("a.txt", "Zeta\nFOO\n")).get("a.txt"));
    }

    // --- 2. UTF-16 / UTF-32 ---

    static Stream<Arguments> encodings() {
        return Stream.of(
                Arguments.of("UTF-16LE", new byte[]{(byte) 0xFF, (byte) 0xFE}),
                Arguments.of("UTF-16BE", new byte[]{(byte) 0xFE, (byte) 0xFF}),
                Arguments.of("UTF-16LE", new byte[0]),
                Arguments.of("UTF-16BE", new byte[0]),
                Arguments.of("UTF-32LE", new byte[]{(byte) 0xFF, (byte) 0xFE, 0, 0}),
                Arguments.of("UTF-32BE", new byte[]{0, 0, (byte) 0xFE, (byte) 0xFF}));
    }

    @ParameterizedTest
    @MethodSource("encodings")
    void wideEncodingsAreDecodedMaskedAndWrittenBackInTheSameEncoding(String charsetName, byte[] bom, @TempDir Path tmp)
            throws Exception {
        Charset charset = Charset.forName(charsetName);
        byte[] body = SECRET_LINE.getBytes(charset);
        byte[] bytes = Arrays.copyOf(bom, bom.length + body.length);
        System.arraycopy(body, 0, bytes, bom.length, body.length);
        write(tmp.resolve("in/wide.txt"), bytes);

        MaskingJob.Summary summary = job(MaskingJob.Options.defaults()).run(tmp.resolve("in"), tmp.resolve("out"));
        assertEquals(1, summary.textFiles());
        byte[] written = Files.readAllBytes(tmp.resolve("out/wide.txt"));
        assertArrayEquals(bom, Arrays.copyOf(written, bom.length), "byte-order mark kept");
        String text = new String(written, bom.length, written.length - bom.length, charset);
        assertTrue(text.startsWith("password=\""), text);
        assertFalse(text.contains("Utf16Secret1") || text.contains("ICICI"), text);
        assertEquals(SECRET_LINE.length(), text.length());
    }

    @Test
    void wideTextThatCannotBeDecodedIsUnprocessable(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/bad.txt"), new byte[]{(byte) 0xFF, (byte) 0xFE, 'a', 0, 0x00, (byte) 0xD8}); // lone surrogate
        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> job(MaskingJob.Options.defaults()).run(tmp.resolve("in"), tmp.resolve("out")));
        assertTrue(e.getMessage().contains("bad.txt (unknown text encoding)"), e.getMessage());
    }

    private static final String HINDI_LINE =
            "यह मेरा गुप्त पासवर्ड है और इसे किसी को मत बताना क्योंकि यह बहुत ज़रूरी है password=\"Hindi5ecret9\" धन्यवाद\n";

    @ParameterizedTest
    @ValueSource(strings = {"UTF-16LE", "UTF-16BE"})
    void hindiUtf16WithoutAByteOrderMarkIsMaskedAndWrittenBackByteExact(String charsetName, @TempDir Path tmp)
            throws Exception {
        Charset charset = Charset.forName(charsetName);
        write(tmp.resolve("in/hindi.txt"), HINDI_LINE.getBytes(charset));
        // No NUL bytes at all: Devanagari without spaces, holding a secret first found in another file.
        String secret = "गुप्तशब्द";
        String noNul = "आजकलखगघचछजटका" + secret + "कखगघचछज";
        assertFalse(new String(noNul.getBytes(charset), StandardCharsets.ISO_8859_1).contains("\0"));
        write(tmp.resolve("in/nonul.txt"), noNul.getBytes(charset));
        write(tmp.resolve("in/a.properties"), "password=\"" + secret + "\"\n");

        MaskingJob job = job(MaskingJob.Options.defaults());
        MaskingJob.Summary summary = job.run(tmp.resolve("in"), tmp.resolve("out"));
        assertEquals(3, summary.textFiles());

        String r = job.mapper().replacementFor(EntityType.SECRET, "Hindi5ecret9");
        assertArrayEquals(HINDI_LINE.replace("Hindi5ecret9", r).getBytes(charset),
                Files.readAllBytes(tmp.resolve("out/hindi.txt")));
        String r2 = job.mapper().replacementFor(EntityType.SECRET, secret);
        assertArrayEquals(noNul.replace(secret, r2).getBytes(charset), Files.readAllBytes(tmp.resolve("out/nonul.txt")));
    }

    @Test
    void doubtfulWideTextWithoutNulBytesIsUnprocessable(@TempDir Path tmp) throws Exception {
        // Mostly control bytes, no NUL, but an unpaired surrogate in both byte orders: neither Latin-1 nor UTF-16.
        write(tmp.resolve("in/odd.txt"), new byte[]{0x01, (byte) 0xD8, 0x02, 0x03, (byte) 0xD8, 0x01});
        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> job(MaskingJob.Options.defaults()).run(tmp.resolve("in"), tmp.resolve("out")));
        assertTrue(e.getMessage().contains("odd.txt (unknown text encoding)"), e.getMessage());
        assertFalse(Files.exists(tmp.resolve("out")));
    }

    // --- 3. unprocessable files ---

    @Test
    void aKeystoreIsExcludedNeverCopiedAndStopsTheJobOnlyWithStrict(@TempDir Path tmp) throws Exception {
        // Changed: a keystore used to stop every job as unprocessable; it is now excluded by name ("keys and
        // certificates"), never read or copied, and stops the job only with --strict.
        Path in = tmp.resolve("in");
        write(in.resolve("README.md"), "hello\n");
        write(in.resolve("certs/client.p12"), new byte[]{0x30, (byte) 0x82, 0x01, 0x00, 0x02, 0x01, 0x03});

        MaskingJob.Summary summary = job(MaskingJob.Options.defaults()).run(in, tmp.resolve("out1"));
        assertEquals(List.of("certs/client.p12"), summary.exclusions().paths(Exclusions.Reason.KEYS_AND_CERTIFICATES));
        assertFalse(Files.exists(tmp.resolve("out1/certs")), "never copied");

        Path out = tmp.resolve("out2");
        MaskingJob.Options strict = new MaskingJob.Options(false, List.of(), false, true, List.of(), false, true, true, false);
        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> job(strict).run(in, out));
        assertTrue(e.getMessage().contains("certs/client.p12"), e.getMessage());
        assertFalse(Files.exists(out), "nothing written");

        // --allow-binaries never covers a keystore
        job(options(List.of("*.p12"), false)).run(in, tmp.resolve("out3"));
        assertFalse(Files.exists(tmp.resolve("out3/certs")));
    }

    @Test
    void skipUnprocessableLeavesFilesOutAndSucceeds(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("README.md"), "hello\n");
        write(in.resolve("certs/client.p12"), new byte[]{0x30, (byte) 0x82, 0x01, 0x00});
        write(in.resolve("lib/blob.bin"), new byte[]{1, 0, 2, 0, 3, 0, 0, 0, 9});
        Path out = tmp.resolve("out");

        MaskingJob.Summary summary = job(options(List.of(), true)).run(in, out);
        // Changed: the keystore is now excluded by name rather than listed as unprocessable.
        assertEquals(List.of("lib/blob.bin (binary)"), summary.unprocessableFiles());
        assertEquals(List.of("certs/client.p12"), summary.exclusions().paths(Exclusions.Reason.KEYS_AND_CERTIFICATES));
        assertTrue(Files.exists(out.resolve("README.md")));
        assertFalse(Files.exists(out.resolve("certs/client.p12")));
        assertFalse(Files.exists(out.resolve("lib/blob.bin")));
    }

    @Test
    void allowBinariesCopiesOnlyTheNamedTypesThroughTheCommandLine(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        byte[] png = {(byte) 0x89, 'P', 'N', 'G', 0, 0, 7};
        write(in.resolve("img/icici-logo.png"), png);
        write(in.resolve("lib/blob.bin"), new byte[]{1, 0, 2, 0, 3, 0, 0, 0, 9});
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);

        // Only the image is allowed: the other binary still stops the job.
        String[] allowOnly = {"--allow-binaries", "*.png", in.toString(), tmp.resolve("out1").toString()};
        assertEquals(1, Main.run(allowOnly, KEY_BASE64, ps, ps), log.toString());
        assertFalse(Files.exists(tmp.resolve("out1")));

        String[] allowAndSkip = {"--allow-binaries", "*.png", "--skip-unprocessable", in.toString(), tmp.resolve("out2").toString()};
        assertEquals(0, Main.run(allowAndSkip, KEY_BASE64, ps, ps), log.toString());
        try (Stream<Path> files = Files.walk(tmp.resolve("out2"))) {
            List<Path> written = files.filter(Files::isRegularFile).toList();
            assertEquals(1, written.size(), written.toString());
            assertArrayEquals(png, Files.readAllBytes(written.get(0)), "copied unchanged");
            assertFalse(written.get(0).toString().contains("icici"), "binary path renamed");
        }
        assertTrue(log.toString().contains("lib/blob.bin (binary)"), log.toString());
    }

    // --- 4. symlinks and skipped folders ---

    @Test
    void symlinksAreNotFollowedAndAreReported(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path outside = tmp.resolve("outside");
        write(outside.resolve("secret.txt"), "password=\"LinkedSecret1\"\n");
        write(in.resolve("App.java"), "class App {}\n");
        Files.createSymbolicLink(in.resolve("link.txt"), outside.resolve("secret.txt"));
        Files.createSymbolicLink(in.resolve("linkdir"), outside);
        Path out = tmp.resolve("out");

        MaskingJob.Summary summary = job(MaskingJob.Options.defaults()).run(in, out);
        assertEquals(List.of("link.txt", "linkdir"), summary.symlinks());
        assertEquals(1, summary.textFiles());
        assertFalse(Files.exists(out.resolve("link.txt"), java.nio.file.LinkOption.NOFOLLOW_LINKS));
        assertFalse(Files.exists(out.resolve("linkdir"), java.nio.file.LinkOption.NOFOLLOW_LINKS));
    }

    @Test
    void skippedFoldersAreReportedAndBuildIsKeptWithoutABuildFile(@TempDir Path tmp) throws Exception {
        // Changed: build/ used to be skipped at the root by name alone; it is now build output only beside a build
        // file (pom.xml, package.json ...), so here it is a normal folder and is masked.
        Path in = tmp.resolve("in");
        write(in.resolve("build/generated.txt"), "generated\n");
        write(in.resolve(".git/config"), "x\n");
        write(in.resolve("src/main/java/com/acme/build/Builder.java"), "package com.acme.build;\nclass Builder {}\n");
        Path out = tmp.resolve("out");

        MaskingJob.Summary summary = job(MaskingJob.Options.defaults()).run(in, out);
        assertEquals(List.of(".git/"), summary.skippedDirectories());
        assertTrue(Files.exists(out.resolve("src/main/java/com/acme/build/Builder.java")), "nested build package kept");
        assertTrue(Files.exists(out.resolve("build/generated.txt")), "no build file beside it: kept");
        assertFalse(Files.exists(out.resolve(".git")));
    }

    /** A two-module Maven layout whose module build output holds a class file. */
    private static Path multiModule(Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("pom.xml"), "<project><modules><module>module</module></modules></project>\n");
        write(in.resolve("module/pom.xml"), "<project/>\n");
        write(in.resolve("module/src/main/java/App.java"), "class App {}\n");
        write(in.resolve("module/target/classes/Foo.class"),
                new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 0x41, 0, 0x0A});
        return in;
    }

    @Test
    void buildOutputBelowTheRootIsExcludedAndWithoutDefaultsFailsWithAnExcludeSuggestion(@TempDir Path tmp)
            throws Exception {
        // Changed: module/target beside module/pom.xml is now build output and left out without any --exclude; the
        // --exclude suggestion is still made when the built-in list is switched off.
        Path in = multiModule(tmp);
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);

        assertEquals(0, Main.run(new String[]{in.toString(), tmp.resolve("out0").toString()}, KEY_BASE64, ps, ps),
                log.toString());
        assertTrue(log.toString().contains("  build output: 1\n    module/target/\n"), log.toString());
        assertFalse(Files.exists(tmp.resolve("out0/module/target")));

        log.reset();
        assertEquals(1, Main.run(new String[]{"--no-default-excludes", in.toString(), tmp.resolve("out1").toString()},
                KEY_BASE64, ps, ps));
        assertTrue(log.toString().contains("module/target/classes/Foo.class (binary)"), log.toString());
        assertTrue(log.toString().contains("--exclude \"**/target/**\""), log.toString());
        assertFalse(Files.exists(tmp.resolve("out1")));

        log.reset();
        assertEquals(0, Main.run(new String[]{"--no-default-excludes", "--exclude", "**/target/**,**/node_modules/**",
                in.toString(), tmp.resolve("out2").toString()}, KEY_BASE64, ps, ps), log.toString());
        assertTrue(log.toString().contains("  user --exclude / default.excludes: 1\n    module/target/\n"),
                log.toString());
        assertTrue(Files.exists(tmp.resolve("out2/module/src/main/java/App.java")));
        assertFalse(Files.exists(tmp.resolve("out2/module/target")), "excluded folder not copied");
    }

    @Test
    void excludesComeFromTheConfigAndFileGlobsListEachFile(@TempDir Path tmp) throws Exception {
        Path in = multiModule(tmp);
        assertTrue(CONFIG.defaultExcludes().isEmpty() && ScrambleConfig.defaults().defaultExcludes().isEmpty(),
                "nothing is excluded by default");

        Path config = tmp.resolve("scramble.properties");
        write(config, "default.excludes=**/target/**\n");
        ScrambleConfig loaded = ScrambleConfig.load(config);
        assertEquals(List.of("**/target/**"), loaded.defaultExcludes());
        MaskingJob.Summary summary = new MaskingJob(loaded, KEY).run(in, tmp.resolve("out1"));
        assertEquals(List.of("module/target/"), summary.excluded());
        assertFalse(Files.exists(tmp.resolve("out1/module/target")));

        // Changed: with the built-in list on, module/target is pruned before any file glob applies, so this file glob
        // is checked with --no-default-excludes.
        MaskingJob.Summary byFile = job(new MaskingJob.Options(false, List.of(), false, true, List.of("**/*.class"),
                false, true, false, true)).run(in, tmp.resolve("out2"));
        assertEquals(List.of("module/target/classes/Foo.class"), byFile.excluded());
        assertFalse(Files.exists(tmp.resolve("out2/module/target/classes/Foo.class")));
    }

    // --- 5. output verification gate ---

    /** The engine without PatternDetector, so pass 1 misses PANs, secrets, accounts and cost centres. */
    private static DetectionEngine withoutPatternDetector() {
        return new DetectionEngine(List.of(new FixedMappingDetector(FixedMappings.empty()),
                new DictionaryDetector(CONFIG), new PhileasDetector()));
    }

    @Test
    void theGateFailsWhenADetectorIsDisabledAndNamesOnlyFileAndLine() {
        MaskingJob weakened = new MaskingJob(CONFIG, KEY, FixedMappings.empty(), MaskingJob.Options.defaults(), withoutPatternDetector());
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> weakened.mask(Map.of("conf/a.txt", "hello\nString pan = \"ABCPE1234F\";\n")));
        assertTrue(e.getMessage().contains("conf/a.txt:2"), e.getMessage());
        assertFalse(e.getMessage().contains("ABCPE1234F"), "the value is never printed");

        // Without the gate the same weakened job lets the PAN through, which is what the gate exists to stop.
        MaskingJob unverified = new MaskingJob(CONFIG, KEY, FixedMappings.empty(),
                new MaskingJob.Options(false, List.of(), false, false), withoutPatternDetector());
        assertTrue(unverified.mask(Map.of("a.txt", "String pan = \"ABCPE1234F\";\n")).get("a.txt").contains("ABCPE1234F"));
    }

    @Test
    void aFailedGateWritesNothing(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.txt"), "String pan = \"ABCPE1234F\";\n");
        MaskingJob weakened = new MaskingJob(CONFIG, KEY, FixedMappings.empty(), MaskingJob.Options.defaults(), withoutPatternDetector());
        assertThrows(MaskingJob.VerificationFailedException.class, () -> weakened.run(tmp.resolve("in"), tmp.resolve("out")));
        assertFalse(Files.exists(tmp.resolve("out")));
    }

    @Test
    void theGateFindsARegisteredOriginalThatDetectionMissedElsewhere() {
        // A brand shorter than 5 characters inside a lower-case compound is not a brand match (terms of 5 or more
        // characters now match inside words), but the gate still finds the registered original.
        ScrambleConfig shortBrand = new ScrambleConfig(List.of("Zeno"), List.of(), List.of(), List.of());
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.txt", "Zeno\n");
        files.put("b.txt", "x\nzenoprudential\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(shortBrand, KEY).mask(files));
        assertTrue(e.getMessage().contains("b.txt:2"), e.getMessage());
    }

    @Test
    void aKnownIpThatTheVersionFilterSkipsFailsTheGate() {
        // IPs are not propagated, so the second file keeps it; no detector sees an IP in a version line.
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "host.ip=10.20.30.40\n");
        files.put("b.xml", "<project>\n<version>10.20.30.40</version>\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(CONFIG, KEY).mask(files));
        assertTrue(e.getMessage().contains("b.xml:2"), e.getMessage());
        assertFalse(e.getMessage().contains("10.20.30.40"), "the value is never printed");
    }

    @Test
    void aKnownEmailThatNoDetectorRecognisesFailsTheGateInAnyCase() {
        // Detection skips an address right after ':' (user:password@host), so a mailto: link hides it.
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "contact=asha.k@mailbox-synth.in\n");
        files.put("b.html", "<p>\n<a href=\"mailto:ASHA.K@Mailbox-Synth.in\">write</a>\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(CONFIG, KEY).mask(files));
        assertTrue(e.getMessage().contains("b.html:2"), e.getMessage());
        assertFalse(e.getMessage().toLowerCase(java.util.Locale.ROOT).contains("asha"), "the value is never printed");
    }

    @Test
    void anEmailAtAReservedDomainIsNeverRegisteredSoTheGateCannotSearchForIt() {
        // The documented limit: reserved domains (example.org) are not detected, hence never known originals.
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "contact=user@example.org\n");
        files.put("b.html", "mailto:user@example.org\n");
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(files);
        assertEquals("contact=user@example.org\n", out.get("a.properties"));
        assertEquals("mailto:user@example.org\n", out.get("b.html"));
    }

    @Test
    void aKnownIpInsideALongerNumberIsNotAHitAndACleanOutputPasses() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "host.ip=10.0.0.1\n");
        files.put("b.txt", "routes 110.0.0.12 and 10.0.0.15\n<version>10.0.0.1.5</version>\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        assertNotEquals("10.0.0.1", job.mapper().replacementFor(EntityType.IP_ADDRESS, "10.0.0.1"), "the IP is known");
        assertTrue(out.get("b.txt").endsWith("<version>10.0.0.1.5</version>\n"), out.get("b.txt"));
    }

    // --- 6. file names ---

    @Test
    void aPathContainingAPanIsMasked() {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(Map.of("data/ABCPE1234F.csv", "x\n"));
        String path = out.keySet().iterator().next();
        assertTrue(path.matches("data/[A-Z]{3}Z[A-Z][0-9]{4}[A-Z]\\.csv"), path);
    }

    @Test
    void aPathContainingAPropagatedAccountIsMasked() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "account_no=123456789012\n");
        files.put("statements/123456789012.csv", "x\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> out = job.mask(files);
        assertTrue(out.containsKey("statements/" + job.mapper().replacementFor(EntityType.ACCOUNT, "123456789012") + ".csv"),
                out.keySet().toString());
    }

    // --- 7. key ---

    @Test
    void noKeyStopsTheJobUnlessEphemeralIsGiven(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.txt"), "hello\n");
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);

        assertEquals(1, Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("o1").toString()}, null, ps, ps));
        assertTrue(log.toString().contains("SCRAMBLE_KEY is not set"), log.toString());
        assertFalse(Files.exists(tmp.resolve("o1")));

        String shortKey = Base64.getEncoder().encodeToString(new byte[16]);
        assertEquals(1, Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("o2").toString()}, shortKey, ps, ps));
        assertTrue(log.toString().contains("at least 32"), log.toString());
        assertEquals(1, Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("o3").toString()}, "not base64!", ps, ps));
        assertFalse(Files.exists(tmp.resolve("o2")) || Files.exists(tmp.resolve("o3")));

        assertEquals(0, Main.run(new String[]{"--ephemeral-key", tmp.resolve("in").toString(), tmp.resolve("o4").toString()}, null, ps, ps));
        assertTrue(log.toString().contains("can never be restored"), log.toString());
        assertEquals(0, Main.run(new String[]{tmp.resolve("in").toString(), tmp.resolve("o5").toString()}, KEY_BASE64, ps, ps));
        assertTrue(log.toString().contains("Output verification: passed"), log.toString());
        assertFalse(log.toString().contains(KEY_BASE64), "the key is never printed");
    }

    @Test
    void noVerifyPrintsALoudWarning(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.txt"), "hello\n");
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);
        assertEquals(0, Main.run(new String[]{"--no-verify", tmp.resolve("in").toString(), tmp.resolve("out").toString()},
                KEY_BASE64, ps, ps));
        assertTrue(log.toString().contains("--no-verify: the output is NOT checked"), log.toString());
        assertTrue(log.toString().contains("output NOT verified"), log.toString());
    }
}
