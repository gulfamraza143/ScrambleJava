package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** The fixed-replacement mappings file: loading, matching, mapper integration, safety check and dry run. */
class FixedMappingsTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;

    /** Synthetic mappings. Line numbers matter: the tests refer to them. */
    static final String MAPPINGS_TEXT = """
            # Synthetic mappings for tests only
            [brands]
            ICICI Bank=Acme Bank
            ICICI=Zenith
            ICICI Direct=Quill Direct
            !SBI=TAVO

            [projects]
            FXTP=Orion

            [domains]
            icici.bank.in = acme.bank.in
            ext.icici.bank.in = partner-zone.example.in
            icicibank.com
            """;
    static final FixedMappings MAPPINGS = FixedMappings.parse(MAPPINGS_TEXT.lines().toList());

    /** Every replacement value in the file, for checking that none is ever printed. */
    private static final List<String> REPLACEMENT_VALUES = List.of(
            "acme", "zenith", "quill", "tavo", "orion", "partner-zone");

    private static String mask(String text) {
        return new MaskingJob(CONFIG, KEY, MAPPINGS, false).mask(Map.of("a.txt", text)).get("a.txt");
    }

    // --- loading ---

    @Test
    void loadsEntriesWithSectionStrictnessAndLine() {
        assertEquals(7, MAPPINGS.entries().size());
        assertEquals(List.of("icicibank.com"), MAPPINGS.randomDomains());
        FixedMappings.Entry sbi = MAPPINGS.entries().get(3);
        assertEquals(new FixedMappings.Entry(FixedMappings.Section.BRANDS, "SBI", "TAVO", true, 6), sbi);
        FixedMappings.Entry domain = MAPPINGS.entries().get(6);
        assertEquals(new FixedMappings.Entry(FixedMappings.Section.DOMAINS, "ext.icici.bank.in", "partner-zone.example.in", false, 13), domain);
    }

    @Test
    void brandLinesSplitOnTheFirstEquals() {
        FixedMappings m = FixedMappings.parse(List.of("[brands]", "Foo=Bar=Baz"));
        assertEquals("Bar=Baz", m.entries().get(0).replacement());
    }

    @Test
    void loadsFromAFile(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("scramble-mappings.properties");
        Files.writeString(file, MAPPINGS_TEXT);
        assertEquals(MAPPINGS.entries(), FixedMappings.load(file).entries());
    }

    static Stream<Arguments> invalidFiles() {
        return Stream.of(
                Arguments.of("[brands]\nAlphaco=Gamma\nBetaco=gamma\n", 3, "same replacement"),
                Arguments.of("[brands]\nAlphaco=Gamma\n[projects]\nBetaco=GAMMA\n", 4, "same replacement"),
                Arguments.of("[brands]\nAlphaco=Gamma\nBetaco=Alphaco\n", 3, "equals the original"),
                Arguments.of("[brands]\nAlphaco=Gamma\nBetaco=Gammaray\n", 3, "prefix or suffix"),
                Arguments.of("[brands]\nAlphaco=Gamma\nBetaco=OmegaGamma\n", 3, "prefix or suffix"),
                Arguments.of("[domains]\nalpha.example.in = one.test.in\nbeta.example.in = x.one.test.in\n", 3, "prefix or suffix"),
                Arguments.of("[brands]\nAlphaco Gamma\n", 2, "expected Original=Replacement"),
                Arguments.of("[brands]\n=Gamma\n", 2, "empty"),
                Arguments.of("[brands]\nAlphaco=\n", 2, "empty"),
                Arguments.of("[brands]\n! =Gamma\n", 2, "empty"),
                Arguments.of("[domains]\nalpha.example.in =\n", 2, "empty"),
                Arguments.of("[domains]\nalpha.example.in = not a domain\n", 2, "not a domain"),
                Arguments.of("[domains]\n!alpha.example.in = beta.example.in\n", 2, "'!'"),
                Arguments.of("[brands]\nAlphaco=Gamma\n\n!ALPHACO=Delta\n", 4, "same original"),
                Arguments.of("[domains]\nalpha.example.in\nALPHA.example.in = beta.example.in\n", 3, "same original"),
                Arguments.of("Alphaco=Gamma\n", 1, "before any"),
                Arguments.of("[secrets]\nAlphaco=Gamma\n", 1, "unknown section"),
                Arguments.of("[brands\nAlphaco=Gamma\n", 1, "malformed section"));
    }

    @ParameterizedTest
    @MethodSource("invalidFiles")
    void loaderRejectsInvalidFilesNamingTheLineButNoValue(String text, int line, String reason) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> FixedMappings.parse(text.lines().toList()));
        assertTrue(e.getMessage().contains("line " + line + ":"), e.getMessage());
        assertTrue(e.getMessage().contains(reason), e.getMessage());
        String lower = e.getMessage().toLowerCase(Locale.ROOT);
        for (String value : List.of("alpha", "beta", "gamma", "delta", "omega", "one.test")) {
            assertFalse(lower.contains(value), "message reveals a value: " + e.getMessage());
        }
    }

    @Test
    void sameOriginalInDifferentSectionsIsAllowed() {
        FixedMappings m = FixedMappings.parse(List.of("[brands]", "Alphaco=Gamma", "[projects]", "Alphaco=Delta"));
        assertEquals(2, m.entries().size());
    }

    // --- matching ---

    @Test
    void longestMatchWins() {
        assertEquals("Welcome to Acme Bank, not ZENITH alone.", mask("Welcome to ICICI Bank, not ICICI alone."));
    }

    @Test
    void identifierVariantsAndCaseStyles() {
        String in = """
                class IciciBankService {}
                String icici_bank = x;
                label = "ICICI-Bank";
                import com.icici.bank.payments;
                iciciBank.send();
                static final String ICICI_BANK_URL = u;
                ICICIDirect app;
                getIciciUrl();
                ICICI icici Icici
                """;
        String expected = """
                class AcmeBankService {}
                String acme_bank = x;
                label = "Acme-Bank";
                import com.acme.bank.payments;
                acmeBank.send();
                static final String ACME_BANK_URL = u;
                QuillDirect app;
                getZenithUrl();
                ZENITH zenith Zenith
                """;
        assertEquals(expected, mask(in));
    }

    @Test
    void strictEntriesMatchOnlyExactCaseWholeWords() {
        assertEquals("Visit TAVO today; sbi Sbi SBIN SBI_URL mySBI stay.",
                mask("Visit SBI today; sbi Sbi SBIN SBI_URL mySBI stay."));
    }

    @Test
    void domainsAndSubdomainsAreReplacedAsWholeHosts() {
        String out = mask("""
                a=https://icici.bank.in/x
                b=https://NetBanking.icici.bank.in/y
                """);
        assertEquals("""
                a=https://acme.bank.in/x
                b=https://NetBanking.acme.bank.in/y
                """, out);
    }

    @Test
    void longestListedDomainWins() {
        assertEquals("c=api.partner-zone.example.in d=partner-zone.example.in e=api.acme.bank.in",
                mask("c=api.ext.icici.bank.in d=ext.icici.bank.in e=api.icici.bank.in"));
    }

    @Test
    void domainLineWithoutReplacementKeepsTheRandomHost() {
        String out = mask("see www.icicibank.com");
        assertTrue(out.matches("see [a-z]{3}\\.[a-z]{9}\\.invalid"), out);
    }

    @Test
    void otherTypesAreUnchanged() {
        String text = "email john@gmail.com pan ABCPE1234F ip 10.20.30.40 cost CC10245 password=\"Sup3rS3cret!\"";
        Map<String, String> without = new MaskingJob(CONFIG, KEY).mask(Map.of("a.txt", text));
        assertEquals(without.get("a.txt"), mask(text));
    }

    // --- mapper integration ---

    @Test
    void sameOriginalGetsTheSameReplacementAcrossFilesAndPaths() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("src/com/icici/IciciBankClient.java", "package com.icici;\nclass IciciBankClient {}\n");
        files.put("conf/app.properties", "brand=ICICI Bank\nicici_bank.url=https://icici.bank.in/api\n");
        files.put("docs/notes.md", "ICICI Bank and FXTP; see icici.bank.in.\n");
        MaskingJob job = new MaskingJob(CONFIG, KEY, MAPPINGS, false);
        Map<String, String> out = job.mask(files);

        assertEquals("package com.zenith;\nclass AcmeBankClient {}\n", out.get("src/com/zenith/AcmeBankClient.java"));
        assertEquals("brand=Acme Bank\nacme_bank.url=https://acme.bank.in/api\n", out.get("conf/app.properties"));
        assertEquals("Acme Bank and ORION; see acme.bank.in.\n", out.get("docs/notes.md"));
        assertEquals("Acme Bank", job.mapper().replacementFor(EntityType.BRAND, "ICICI Bank"));
        assertEquals("ICICI Bank", job.mapper().restore(EntityType.BRAND, "Acme Bank"));

        // Fixed replacements do not depend on the job key.
        byte[] otherKey = "another-key-0123456789abcdef!!!!".getBytes(StandardCharsets.UTF_8);
        assertEquals(out, new MaskingJob(CONFIG, otherKey, MAPPINGS, false).mask(files));
    }

    @Test
    void randomReplacementsNeverEqualAReservedFixedReplacement() {
        // 300 of the 676 two-letter codes are reserved and 100 more are originals, so random candidates often collide.
        List<String> codes = new ArrayList<>();
        for (char a = 'A'; a <= 'Z'; a++) {
            for (char b = 'A'; b <= 'Z'; b++) {
                codes.add("" + a + b);
            }
        }
        Collections.shuffle(codes, new Random(11));
        List<String> reserved = codes.subList(0, 300);
        List<String> originals = codes.subList(300, 400);
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        m.reserve(reserved);
        originals.forEach(o -> m.register(EntityType.PROJECT_CODE, o));
        m.allocate();
        Set<String> reservedSet = new HashSet<>(reserved);
        Set<String> issued = new HashSet<>();
        for (String o : originals) {
            String r = m.replacementFor(EntityType.PROJECT_CODE, o);
            assertFalse(reservedSet.contains(r), "random replacement equals a fixed one");
            assertTrue(issued.add(r));
        }
    }

    @Test
    void everyFormOfAFixedReplacementIsReserved() {
        Set<String> reserved = MAPPINGS.reservedReplacements();
        for (String form : List.of("acme bank", "acmebank", "acme_bank", "acme-bank", "acme.bank", "zenith",
                "quilldirect", "tavo", "orion", "acme.bank.in", "partner-zone.example.in")) {
            assertTrue(reserved.contains(form), form);
        }
    }

    @Test
    void oneValueCannotGetBothAFixedAndARandomReplacement() {
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        m.registerFixed(EntityType.BRAND, "Icici", "Zenith");
        m.register(EntityType.BRAND, "icici");
        IllegalStateException e = assertThrows(IllegalStateException.class, m::allocate);
        assertFalse(e.getMessage().toLowerCase(Locale.ROOT).contains("icici"));
    }

    @Test
    void configListsStayAFallbackForTermsTheMappingsDoNotCover() {
        ScrambleConfig config = new ScrambleConfig(List.of("ICICI", "Kestrel"), List.of(), List.of("icici.bank.in"), List.of());
        ScrambleConfig effective = MAPPINGS.applyTo(config);
        assertEquals(List.of("Kestrel"), effective.brandTerms());
        assertEquals(List.of("icicibank.com"), effective.bankDomains());
        String out = new MaskingJob(config, KEY, MAPPINGS, false).mask(Map.of("a.txt", "Kestrel and ICICI")).get("a.txt");
        assertTrue(out.matches("[A-Z][a-z]{6} and ZENITH"), out);
        assertFalse(out.startsWith("Kestrel"), out);
    }

    // --- replacements already in the input ---

    @Test
    void replacementAlreadyInTheRepositoryIsFlaggedWithItsFiles() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("README.md", "Our partner ACME BANK is great.\n");
        files.put("conf/hosts.txt", "x.acme.bank.in\n");
        files.put("src/App.java", "class App {}\n");
        MaskingJob.ExistingReplacementsException e = assertThrows(MaskingJob.ExistingReplacementsException.class,
                () -> new MaskingJob(CONFIG, KEY, MAPPINGS, false).mask(files));
        String message = e.getMessage();
        assertTrue(message.contains("[brands] line 3"), message);
        assertTrue(message.contains("[domains] line 12"), message);
        assertTrue(message.contains("README.md") && message.contains("conf/hosts.txt"), message);
        assertFalse(message.contains("src/App.java"), message);
        assertTrue(message.contains("--allow-existing-replacements"), message);
        REPLACEMENT_VALUES.forEach(v -> assertFalse(message.toLowerCase(Locale.ROOT).contains(v), message));

        Map<String, String> out = new MaskingJob(CONFIG, KEY, MAPPINGS, true).mask(files);
        assertEquals("Our partner ACME BANK is great.\n", out.get("README.md"));
    }

    // --- dry run and command line ---

    @Test
    void dryRunCountsHitsPerEntry(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("a.txt"), "ICICI Bank ICICI Bank ICICI\n");
        write(in.resolve("b.txt"), "ICICI Bank and SBI\n");
        MaskingJob.DryRun result = new MaskingJob(CONFIG, KEY, MAPPINGS, false).dryRun(in);
        Map<Integer, MaskingJob.EntryHits> byLine = new LinkedHashMap<>();
        result.entries().forEach(h -> byLine.put(h.entry().line(), h));
        assertEquals(3, byLine.get(3).hits());
        assertEquals(2, byLine.get(3).files());
        assertEquals(1, byLine.get(4).hits());
        assertEquals(1, byLine.get(6).hits());
        assertEquals(0, byLine.get(9).hits());
        assertTrue(result.existingReplacements().isEmpty());
    }

    @Test
    void dryRunWritesNothingAndPrintsNoMappingValues(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path out = tmp.resolve("out");
        Path mappings = tmp.resolve("scramble-mappings.properties");
        Files.writeString(mappings, MAPPINGS_TEXT);
        write(in.resolve("src/com/icici/App.java"), "package com.icici;\n// ICICI Bank, SBI, SBI\n");

        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        int status = Main.run(new String[]{"--mappings", mappings.toString(), "--dry-run", in.toString(), out.toString()},
                new PrintStream(stdout, true, StandardCharsets.UTF_8), new PrintStream(stderr, true, StandardCharsets.UTF_8));

        String printed = stdout.toString(StandardCharsets.UTF_8) + stderr.toString(StandardCharsets.UTF_8);
        assertEquals(0, status, printed);
        assertFalse(Files.exists(out), "dry run must not create the output directory");
        assertTrue(printed.contains("Fixed mappings: 4 brands, 1 projects, 2 domains, 1 random-host domains"), printed);
        assertTrue(printed.contains("Entries with no hits:"), printed);
        assertTrue(printed.contains("'!' entries with the most hits"), printed);
        assertTrue(printed.matches("(?s).*\\[brands] line 6 \\(!\\)\\s+2\\s+1.*"), printed);
        String lower = printed.toLowerCase(Locale.ROOT);
        REPLACEMENT_VALUES.forEach(v -> assertFalse(lower.contains(v), "printed a replacement value: " + v));
        assertFalse(lower.contains("icici") || lower.contains("sbi") || lower.contains("fxtp"), "printed an original");
    }

    @Test
    void dryRunFailsOnExistingReplacementsUnlessAllowed(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path out = tmp.resolve("out");
        Path mappings = tmp.resolve("m.properties");
        Files.writeString(mappings, MAPPINGS_TEXT);
        write(in.resolve("notes.txt"), "Zenith already lives here\n");
        PrintStream sink = new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8);
        String[] args = {"--mappings", mappings.toString(), "--dry-run", in.toString(), out.toString()};
        assertEquals(1, Main.run(args, sink, sink));
        String[] allowed = {"--allow-existing-replacements", "--mappings", mappings.toString(), "--dry-run", in.toString(), out.toString()};
        assertEquals(0, Main.run(allowed, sink, sink));
        assertFalse(Files.exists(out));
    }

    @Test
    void invalidMappingsFileFailsBeforeScanning(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path out = tmp.resolve("out");
        Path mappings = tmp.resolve("m.properties");
        Files.writeString(mappings, "[brands]\nAlphaco=Gamma\nBetaco=Gamma\n");
        write(in.resolve("a.txt"), "Alphaco\n");
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        PrintStream err = new PrintStream(stderr, true, StandardCharsets.UTF_8);
        int status = Main.run(new String[]{"--mappings", mappings.toString(), in.toString(), out.toString()}, err, err);
        assertEquals(1, status);
        String message = stderr.toString(StandardCharsets.UTF_8);
        assertTrue(message.contains("line 3"), message);
        assertFalse(message.contains("Gamma"), message);
        assertFalse(Files.exists(out));
    }

    @Test
    void fullRunWithMappingsWritesFixedReplacements(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path out = tmp.resolve("out");
        write(in.resolve("src/com/icici/App.java"), "package com.icici;\nclass App { String u = \"https://icici.bank.in\"; }\n");
        MaskingJob.Summary summary = new MaskingJob(CONFIG, KEY, MAPPINGS, false).run(in, out);
        assertEquals(1, summary.textFiles());
        assertEquals("package com.zenith;\nclass App { String u = \"https://acme.bank.in\"; }\n",
                Files.readString(out.resolve("src/com/zenith/App.java")));
        assertTrue(summary.existingReplacements().isEmpty());
    }

    @Test
    void replacementsMayShareAPrefixWhenTheirOriginalsDo() {
        FixedMappings spaced = FixedMappings.parse(List.of("[brands]", "ICICI=Acme", "ICICI Bank=Acme Bank"));
        assertEquals(2, spaced.entries().size());
        FixedMappings joined = FixedMappings.parse(List.of("[brands]", "ICICI=Acme", "ICICIBANK=AcmeBank"));
        assertEquals(2, joined.entries().size());
    }

    @Test
    void replacementsMayNotShareAPrefixWhenTheirOriginalsDoNot() {
        for (List<String> lines : List.of(
                List.of("[brands]", "Coral=Horizon", "ICICI Home Finance=Horizon Housing"),
                List.of("[brands]", "Foo=Acme", "Bar Baz=Acme Baz"))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> FixedMappings.parse(lines));
            assertTrue(e.getMessage().startsWith("Mappings file line 3: ") && e.getMessage().contains("prefix or suffix"),
                    e.getMessage());
            assertFalse(e.getMessage().contains("Horizon") || e.getMessage().contains("Acme"), "no values printed");
        }
    }

    private static void write(Path file, String content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }
}
