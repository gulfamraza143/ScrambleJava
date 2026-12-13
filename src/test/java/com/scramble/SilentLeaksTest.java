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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Silent leaks found by the status review: in each case a secret stayed in the output while the run printed
 * "Output verification: passed" and exited 0. Each test here failed before the fix. Every value is synthetic.
 */
class SilentLeaksTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final DetectionEngine ENGINE = new DetectionEngine(CONFIG);

    private static String mask(String text) {
        return new MaskingJob(CONFIG, KEY).mask(Map.of("a.txt", text)).get("a.txt");
    }

    private static List<Detection> detect(String text) {
        return ENGINE.detect(text);
    }

    private static void assertDetected(String text, EntityType type, String value) {
        List<Detection> found = detect(text);
        assertTrue(found.stream().anyMatch(d -> d.type() == type && d.value().equals(value)),
                "expected " + type + " in: " + text + " but got " + found.stream().map(Detection::type).toList());
    }

    private static void assertNotDetected(String text, EntityType type) {
        assertTrue(detect(text).stream().noneMatch(d -> d.type() == type), text);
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

    private static void write(Path file, byte[] content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.write(file, content);
    }

    // --- 1. Dockerfile, compose and shell ---

    static Stream<Arguments> statementForms() {
        return Stream.of(
                Arguments.of("ENV password=Tiger#2024x", "password", "Tiger#2024x"),
                Arguments.of("ARG DB_PASSWORD=Arg#Pass99", "DB_PASSWORD", "Arg#Pass99"),
                Arguments.of("ENV DB_PASSWORD SpaceForm#1", "DB_PASSWORD", "SpaceForm#1"),
                Arguments.of("environment: - DB_PASSWORD=Compose#77", "DB_PASSWORD", "Compose#77"),
                Arguments.of("environment:\n  - DB_PASSWORD=Compose#78", "DB_PASSWORD", "Compose#78"),
                Arguments.of("export X_PASSWORD=Shell#Pass5", "X_PASSWORD", "Shell#Pass5"));
    }

    @ParameterizedTest
    @MethodSource("statementForms")
    void dockerComposeAndShellPasswordsAreMaskedButNotTheirKeys(String text, String key, String value) {
        assertDetected(text, EntityType.SECRET, value);
        String out = mask(text);
        assertFalse(out.contains(value), text);
        assertTrue(out.contains(key), "the key name is kept: " + key);
        assertEquals(text.length(), out.length(), "the replacement keeps the length");
    }

    // --- 2. comments and markup ---

    static Stream<Arguments> commentForms() {
        return Stream.of(
                Arguments.of("<!-- password=Html#Pass1 -->", "Html#Pass1"),
                Arguments.of("<p>pan</p><!-- password=Html#Pass2 -->", "Html#Pass2"),
                Arguments.of("<svg xmlns=\"http://www.w3.org/2000/svg\"><text>password=Svg#Pass3</text></svg>", "Svg#Pass3"),
                Arguments.of("<metadata>api_key: SvgMeta#44</metadata>", "SvgMeta#44"),
                Arguments.of("# password=Sh#Pass5", "Sh#Pass5"),
                Arguments.of("retries = 3  # password=Py#Pass6", "Py#Pass6"),
                Arguments.of("-- password=Sql#Pass7", "Sql#Pass7"),
                Arguments.of("// password=Cs#Pass8", "Cs#Pass8"),
                Arguments.of("/* password: Cc#Pass9 */", "Cc#Pass9"),
                Arguments.of(" * secret: Doc#Pass10", "Doc#Pass10"),
                Arguments.of("{\\rtf1\\ansi password=Rtf#Pass11 \\par}", "Rtf#Pass11"),
                Arguments.of("Use `password=Md#Pass12` to sign in.", "Md#Pass12"),
                Arguments.of("cases.add(\"export DB_PASSWORD=Str#Pass13\");", "Str#Pass13"));
    }

    @ParameterizedTest
    @MethodSource("commentForms")
    void passwordsInCommentsAndMarkupAreMasked(String text, String value) {
        assertDetected(text, EntityType.SECRET, value);
        assertFalse(mask(text).contains(value), text);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Remember the password=Prose#Pass1 today",
            "The db password: Prose#Pass2 was rotated",
    })
    void ordinaryProseIsNotDetectedAsAKeyValuePair(String text) {
        assertNotDetected(text, EntityType.SECRET);
    }

    // --- 3. plain-text PDFs ---

    private static byte[] plainPdf() {
        String pdf = "%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n"
                + "4 0 obj<</Length 60>>stream\nBT (password=Pdf#Pass1 pan ABCPE1234F) Tj ET\nendstream endobj\n%%EOF\n";
        return pdf.getBytes(StandardCharsets.ISO_8859_1);
    }

    @Test
    void anUncompressedPdfStopsTheJobAndIsNeverMaskedAsText(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/a.pdf"), plainPdf());
        write(tmp.resolve("in/notes.txt"), "hello\n".getBytes(StandardCharsets.UTF_8));
        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> new MaskingJob(CONFIG, KEY).run(tmp.resolve("in"), tmp.resolve("out")));
        assertTrue(e.getMessage().contains("a.pdf (binary)"), e.getMessage());
        assertFalse(e.getMessage().contains("Pdf#Pass1"));
        assertFalse(Files.exists(tmp.resolve("out")), "nothing is written");

        MaskingJob.Summary skipped = new MaskingJob(CONFIG, KEY, FixedMappings.empty(),
                new MaskingJob.Options(false, List.of(), true, true)).run(tmp.resolve("in"), tmp.resolve("out2"));
        assertEquals(List.of("a.pdf (binary)"), skipped.unprocessableFiles());
        assertFalse(Files.exists(tmp.resolve("out2/a.pdf")));
    }

    // --- 4. spaced and hyphenated account numbers ---

    @ParameterizedTest
    @ValueSource(strings = {"1234 5678 9012", "1234-5678-9012", "12345 678901234"})
    void separatedAccountNumbersAreDetectedWithAKeyword(String account) {
        assertDetected("account no: " + account, EntityType.ACCOUNT, account);
        assertNotDetected("order ref: " + account, EntityType.ACCOUNT);
    }

    @Test
    void anAccountIsMaskedInEveryLayoutWithOneReplacementAndItsOwnLayout() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "account no: 1234 5678 9012\n");
        files.put("b.csv", "ref,123456789012\n");
        files.put("c.txt", "ref 1234-5678-9012 done\n");
        files.put("d.txt", "ref 12345678-9012 done\n");
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(files);

        String a = digitsAfter(out.get("a.properties"), "account no: ", "\\d{4} \\d{4} \\d{4}");
        String b = digitsAfter(out.get("b.csv"), "ref,", "\\d{12}");
        String c = digitsAfter(out.get("c.txt"), "ref ", "\\d{4}-\\d{4}-\\d{4}");
        String d = digitsAfter(out.get("d.txt"), "ref ", "\\d{8}-\\d{4}");
        assertNotEquals("123456789012", a);
        assertEquals(a, b);
        assertEquals(a, c);
        assertEquals(a, d);
    }

    @Test
    void aDigitsOnlyAccountIsAlsoFoundSpacedElsewhere() {
        Map<String, String> files = new LinkedHashMap<>();
        files.put("a.properties", "account_no=123456789012\n");
        files.put("b.txt", "transfer to 1234 5678 9012 today\n");
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(files);
        assertFalse(out.get("b.txt").contains("1234 5678 9012"), out.get("b.txt"));
        assertEquals(digitsAfter(out.get("a.properties"), "account_no=", "\\d{12}"),
                digitsAfter(out.get("b.txt"), "transfer to ", "\\d{4} \\d{4} \\d{4}"));
    }

    /** The digits of the value after {@code prefix}, which must have the layout {@code shape}. */
    private static String digitsAfter(String text, String prefix, String shape) {
        Matcher m = Pattern.compile(Pattern.quote(prefix) + "(" + shape + ")(?![0-9])").matcher(text);
        assertTrue(m.find(), "expected " + shape + " after " + prefix + " in: " + text);
        return Texts.digitsOf(m.group(1));
    }

    // --- 5. the leftover-credential gate ---

    private static DetectionEngine withoutPatternDetector() {
        return new DetectionEngine(List.of(new FixedMappingDetector(FixedMappings.empty()),
                new DictionaryDetector(CONFIG), new PhileasDetector()));
    }

    @Test
    void theGateFailsWhenADetectorIsOffAndACredentialIsLeftInAComment() {
        MaskingJob weakened = new MaskingJob(CONFIG, KEY, FixedMappings.empty(), MaskingJob.Options.defaults(),
                withoutPatternDetector());
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> weakened.mask(Map.of("conf/a.sh", "set -e\n# password=Gate#Pass1\n")));
        assertTrue(e.getMessage().contains("conf/a.sh:2"), e.getMessage());
        assertFalse(e.getMessage().contains("Gate#Pass1"), "the value is never printed");

        assertFalse(mask("set -e\n# password=Gate#Pass1\n").contains("Gate#Pass1"), "clean output passes");
    }

    @Test
    void theGateCatchesACredentialInProseThatNoDetectorReads() {
        String prose = "Notes\nRemember the password=Prose#Pass3 today\n";
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> mask(prose));
        assertTrue(e.getMessage().contains("a.txt:2"), e.getMessage());
        assertFalse(e.getMessage().contains("Prose#Pass3"));

        MaskingJob noCredentialGate = new MaskingJob(CONFIG, KEY, FixedMappings.empty(),
                new MaskingJob.Options(false, List.of(), false, true, List.of(), false, false));
        assertEquals(prose, noCredentialGate.mask(Map.of("a.txt", prose)).get("a.txt"),
                "with the rule off the same output passes the rest of the gate");
    }

    @Test
    void theGateIgnoresPlaceholdersKeyNamesAndCode() {
        String text = String.join("\n",
                "password=${DB_PASS}",
                "password={{vault_pw}}",
                "token=$TOKEN",
                "secret=%APP_SECRET%",
                "password=<your-password>",
                "password: \"<your-password>\"",
                "password: null",
                "secret: true",
                "token: false",
                "password: none",
                "password: empty",
                "password=********",
                "password: password",
                "db.password: db.password",
                "Remember the password: none",
                "String password = request.getParameter(\"p\");",
                "this.password = password;",
                "for (String token : tokens) {",
                "fun login(pass: String) {",
                "Map<String, String> secret = new HashMap<>();",
                "PASSWORD = os.environ['X']",
                "password = getenv(\"PW\")",
                "password = config.get(\"pw\")",
                "password: !secret db_pw",
                "password = input()",
                "boolean secret = type == EntityType.SECRET;",
                "");
        assertEquals(text, mask(text), "nothing to mask and nothing for the gate");
    }

    @Test
    void noCredentialGateSwitchesOffOnlyThatRuleWithALoudWarning(@TempDir Path tmp) throws Exception {
        write(tmp.resolve("in/notes.txt"), "Remember the password=Prose#Pass4 today\n".getBytes(StandardCharsets.UTF_8));
        Run gated = main(tmp.resolve("in").toString(), tmp.resolve("out").toString());
        assertEquals(1, gated.status(), gated.all());
        assertTrue(gated.err().contains("Output verification failed"), gated.err());
        assertTrue(gated.err().contains("notes.txt:1"), gated.err());
        assertFalse(gated.all().contains("Prose#Pass4"), "the value is never printed");
        assertFalse(Files.exists(tmp.resolve("out")));

        Run off = main("--no-credential-gate", tmp.resolve("in").toString(), tmp.resolve("out2").toString());
        assertEquals(0, off.status(), off.all());
        assertTrue(off.err().contains("WARNING: ******** --no-credential-gate"), off.err());
        assertTrue(off.out().contains("Output verification: passed"), off.out());
        assertFalse(off.all().contains("Prose#Pass4"), "the value is never printed");
    }

    // --- 6. false positives ---

    @ParameterizedTest
    @ValueSource(strings = {
            "PASSWORD = os.environ['X']",
            "password = getenv(\"PW\")",
            "password = config.get(\"pw\")",
            "password: !secret db_pw",
            "password = input()",
            "DB_PASSWORD=System.getenv(\"PW\")",
            "password: process.env.DB_PW",
    })
    void expressionsAreNotMasked(String line) {
        assertEquals(List.of(), detect(line), line);
        assertEquals(line, mask(line));
    }

    @Test
    void panNeedsAnIssuedHolderTypeAndLowerCaseNeedsAKeyword() {
        assertNotDetected("String sku = \"HELXO1234X\";", EntityType.PAN); // X is not a holder type
        assertNotDetected("String code = \"ABCDE1234F\";", EntityType.PAN); // nor is D
        assertDetected("String pan = \"ABCPE1234F\";", EntityType.PAN, "ABCPE1234F");
        // HELLO1234X is well formed (L, local authority, is an issued holder type), so it stays a PAN.
        assertDetected("String sku = \"HELLO1234X\";", EntityType.PAN, "HELLO1234X");

        assertNotDetected("id abcpe1234f", EntityType.PAN);
        assertDetected("pan: abcpe1234f", EntityType.PAN, "abcpe1234f");
        assertDetected("customer PAN number\nabcpe1234f", EntityType.PAN, "abcpe1234f");
        assertNotDetected("company\nabcpe1234f", EntityType.PAN);
        assertNotDetected("pan: AbCpE1234f", EntityType.PAN);
    }

    @Test
    void oneMixedCasePanGetsOneReplacementInEachCase() {
        String out = mask("pan: abcpe1234f\nPAN ABCPE1234F\n");
        Matcher lower = Pattern.compile("pan: ([a-z0-9]{10})").matcher(out);
        Matcher upper = Pattern.compile("PAN ([A-Z0-9]{10})").matcher(out);
        assertTrue(lower.find() && upper.find(), out);
        assertEquals(upper.group(1).toLowerCase(), lower.group(1));
        assertNotEquals("ABCPE1234F", upper.group(1));
    }

    @Test
    void aBareCcCodeNeedsFiveDigitsOrACostCentreWord() {
        assertNotDetected("CC-2024 compliance", EntityType.COST_CENTRE);
        assertDetected("CC-4521 is our cost centre", EntityType.COST_CENTRE, "CC-4521");
        assertDetected("cost centre: FIN-2207", EntityType.COST_CENTRE, "FIN-2207");
        assertDetected("billing CC10245", EntityType.COST_CENTRE, "CC10245");
    }

    // --- 7. missing forms ---

    @Test
    void ifscIsDetectedByKeywordOrConfiguredBankPrefix() {
        assertDetected("ifsc: SBIN0004567", EntityType.IFSC, "SBIN0004567");
        assertDetected("IFSC Code\n\nHDFC0001234", EntityType.IFSC, "HDFC0001234");
        assertDetected("branch ICIC0001234", EntityType.IFSC, "ICIC0001234");
        assertNotDetected("code ABCD0123456", EntityType.IFSC);
        assertNotDetected("IFSC\n\n\nHDFC0001234", EntityType.IFSC); // three lines up is too far
    }

    @Test
    void ifscKeepsItsShapeCaseAndReservedZero() {
        String out = mask("branch ICIC0001A34 and icic0001a34\n");
        Matcher m = Pattern.compile("branch (\\S{11}) and (\\S{11})").matcher(out);
        assertTrue(m.find(), out);
        String upper = m.group(1);
        assertTrue(upper.matches("[A-Z]{4}0[0-9]{3}[A-Z][0-9]{2}"), upper);
        assertNotEquals("ICIC0001A34", upper);
        assertEquals(upper.toLowerCase(), m.group(2), "one IFSC, one replacement, the occurrence's case");
    }

    @Test
    void ifscBrandPrefixesComeFromTheConfig(@TempDir Path tmp) throws Exception {
        Path config = tmp.resolve("c.properties");
        Files.writeString(config, "ifsc.brand.prefixes=ZENB, QXBK\n");
        ScrambleConfig loaded = ScrambleConfig.load(config);
        assertEquals(List.of("ZENB", "QXBK"), loaded.ifscBrandPrefixes());
        assertEquals(List.of("ICIC"), ScrambleConfig.defaults().ifscBrandPrefixes());
        DetectionEngine engine = new DetectionEngine(loaded);
        assertTrue(engine.detect("branch ZENB0001234").stream().anyMatch(d -> d.type() == EntityType.IFSC));
        assertTrue(engine.detect("branch ICIC0001234").stream().noneMatch(d -> d.type() == EntityType.IFSC));
    }

    @Test
    void dotNetAddKeyPasswordIsMaskedAndItsKeyKept() {
        String line = "<add key=\"Password\" value=\"DotNet#Pass1\"/>";
        assertDetected(line, EntityType.SECRET, "DotNet#Pass1");
        String out = mask(line);
        assertFalse(out.contains("DotNet#Pass1"), out);
        assertTrue(out.startsWith("<add key=\"Password\" value=\""), out);
    }

    @Test
    void aadhaarWithMixedSeparatorsIsMaskedInTheSameLayout() {
        String aadhaar = DetectionEngineTest.validAadhaar("23456789012");
        String mixed = aadhaar.substring(0, 4) + " " + aadhaar.substring(4, 8) + "-" + aadhaar.substring(8);
        assertDetected("id: " + mixed, EntityType.AADHAAR, mixed);
        String out = mask("id: " + mixed);
        assertFalse(out.contains(mixed), out);
        assertTrue(out.matches("id: \\d{4} \\d{4}-\\d{4}"), out);
    }
}
