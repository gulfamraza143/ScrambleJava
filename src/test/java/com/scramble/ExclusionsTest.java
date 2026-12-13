package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Built-in exclusions, --strict, --include-binaries, the excluded-files report and the gate's sentence boundary. Synthetic data only. */
class ExclusionsTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final String KEY_BASE64 = Base64.getEncoder().encodeToString(KEY);
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final byte[] BINARY = {1, 0, 2, 0, 3, 0, 0, 0, 9, (byte) 0xFF};
    private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D};
    private static final byte[] ZIP = {'P', 'K', 3, 4, 0x14, 0, 0, 0, 8, 0, 0, 0};
    private static final String KEY_BODY = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfnSynthOnly\n/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n";
    private static final String KEY_BLOCK = "-----BEGIN RSA PRIVATE KEY-----\n" + KEY_BODY + "-----END RSA PRIVATE KEY-----\n";

    private static void write(Path file, byte[] content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.write(file, content);
    }

    private static void write(Path file, String content) throws Exception {
        write(file, content.getBytes(StandardCharsets.UTF_8));
    }

    private static MaskingJob job(MaskingJob.Options options) {
        return new MaskingJob(CONFIG, KEY, FixedMappings.empty(), options);
    }

    private static MaskingJob.Options skip() {
        return new MaskingJob.Options(false, List.of(), true, true);
    }

    /** Runs the command line; returns status and everything printed. */
    private record Cli(int status, String log) {
    }

    private static Cli cli(String... args) throws Exception {
        ByteArrayOutputStream log = new ByteArrayOutputStream();
        PrintStream ps = new PrintStream(log, true, StandardCharsets.UTF_8);
        int status = Main.run(args, KEY_BASE64, ps, ps);
        return new Cli(status, log.toString(StandardCharsets.UTF_8));
    }

    private static List<String> outputFiles(Path out) throws Exception {
        try (Stream<Path> s = Files.walk(out)) {
            return s.filter(Files::isRegularFile).map(p -> out.relativize(p).toString().replace('\\', '/')).sorted().toList();
        }
    }

    // --- folders: pruned at any depth, never opened ---

    @Test
    void prunedFoldersAreNeverOpenedAtAnyDepth(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve(".git/config"), "password = \"gitPass123\"\n");
        write(in.resolve(".git/objects/ab/cdef"), BINARY);
        write(in.resolve("node_modules/left-pad/index.js"), "module.exports = 1;\n");
        write(in.resolve("sub/.git/HEAD"), "ref: refs/heads/main\n");
        write(in.resolve("sub/node_modules/x/blob.bin"), BINARY);
        write(in.resolve("sub/deep/er/.venv/lib/site.py"), "x = 1\n");
        write(in.resolve("sub/Lib.java"), "class Lib {}\n");

        MaskingJob job = job(MaskingJob.Options.defaults());
        List<Path> visited = new ArrayList<>();
        List<Path> read = new ArrayList<>();
        job.visitSpy = visited::add;
        job.readSpy = read::add;
        Path out = tmp.resolve("out");
        MaskingJob.Summary summary = job.run(in, out);

        Path realIn = in.toRealPath();
        List<Path> pruned = List.of(".git", "node_modules", "sub/.git", "sub/node_modules", "sub/deep/er/.venv").stream()
                .map(realIn::resolve).toList();
        for (Path p : visited) {
            for (Path folder : pruned) {
                assertFalse(p.startsWith(folder) && !p.equals(folder), "visited inside a pruned folder: " + p);
            }
        }
        assertEquals(List.of(realIn.resolve("App.java"), realIn.resolve("sub/Lib.java")), read, "only kept files are read");
        assertEquals(List.of(".git/", "sub/.git/"), summary.exclusions().paths(Exclusions.Reason.VERSION_CONTROL));
        assertEquals(List.of("node_modules/", "sub/deep/er/.venv/", "sub/node_modules/"),
                summary.exclusions().paths(Exclusions.Reason.DEPENDENCY_FOLDER));
        assertEquals(List.of("App.java", "sub/Lib.java"), outputFiles(out));
        assertTrue(summary.unprocessableFiles().isEmpty(), "the binaries inside pruned folders never stop the job");
    }

    @Test
    void buildOutputIsExcludedOnlyBesideABuildFile(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("pom.xml"), "<project/>\n");
        write(in.resolve("build/generated.txt"), "generated\n");
        write(in.resolve("target/classes/App.class"), BINARY);
        write(in.resolve("src/main/java/com/acme/build/Builder.java"), "package com.acme.build;\n// ICICI builder\nclass Builder {}\n");
        write(in.resolve("src/main/java/com/acme/out/Writer.java"), "class Writer {}\n");
        // Node: dist beside package.json is output, but bin/cli.js is source.
        write(in.resolve("web/package.json"), "{\"name\":\"web\"}\n");
        write(in.resolve("web/bin/cli.js"), "console.log('hi');\n");
        write(in.resolve("web/dist/bundle.js"), "var x;\n");
        // .NET and Eclipse: bin and obj beside a project file.
        write(in.resolve("net/App.csproj"), "<Project/>\n");
        write(in.resolve("net/bin/Debug/App.dll"), BINARY);
        write(in.resolve("net/obj/project.assets.json"), "{}\n");
        write(in.resolve("ecl/.project"), "<projectDescription/>\n");
        write(in.resolve("ecl/bin/Foo.txt"), "x\n");
        write(in.resolve("plain/bin/run.sh"), "echo hi\n");

        MaskingJob job = job(MaskingJob.Options.defaults());
        Path out = tmp.resolve("out");
        MaskingJob.Summary summary = job.run(in, out);

        assertEquals(List.of("build/", "ecl/bin/", "net/bin/", "net/obj/", "target/", "web/dist/"),
                summary.exclusions().paths(Exclusions.Reason.BUILD_OUTPUT));
        String builder = Files.readString(out.resolve("src/main/java/com/acme/build/Builder.java"));
        assertFalse(builder.contains("ICICI"), "the source package named build is kept and masked: " + builder);
        assertTrue(Files.exists(out.resolve("src/main/java/com/acme/out/Writer.java")));
        assertTrue(Files.exists(out.resolve("web/bin/cli.js")), "a Node project's bin/ is source");
        assertTrue(Files.exists(out.resolve("plain/bin/run.sh")), "bin/ without a project file is kept");
        assertFalse(Files.exists(out.resolve("build")) || Files.exists(out.resolve("target"))
                || Files.exists(out.resolve("net/bin")) || Files.exists(out.resolve("net/obj")));
    }

    // --- files by name ---

    @Test
    void systemMetadataAndCompiledFilesAreExcludedByName(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve(".DS_Store"), BINARY);
        write(in.resolve("src/._foo.java"), BINARY);
        write(in.resolve("__MACOSX/src/._App.java"), BINARY);
        write(in.resolve("img/Thumbs.db"), BINARY);
        write(in.resolve("lib/a.jar"), ZIP);
        write(in.resolve("App.class"), BINARY);
        write(in.resolve("native/x.so"), BINARY);
        write(in.resolve("py/m.pyc"), BINARY);

        MaskingJob job = job(MaskingJob.Options.defaults());
        List<Path> read = new ArrayList<>();
        job.readSpy = read::add;
        Path out = tmp.resolve("out");
        MaskingJob.Summary summary = job.run(in, out);

        assertEquals(List.of(".DS_Store", "__MACOSX/", "img/Thumbs.db", "src/._foo.java"),
                summary.exclusions().paths(Exclusions.Reason.SYSTEM_METADATA));
        assertEquals(List.of("App.class", "lib/a.jar", "native/x.so", "py/m.pyc"),
                summary.exclusions().paths(Exclusions.Reason.COMPILED));
        assertEquals(1, read.size(), read.toString());
        assertEquals(List.of("App.java"), outputFiles(out));
    }

    @Test
    void keysAndCertificatesAreNeverOpenedOrCopiedButAKeyInsideYamlIsMasked(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("server.key"), KEY_BLOCK);
        write(in.resolve("ca.pem"), "-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n");
        write(in.resolve("home/.ssh/id_rsa"), KEY_BLOCK);
        write(in.resolve("conf/certs/store.jks"), BINARY);
        write(in.resolve("deploy.yml"), "tls:\n  key: |\n" + KEY_BLOCK.indent(4));

        MaskingJob job = job(MaskingJob.Options.defaults());
        List<Path> read = new ArrayList<>();
        job.readSpy = read::add;
        Path out = tmp.resolve("out");
        MaskingJob.Summary summary = job.run(in, out);

        assertEquals(List.of("ca.pem", "conf/certs/store.jks", "home/.ssh/id_rsa", "server.key"),
                summary.exclusions().paths(Exclusions.Reason.KEYS_AND_CERTIFICATES));
        assertEquals(List.of(in.toRealPath().resolve("deploy.yml")), read, "keys are never opened");
        assertEquals(List.of("deploy.yml"), outputFiles(out));
        String yml = Files.readString(out.resolve("deploy.yml"));
        assertFalse(yml.contains("MIIEowIBAAKCAQEA0Z3VS5JJcds3xfnSynthOnly"), "the key block in deploy.yml is masked");
        assertTrue(summary.exclusions().describe(Exclusions.SUMMARY_LIMIT).contains("keys and certificates: 4"));

        // --strict stops the job for a .pem, writing nothing; the same tree without --strict succeeds.
        Path pemOnly = tmp.resolve("in2");
        write(pemOnly.resolve("App.java"), "class App {}\n");
        write(pemOnly.resolve("ca.pem"), "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        Cli strict = cli("--strict", pemOnly.toString(), tmp.resolve("o1").toString());
        assertEquals(1, strict.status(), strict.log());
        assertTrue(strict.log().contains("ca.pem"), strict.log());
        assertFalse(Files.exists(tmp.resolve("o1")));
        // Changed: the sibling list of original paths is now written when --strict stops the job, so the sanitised
        // names on the console can be traced; it stays outside the (absent) output folder and holds no contents.
        Path strictReport = Exclusions.reportFile(tmp.resolve("o1").toAbsolutePath());
        assertTrue(Files.readString(strictReport).contains("ca.pem"));
        assertFalse(Files.readString(strictReport).contains("MIIB"), "paths only, never contents");
        assertEquals(0, cli(pemOnly.toString(), tmp.resolve("o2").toString()).status());
    }

    @Test
    void strictNeverStopsForFoldersMetadataOrCompiledFilesButStopsForUnprocessableFiles(@TempDir Path tmp)
            throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve(".git/config"), "x\n");
        write(in.resolve(".DS_Store"), BINARY);
        write(in.resolve("App.class"), BINARY);
        assertEquals(0, cli("--strict", in.toString(), tmp.resolve("o1").toString()).status());

        write(in.resolve("x.dat"), BINARY);
        Cli strict = cli("--strict", "--skip-unprocessable", in.toString(), tmp.resolve("o2").toString());
        assertEquals(1, strict.status(), "--strict overrides --skip-unprocessable");
        assertTrue(strict.log().contains("x.dat (binary)"), strict.log());
        assertFalse(Files.exists(tmp.resolve("o2")));
    }

    // --- not excluded by name ---

    @Test
    void textUnderLookAlikeNamesIsScannedAndARealBinaryFollowsTheUnprocessableRule(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("db/schema.sql"), "INSERT INTO u VALUES ('ravi.k@mailbox-synth.in');\n");
        write(in.resolve("ci/build.yml"), "notify: ravi.k@mailbox-synth.in\n");
        write(in.resolve("Dockerfile"), "ENV ADMIN=ravi.k@mailbox-synth.in\n");
        write(in.resolve("backup.dump"), "db.password=DumpPass#2024\n");
        write(in.resolve("logo.svg"), "<svg><title>ICICI</title></svg>\n");
        write(in.resolve("x.dat"), BINARY);

        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> job(MaskingJob.Options.defaults()).run(in, tmp.resolve("o1")));
        assertTrue(e.getMessage().contains("x.dat (binary)"), e.getMessage());
        assertFalse(Files.exists(tmp.resolve("o1")));

        Path out = tmp.resolve("o2");
        MaskingJob.Summary summary = job(skip()).run(in, out);
        assertEquals(List.of("x.dat (binary)"), summary.unprocessableFiles());
        assertTrue(summary.exclusions().isEmpty(), summary.exclusions().byReason().toString());
        for (String f : List.of("db/schema.sql", "ci/build.yml", "Dockerfile", "backup.dump", "logo.svg")) {
            String text = Files.readString(out.resolve(f));
            assertFalse(text.contains("ravi.k@") || text.contains("DumpPass#2024") || text.contains("ICICI"), f + ": " + text);
        }
        assertFalse(Files.exists(out.resolve("x.dat")));
    }

    @Test
    void imagesPdfsOfficeFilesAndArchivesStopTheJobByTheExistingRule(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve("img/logo.png"), PNG);
        write(in.resolve("doc/guide.pdf"), "%PDF-1.4\n1 0 obj\n".getBytes(StandardCharsets.ISO_8859_1));
        write(in.resolve("doc/plan.docx"), ZIP);
        write(in.resolve("dist.zip"), ZIP);

        MaskingJob.UnprocessableFilesException e = assertThrows(MaskingJob.UnprocessableFilesException.class,
                () -> job(MaskingJob.Options.defaults()).run(in, tmp.resolve("o1")));
        for (String f : List.of("img/logo.png", "doc/guide.pdf", "doc/plan.docx", "dist.zip")) {
            assertTrue(e.getMessage().contains(f + " (binary)"), e.getMessage());
        }
        assertFalse(Files.exists(tmp.resolve("o1")));

        MaskingJob.Summary summary = job(skip()).run(in, tmp.resolve("o2"));
        assertEquals(List.of("dist.zip (binary)", "doc/guide.pdf (binary)", "doc/plan.docx (binary)", "img/logo.png (binary)"),
                summary.unprocessableFiles());
        assertEquals(List.of("App.java"), outputFiles(tmp.resolve("o2")));
        assertTrue(summary.exclusions().isEmpty(), "not excluded by name");
    }

    // --- --include-binaries ---

    @Test
    void includeBinariesCopiesNamedTypesAndRefusesArchivesAndOfficeFiles(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve("img/logo.png"), PNG);
        write(in.resolve("certs/server.key"), KEY_BLOCK);
        write(in.resolve("certs/client.p12"), BINARY);

        Cli ok = cli("--include-binaries", "*.png,*.key,*.p12", in.toString(), tmp.resolve("o1").toString());
        assertEquals(0, ok.status(), ok.log());
        assertArrayEquals(PNG, Files.readAllBytes(tmp.resolve("o1/img/logo.png")), "copied unchanged");
        assertFalse(Files.exists(tmp.resolve("o1/certs")), "keys and keystores are never copied by it");

        for (String glob : List.of("*.zip", "*.docx", "**/*.XLSX", "*.Zip", "*", "assets/**", "*.{png")) {
            for (String flag : List.of("--include-binaries", "--allow-binaries")) {
                Path o = tmp.resolve("refused-" + Math.abs((glob + flag).hashCode()));
                Cli refused = cli(flag, glob, in.toString(), o.toString());
                assertEquals(2, refused.status(), glob + ": " + refused.log());
                assertTrue(refused.log().contains("ERROR: --include-binaries refuses \"" + glob + "\""), refused.log());
                assertFalse(Files.exists(o));
            }
        }
        assertTrue(cli("--include-binaries", "*.zip", in.toString(), tmp.resolve("o2").toString()).log()
                .contains("it would copy .zip files"));
        assertTrue(cli("--include-binaries", "*.docx", in.toString(), tmp.resolve("o3").toString()).log()
                .contains("it would copy .docx files"));
        assertThrows(IllegalArgumentException.class,
                () -> job(new MaskingJob.Options(false, List.of("*.zip"), false, true)));
    }

    // --- the report, the summary and the dry run ---

    @Test
    void theFullListGoesToASiblingFileAndConsolePathsAreSanitised(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("README.md"), "Contact ravi.k@mailbox-synth.in\n");
        write(in.resolve("certs/ravi.k@mailbox-synth.in/client.pem"),
                "-----BEGIN CERTIFICATE-----\nSECRETCERTBODY\n-----END CERTIFICATE-----\n");
        write(in.resolve("certs/icici-prod.pem"), "x\n");
        write(in.resolve("com/icici/node_modules/a.js"), "x\n");
        for (int i = 0; i < 205; i++) {
            write(in.resolve(String.format("classes/C%03d.class", i)), BINARY);
        }
        Path out = tmp.resolve("out");

        // The dry run prints the same section and writes nothing.
        Cli dry = cli("--dry-run", in.toString(), out.toString());
        assertEquals(0, dry.status(), dry.log());
        assertTrue(dry.log().contains("compiled files: 205"), dry.log());
        assertFalse(Files.exists(out) || Files.exists(Exclusions.reportFile(out)), "the dry run writes nothing");

        Cli run = cli(in.toString(), out.toString());
        assertEquals(0, run.status(), run.log());
        String log = run.log();
        assertTrue(log.contains("Excluded (not read, not masked, not copied): 208"), log);
        assertTrue(log.contains("compiled files: 205\n    classes/C000.class"), log);
        assertTrue(log.contains("    classes/C199.class\n    and 5 more\n"), log);
        assertFalse(log.contains("classes/C200.class"), "at most 200 paths per reason");
        Path report = tmp.resolve("out-excluded-files.txt");
        assertTrue(log.contains(report.toString()) && log.contains("SENSITIVE"), log);
        for (String console : List.of(log, dry.log())) {
            assertFalse(console.contains("ravi.k@") || console.toLowerCase().contains("icici"),
                    "console paths are sanitised: " + console);
        }
        assertTrue(log.contains("certs/[BRAND]-prod.pem"), "a value seen only in an excluded path is shown by type: " + log);

        String full = Files.readString(report);
        assertTrue(full.contains("certs/ravi.k@mailbox-synth.in/client.pem") && full.contains("com/icici/node_modules/")
                && full.contains("classes/C204.class"), "the full list of original paths");
        assertFalse(full.contains("SECRETCERTBODY"), "paths only, never contents");
        assertEquals(List.of("README.md"), outputFiles(out), "nothing about excluded files inside the output");
    }

    @Test
    void aValueAlsoFoundInAKeptFileShowsItsRealReplacement(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("README.md"), "Contact ravi.k@mailbox-synth.in\n");
        write(in.resolve("certs/ravi.k@mailbox-synth.in/client.pem"), "x\n");
        MaskingJob job = job(MaskingJob.Options.defaults());
        MaskingJob.Summary summary = job.run(in, tmp.resolve("out"));
        String replacement = job.mapper().replacementFor(EntityType.EMAIL, "ravi.k@mailbox-synth.in");
        assertTrue(summary.exclusions().describe(Exclusions.SUMMARY_LIMIT).contains("certs/" + replacement + "/client.pem"),
                summary.exclusions().describe(Exclusions.SUMMARY_LIMIT));
        assertEquals(tmp.toRealPath().resolve("out-excluded-files.txt"), summary.excludedReport());
    }

    @Test
    void noDefaultExcludesWarnsAtStartAndEndAndUserExcludesStillApply(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(in.resolve("node_modules/a/index.js"), "module.exports = 1;\n");
        write(in.resolve("server.key"), KEY_BLOCK);
        write(in.resolve("gen/x.txt"), "x\n");

        Cli run = cli("--no-default-excludes", "--exclude", "gen/**", in.toString(), tmp.resolve("out").toString());
        assertEquals(0, run.status(), run.log());
        String log = run.log();
        assertTrue(log.startsWith("WARNING: ******** --no-default-excludes"), log);
        assertTrue(log.stripTrailing().endsWith("Keys and certificates stay excluded. ********"), log);
        assertTrue(Files.exists(tmp.resolve("out/node_modules/a/index.js")), "built-in list off");
        assertFalse(Files.exists(tmp.resolve("out/server.key")), "keys stay excluded");
        assertFalse(Files.exists(tmp.resolve("out/gen")), "user excludes still apply");
        assertTrue(log.contains("  user --exclude / default.excludes: 1\n    gen/\n"), log);
    }

    @Test
    void symlinksAreStillListedAndNeverFollowed(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        write(in.resolve("App.java"), "class App {}\n");
        write(tmp.resolve("outside/id_rsa"), KEY_BLOCK);
        Files.createSymbolicLink(in.resolve("id_rsa"), tmp.resolve("outside/id_rsa"));
        Files.createSymbolicLink(in.resolve("node_modules"), tmp.resolve("outside"));
        MaskingJob.Summary summary = job(MaskingJob.Options.defaults()).run(in, tmp.resolve("out"));
        assertEquals(List.of("id_rsa", "node_modules"), summary.symlinks());
        assertEquals(List.of("App.java"), outputFiles(tmp.resolve("out")));
    }

    // --- gate boundary at the end of a sentence ---

    @Test
    void theGateFindsAKnownIpOrEmailBeforeASentenceFullStop() {
        String ip = "10.0.0.1";
        assertTrue(MaskingJob.addressBoundaries("at 10.0.0.1.", 3, 3 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("at 10.0.0.1. Next", 3, 3 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("at 10.0.0.1.\n", 3, 3 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("(10.0.0.1.)", 1, 1 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("\"10.0.0.1.\"", 1, 1 + ip.length(), false));
        assertFalse(MaskingJob.addressBoundaries("10.0.0.1.5", 0, ip.length(), false));
        assertFalse(MaskingJob.addressBoundaries("10.0.0.1.x", 0, ip.length(), false));
        String email = "a@b.in";
        assertTrue(MaskingJob.addressBoundaries("write to a@b.in.", 9, 9 + email.length(), true));
        assertTrue(MaskingJob.addressBoundaries("write to a@b.in.]", 9, 9 + email.length(), true));
        assertFalse(MaskingJob.addressBoundaries("a@b.in.com", 0, email.length(), true));

        // Through the gate: detection skips the IP in a version line and the email after mailto:, so only the gate's
        // search for known originals finds them; the full stop after them no longer hides them.
        Map<String, String> ips = new LinkedHashMap<>();
        ips.put("a.properties", "host.ip=10.20.30.40\n");
        ips.put("b.xml", "<project>\n<version>10.20.30.40.</version>\n");
        MaskingJob.VerificationFailedException e = assertThrows(MaskingJob.VerificationFailedException.class,
                () -> new MaskingJob(CONFIG, KEY).mask(ips));
        assertTrue(e.getMessage().contains("b.xml:2"), e.getMessage());

        Map<String, String> emails = new LinkedHashMap<>();
        emails.put("a.properties", "contact=asha.k@mailbox-synth.in\n");
        emails.put("b.html", "<p>\nwrite to mailto:asha.k@mailbox-synth.in.\n");
        e = assertThrows(MaskingJob.VerificationFailedException.class, () -> new MaskingJob(CONFIG, KEY).mask(emails));
        assertTrue(e.getMessage().contains("b.html:2"), e.getMessage());

        Map<String, String> clean = new LinkedHashMap<>();
        clean.put("a.properties", "host.ip=10.0.0.1\n");
        clean.put("b.txt", "<version>10.0.0.1.5</version>\n");
        assertEquals("<version>10.0.0.1.5</version>\n", new MaskingJob(CONFIG, KEY).mask(clean).get("b.txt"));
    }
}
