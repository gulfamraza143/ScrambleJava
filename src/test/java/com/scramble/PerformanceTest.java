package com.scramble;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Timed runs on large synthetic trees. Skipped unless -Dscramble.perf=true; run with
 * {@code mvn test -Dtest=PerformanceTest -Dscramble.perf=true -DargLine=-Xmx2g}. Synthetic data only.
 */
class PerformanceTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;
    private static final int FILES = 20_000;
    private static final long TOTAL_BYTES = 50_700_000L;

    private static void enabled() {
        assumeTrue(Boolean.getBoolean("scramble.perf"), "set -Dscramble.perf=true to run");
    }

    /** One synthetic source file of exactly {@code size} bytes holding a few detectable synthetic values. */
    private static byte[] source(int i, int size) {
        StringBuilder b = new StringBuilder(size + 200);
        b.append("package com.synth.m").append(i % 50).append(";\n\n");
        b.append("/** contact: user").append(i % 2000).append("@mailbox-synth.in */\n");
        b.append("class C").append(i).append(" {\n");
        b.append("    String host = \"10.").append(i % 7).append('.').append(i % 200).append('.').append(i % 250 + 1).append("\";\n");
        if (i % 4 == 0) {
            b.append("    String password = \"SynthPass").append(i % 500).append("x\";\n");
        }
        if (i % 10 == 0) {
            b.append("    // ICICI integration\n");
        }
        int n = 0;
        while (b.length() < size - 2) {
            b.append("    int field").append(n++).append(" = ").append(n * 31 % 997).append(";\n");
        }
        b.setLength(size - 2);
        b.append("}\n");
        return b.toString().getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void twentyThousandFilesOf50Point7MegabytesFinishInUnder150Seconds(@TempDir Path tmp) throws Exception {
        enabled();
        Path in = tmp.resolve("in");
        int base = (int) (TOTAL_BYTES / FILES);
        long remainder = TOTAL_BYTES - (long) base * FILES;
        long written = 0;
        for (int i = 0; i < FILES; i++) {
            Path f = in.resolve("mod" + (i % 40) + "/src/main/java/com/synth/m" + (i % 50) + "/C" + i + ".java");
            Files.createDirectories(f.getParent());
            byte[] bytes = source(i, base + (i < remainder ? 1 : 0));
            Files.write(f, bytes);
            written += bytes.length;
        }
        assertEquals(TOTAL_BYTES, written);

        long start = System.nanoTime();
        MaskingJob.Summary summary = new MaskingJob(CONFIG, KEY).run(in, tmp.resolve("out"));
        double seconds = (System.nanoTime() - start) / 1e9;
        System.out.printf("PERF 20000 files / %.1f MB: %.2f s (max heap %d MB)%n", written / 1e6, seconds,
                Runtime.getRuntime().maxMemory() >> 20);
        assertEquals(FILES, summary.textFiles());
        assertTrue(seconds < 150, "took " + seconds + " s");
    }

    @Test
    void nodeModulesAndGitOf50000FilesEachDoNotSlowTheJob(@TempDir Path tmp) throws Exception {
        enabled();
        Path plain = tmp.resolve("plain");
        Path heavy = tmp.resolve("heavy");
        for (int i = 0; i < 1_000; i++) {
            byte[] bytes = source(i, 2_000);
            for (Path root : new Path[]{plain, heavy}) {
                Path f = root.resolve("src/m" + (i % 20) + "/C" + i + ".java");
                Files.createDirectories(f.getParent());
                Files.write(f, bytes);
            }
        }
        Files.writeString(heavy.resolve("package.json"), "{\"name\":\"synth\"}\n");
        Files.writeString(plain.resolve("package.json"), "{\"name\":\"synth\"}\n");
        byte[] tiny = "module.exports = 1;\n".getBytes(StandardCharsets.US_ASCII);
        byte[] object = {0x78, 0x01, 0, 0, 1, 0, (byte) 0xFF};
        for (int i = 0; i < 50_000; i++) {
            Path nm = heavy.resolve("node_modules/pkg" + (i / 100) + "/f" + i + ".js");
            Path git = heavy.resolve(".git/objects/" + String.format("%02x", i % 256) + "/o" + i);
            Files.createDirectories(nm.getParent());
            Files.createDirectories(git.getParent());
            Files.write(nm, tiny);
            Files.write(git, object);
        }

        double[] plainTimes = new double[3];
        double[] heavyTimes = new double[3];
        new MaskingJob(CONFIG, KEY).run(plain, tmp.resolve("warmup")); // JIT warm-up, not timed
        for (int r = 0; r < 3; r++) {
            plainTimes[r] = time(plain, tmp.resolve("p" + r));
            heavyTimes[r] = time(heavy, tmp.resolve("h" + r));
        }
        Arrays.sort(plainTimes);
        Arrays.sort(heavyTimes);
        System.out.printf("PERF 1000 files: without node_modules/.git %s s, with 2 x 50000 files %s s (medians %.3f / %.3f)%n",
                Arrays.toString(plainTimes), Arrays.toString(heavyTimes), plainTimes[1], heavyTimes[1]);
        // Pruned folders cost one directory entry each; allow for timer noise only.
        assertTrue(heavyTimes[1] <= plainTimes[1] * 1.25 + 0.25,
                "with node_modules/.git " + heavyTimes[1] + " s vs " + plainTimes[1] + " s without");
    }

    private static double time(Path in, Path out) throws Exception {
        long start = System.nanoTime();
        MaskingJob.Summary summary = new MaskingJob(CONFIG, KEY).run(in, out);
        assertEquals(1_001, summary.textFiles()); // 1,000 sources and package.json
        return (System.nanoTime() - start) / 1e9;
    }
}
