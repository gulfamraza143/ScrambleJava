package com.scramble;

import java.io.PrintStream;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Command line: {@code Main [options] <input-dir> <output-dir> [config.properties]}.
 *
 * <p>Options: {@code --mappings <file>} fixed replacements (scramble-mappings.properties); {@code --dry-run} pass 1
 * only, writes nothing and prints per-entry hit counts; {@code --allow-existing-replacements} proceed when a fixed
 * replacement already occurs in the input; {@code --allow-binaries <glob,glob>} copy those binary files unchanged;
 * {@code --skip-unprocessable} leave unprocessable files out instead of failing; {@code --exclude <glob,glob>} leave
 * out files and folders whose relative path matches (added to the config's default.excludes; each one is listed); {@code --no-verify} skip the output
 * gate (debugging only); {@code --ephemeral-key} run without SCRAMBLE_KEY; {@code --strict-secrets} fail, writing
 * nothing, when a secret too short to be propagated is found (by default it is a warning, listed in warnings.txt);
 * {@code --no-credential-gate} switch off only the gate's leftover key=value credential rule (debugging only);
 * {@code --include-binaries <glob,glob>} (alias of --allow-binaries) copy those binary files unchanged, refusing
 * archives and Office files (exit 2); {@code --strict} fail, writing nothing, when a key or certificate is excluded or
 * a file is unprocessable; {@code --no-default-excludes} switch off the built-in exclusions (keys and certificates
 * stay excluded).
 *
 * <p>Version-control, dependency, tool and build-output folders, system metadata, compiled files, keys and
 * certificates are left out by name, at any depth, without being opened. The summary lists them by reason; the full
 * list of their original paths is written to "&lt;output&gt;-excluded-files.txt" beside the output folder (sensitive).
 *
 * <p>The HMAC key comes from the environment variable SCRAMBLE_KEY (Base64, at least 32 bytes), so a job can be
 * reproduced and restored. Without it the job fails, unless {@code --ephemeral-key} is given: then a fresh random key
 * is used and discarded, and restoration is impossible. A dry run needs no key. Nothing printed here
 * contains an original value, and nothing from the mappings file is printed beyond counts, section names and line
 * numbers.
 */
public class Main {

    private static final String USAGE = "Usage: Main [--mappings <file>] [--dry-run] [--allow-existing-replacements]"
            + " [--include-binaries|--allow-binaries <glob,glob>] [--exclude <glob,glob>] [--skip-unprocessable]"
            + " [--no-verify] [--ephemeral-key] [--strict-secrets] [--no-credential-gate] [--strict]"
            + " [--no-default-excludes]"
            + " <input-dir> <output-dir> [config.properties]";
    private static final int MIN_KEY_BYTES = 32;
    private static final int TOP_STRICT = 10;

    public static void main(String[] args) throws Exception {
        int status = run(args, System.out, System.err);
        if (status != 0) {
            System.exit(status);
        }
    }

    static int run(String[] args, PrintStream out, PrintStream err) throws Exception {
        return run(args, System.getenv("SCRAMBLE_KEY"), out, err);
    }

    private static final String NO_DEFAULT_EXCLUDES_WARNING = "WARNING: ******** --no-default-excludes: the built-in"
            + " exclusions are OFF. Version control (.git ...), dependency and build folders, system metadata and"
            + " compiled files are read and, if unprocessable, stop the job. Keys and certificates stay excluded."
            + " ********";

    /** {@code envKey} is the value of SCRAMBLE_KEY (null when unset); a parameter so tests need no environment. */
    static int run(String[] args, String envKey, PrintStream out, PrintStream err) throws Exception {
        boolean[] warned = {false};
        try {
            return run(args, envKey, out, err, warned);
        } finally {
            if (warned[0]) {
                err.println(NO_DEFAULT_EXCLUDES_WARNING);
            }
        }
    }

    /** Sets {@code warned[0]} once the --no-default-excludes warning was printed, so it is repeated at the end. */
    private static int run(String[] args, String envKey, PrintStream out, PrintStream err, boolean[] warned)
            throws Exception {
        List<String> positional = new ArrayList<>();
        Path mappingsFile = null;
        boolean dryRun = false;
        boolean allowExisting = false;
        List<String> allowBinaries = List.of();
        List<String> excludes = List.of();
        boolean skipUnprocessable = false;
        boolean verify = true;
        boolean ephemeralKey = false;
        boolean strictSecrets = false;
        boolean credentialGate = true;
        boolean strict = false;
        boolean noDefaultExcludes = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--mappings", "--allow-binaries", "--include-binaries", "--exclude" -> {
                    if (i + 1 == args.length) {
                        err.println(USAGE);
                        return 2;
                    }
                    if (args[i].equals("--mappings")) {
                        mappingsFile = Path.of(args[++i]);
                    } else if (args[i].equals("--exclude")) {
                        excludes = Arrays.stream(args[++i].split(",")).map(String::strip).filter(g -> !g.isEmpty()).toList();
                    } else {
                        allowBinaries = Arrays.stream(args[++i].split(",")).map(String::strip).filter(g -> !g.isEmpty()).toList();
                    }
                }
                case "--dry-run" -> dryRun = true;
                case "--allow-existing-replacements" -> allowExisting = true;
                case "--skip-unprocessable" -> skipUnprocessable = true;
                case "--no-verify" -> verify = false;
                case "--ephemeral-key" -> ephemeralKey = true;
                case "--strict-secrets" -> strictSecrets = true;
                case "--no-credential-gate" -> credentialGate = false;
                case "--strict" -> strict = true;
                case "--no-default-excludes" -> noDefaultExcludes = true;
                default -> {
                    if (args[i].startsWith("--")) {
                        err.println(USAGE);
                        return 2;
                    }
                    positional.add(args[i]);
                }
            }
        }
        if (positional.size() < 2 || positional.size() > 3) {
            err.println(USAGE);
            return 2;
        }
        String refused = MaskingJob.refusedBinaryGlob(allowBinaries);
        if (refused != null) {
            err.println("ERROR: " + refused);
            return 2;
        }
        if (noDefaultExcludes) {
            err.println(NO_DEFAULT_EXCLUDES_WARNING);
            warned[0] = true;
        }
        ScrambleConfig config;
        try {
            config = positional.size() == 3 ? ScrambleConfig.load(Path.of(positional.get(2))) : ScrambleConfig.defaults();
        } catch (IllegalArgumentException e) {
            // Config messages name the key (and an employee.id.patterns entry by index), never a configured value.
            err.println("ERROR: config: " + e.getMessage());
            return 1;
        }

        FixedMappings mappings = FixedMappings.empty();
        if (mappingsFile != null) {
            try {
                mappings = FixedMappings.load(mappingsFile);
            } catch (IllegalArgumentException e) {
                err.println("ERROR: " + e.getMessage());
                return 1;
            }
            out.printf("Fixed mappings: %d brands, %d projects, %d domains, %d random-host domains%n",
                    mappings.count(FixedMappings.Section.BRANDS), mappings.count(FixedMappings.Section.PROJECTS),
                    mappings.count(FixedMappings.Section.DOMAINS), mappings.randomDomains().size());
        }
        MaskingJob.Options options = new MaskingJob.Options(allowExisting, allowBinaries, skipUnprocessable, verify, excludes,
                strictSecrets, credentialGate, strict, noDefaultExcludes);

        if (dryRun) { // writes nothing and allocates nothing, so no key is needed
            MaskingJob job = new MaskingJob(config, randomKey(), mappings, options);
            return printDryRun(job.dryRun(Path.of(positional.get(0))), Path.of(positional.get(1)), mappings, options,
                    out, err);
        }

        byte[] key = key(envKey, ephemeralKey, err);
        if (key == null) {
            return 1;
        }
        if (!verify) {
            err.println("WARNING: ******** --no-verify: the output is NOT checked for remaining sensitive values."
                    + " Use only for debugging; never share this output. ********");
        }
        if (!credentialGate && verify) {
            err.println("WARNING: ******** --no-credential-gate: key=value credentials left in the output are NOT checked."
                    + " Use only for debugging; never share this output. ********");
        }
        MaskingJob.Summary summary;
        try {
            summary = new MaskingJob(config, key, mappings, options).run(Path.of(positional.get(0)), Path.of(positional.get(1)));
        } catch (MaskingJob.ExistingReplacementsException | MaskingJob.UnprocessableFilesException
                 | MaskingJob.VerificationFailedException | MaskingJob.ShortSecretsException
                 | MaskingJob.PathCollisionException | MaskingJob.MappingsConflictException e) {
            // Every message here names sanitised paths, entry lines or counts only, never a value.
            err.println("ERROR: " + e.getMessage());
            return 1;
        } catch (GlobalValueMapper.ValueSpaceExhaustedException e) {
            // The type only: the exception never carries a value, and none is printed here.
            err.println("ERROR: no unique replacement left for entity type " + e.type() + "; the value space is exhausted");
            return 1;
        }
        if (!summary.existingReplacements().isEmpty()) {
            err.println("WARNING: " + MaskingJob.describeExistingReplacements(mappings, summary.existingReplacements()));
        }
        printInventory(summary.exclusions(), summary.excludedReport(), summary.symlinks(), out);
        if (!summary.unprocessableFiles().isEmpty()) {
            out.println("WARNING: left out of the output (--skip-unprocessable): "
                    + MaskingJob.describeUnprocessable(summary.unprocessableFiles()));
        }
        if (summary.unprocessedReport() != null) {
            out.println("Original paths of unprocessable files and symlinks (paths only, never contents): "
                    + summary.unprocessedReport());
            out.println("  SENSITIVE: keep that file private; it is outside the output folder and must not be"
                    + " shared with it.");
        }

        out.println("Text files sanitized: " + summary.textFiles());
        out.println("Replacements (occurrences / distinct values):");
        for (Map.Entry<EntityType, Integer> e : summary.occurrences().entrySet()) {
            out.printf("  %-16s %-20s %6d / %d%n", e.getKey().category(), e.getKey(), e.getValue(),
                    summary.distinctValues().getOrDefault(e.getKey(), 0));
        }
        if (!summary.binaryFiles().isEmpty()) {
            out.println("WARNING: binary files copied unchanged (--include-binaries); review them:");
            summary.binaryFiles().forEach(p -> out.println("  " + p));
        }
        if (summary.verified()) {
            out.println("Output verification: passed");
        } else {
            err.println("WARNING: ******** output NOT verified (--no-verify) ********");
        }
        if (!summary.shortSecrets().isEmpty()) {
            out.println("WARNING: " + MaskingJob.describeShortSecrets(summary.shortSecrets(), MaskingJob.SHORT_SECRET_LINES));
            out.println("  These are masked where found but not searched for elsewhere; full list (paths and line"
                    + " numbers only): " + summary.warningsFile() + ". Use --strict-secrets to make this an error.");
        }
        return 0;
    }

    /**
     * The Excluded section (sanitised paths, at most {@link Exclusions#SUMMARY_LIMIT} per reason) and the symlinks.
     * {@code report} is the sibling file with the full list; null in a dry run, which writes nothing.
     */
    private static void printInventory(Exclusions exclusions, Path report, List<String> symlinks, PrintStream out) {
        if (!exclusions.isEmpty()) {
            out.println(exclusions.describe(Exclusions.SUMMARY_LIMIT));
            if (report != null) {
                out.println("  Full list of excluded paths (original, unsanitised names; paths only, never contents): "
                        + report);
                out.println("  SENSITIVE: keep that file private; it is outside the output folder and must not be"
                        + " shared with it.");
            }
        }
        if (!symlinks.isEmpty()) {
            out.println("Symlinks not followed (not copied):");
            symlinks.forEach(l -> out.println("  " + l));
        }
    }

    /** Entries are named by section and line only; replacement values are never printed. */
    private static int printDryRun(MaskingJob.DryRun result, Path output, FixedMappings mappings,
                                   MaskingJob.Options options, PrintStream out, PrintStream err) {
        out.println("Dry run: pass 1 only, no files written.");
        printInventory(result.exclusions(), null, result.symlinks(), out);
        if (!result.exclusions().isEmpty()) {
            out.println("  A real run writes the full list (SENSITIVE, original paths) to "
                    + Exclusions.reportFile(output) + "; this dry run wrote nothing.");
        }
        int status = 0;
        List<String> keys = result.exclusions().refusedWhenStrict();
        if (options.strict() && !keys.isEmpty()) {
            err.println("ERROR: --strict: " + keys.size() + " key or certificate file(s) excluded; a real run stops.");
            status = 1;
        }
        if (!result.unprocessableFiles().isEmpty()) {
            String message = MaskingJob.describeUnprocessable(result.unprocessableFiles());
            boolean fails = options.strict() || !options.skipUnprocessable();
            err.println((fails ? "ERROR: " : "WARNING: ") + message);
            status = fails ? 1 : status;
        }
        out.printf("  %-28s %8s %8s%n", "Entry", "Hits", "Files");
        for (MaskingJob.EntryHits h : result.entries()) {
            out.printf("  %-28s %8d %8d%n", h.entry().describe(), h.hits(), h.files());
        }
        for (MaskingJob.TermHits h : result.configTerms()) { // config terms by list and position, never by value
            out.printf("  %-28s %8d %8d%n", h.label(), h.hits(), h.files());
        }
        List<MaskingJob.EntryHits> unused = result.entries().stream().filter(h -> h.hits() == 0).toList();
        if (!unused.isEmpty()) {
            out.println("Entries with no hits:");
            unused.forEach(h -> out.println("  " + h.entry().describe()));
        }
        List<MaskingJob.EntryHits> strict = result.entries().stream()
                .filter(h -> h.entry().strict() && h.hits() > 0)
                .sorted(Comparator.comparingInt(MaskingJob.EntryHits::hits).reversed())
                .limit(TOP_STRICT).toList();
        if (!strict.isEmpty()) {
            out.println("'!' entries with the most hits (check they are not generic words):");
            strict.forEach(h -> out.printf("  %-28s %8d %8d%n", h.entry().describe(), h.hits(), h.files()));
        }
        if (!result.existingReplacements().isEmpty()) {
            String message = MaskingJob.describeExistingReplacements(mappings, result.existingReplacements());
            err.println((options.allowExistingReplacements() ? "WARNING: " : "ERROR: ") + message);
            status = options.allowExistingReplacements() ? status : 1;
        }
        return status;
    }

    /** The job key, or null after printing why there is none. The key itself is never printed. */
    private static byte[] key(String envKey, boolean ephemeral, PrintStream err) {
        if (envKey != null && !envKey.isBlank()) {
            byte[] key;
            try {
                key = Base64.getDecoder().decode(envKey.strip());
            } catch (IllegalArgumentException e) {
                err.println("ERROR: SCRAMBLE_KEY is not valid Base64");
                return null;
            }
            if (key.length < MIN_KEY_BYTES) {
                err.println("ERROR: SCRAMBLE_KEY decodes to " + key.length + " bytes; at least " + MIN_KEY_BYTES + " are required");
                return null;
            }
            return key;
        }
        if (!ephemeral) {
            err.println("ERROR: SCRAMBLE_KEY is not set. Set it to a Base64 key of at least " + MIN_KEY_BYTES
                    + " bytes, or pass --ephemeral-key (restoration will then be impossible).");
            return null;
        }
        err.println("WARNING: --ephemeral-key: a random key is used and discarded. The output can never be restored"
                + " or reproduced.");
        return randomKey();
    }

    private static byte[] randomKey() {
        byte[] key = new byte[MIN_KEY_BYTES];
        new SecureRandom().nextBytes(key);
        return key;
    }
}
