package com.scramble;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * One masking job: reads the tree, scans every file (pass 1), allocates all replacements at once, rewrites in memory
 * (pass 2), verifies the result, and only then writes. File contents and relative paths are both sanitized, so a
 * renamed class still matches its file name.
 *
 * <p>Fail-closed: a file that cannot be sanitised stops the job unless explicitly allowed or skipped; symlinks are
 * never followed; and the output is rescanned before anything is written.
 */
public final class MaskingJob {

    /** Folder names whose unprocessable files get an --exclude suggestion: build output, not source. */
    private static final Set<String> BUILD_OUTPUT_DIRECTORIES = Set.of("target", "build", "node_modules", "dist");

    /** Keystores are never copied, even with --allow-binaries: their contents cannot be sanitised. */
    private static final Set<String> KEYSTORE_EXTENSIONS = Set.of("jks", "p12", "pfx", "keystore", "jceks", "bks");

    /**
     * Archives and Office files: --include-binaries refuses any glob that would copy them, because their contents
     * (other files, document text) cannot be checked; and a file of these types is never copied unchanged.
     */
    static final List<String> REFUSED_BINARY_TYPES = List.of("zip", "jar", "war", "7z", "tar", "gz", "tgz", "bz2", "xz",
            "rar", "docx", "xlsx", "pptx", "odt", "ods", "odp");

    /** Values that only count with a keyword or checksum nearby; once found, they are replaced wherever they occur. */
    private static final Set<EntityType> PROPAGATED = EnumSet.of(EntityType.ACCOUNT, EntityType.AADHAAR,
            EntityType.CARD, EntityType.PAN, EntityType.PHONE, EntityType.SECRET, EntityType.COST_CENTRE, EntityType.IFSC, EntityType.EMPLOYEE_ID);
    /** Checked by the gate through detection and a set of known values, not by a text search per value. */
    private static final Set<EntityType> GATE_BY_DETECTION = EnumSet.of(EntityType.EMAIL, EntityType.IP_ADDRESS);
    private static final Set<EntityType> DIGIT_TYPES = EnumSet.of(EntityType.ACCOUNT, EntityType.AADHAAR,
            EntityType.CARD, EntityType.PHONE);

    private static final String BINARY = "binary";
    private static final String UNKNOWN_ENCODING = "unknown text encoding";
    private static final int SNIFF = 8000;

    /**
     * @param allowExistingReplacements proceed (with a warning) when a fixed replacement already occurs in the input
     * @param allowBinaries             globs (file name, or relative path when the glob has a '/') of binary files to
     *                                  copy unchanged; never applies to keystores or undecodable text
     * @param skipUnprocessable         leave unprocessable files out of the output instead of failing
     * @param verify                    rescan the output before writing; switch off only for debugging
     * @param excludes                  globs on relative paths ('/' separators) of files and folders that are not read
     *                                  or copied, added to the config's default.excludes; each one is reported
     * @param strictSecrets             fail, writing nothing, when a secret too short to be propagated is found
     * @param credentialGate            the gate's leftover key=value credential rule; switch off only for debugging
     * @param strict                    fail, writing nothing, when a key or certificate is excluded or a file is
     *                                  unprocessable (even with skipUnprocessable)
     * @param noDefaultExcludes         switch the built-in exclusions off; keys and certificates stay excluded
     */
    public record Options(boolean allowExistingReplacements, List<String> allowBinaries, boolean skipUnprocessable,
                          boolean verify, List<String> excludes, boolean strictSecrets, boolean credentialGate,
                          boolean strict, boolean noDefaultExcludes) {
        public Options {
            allowBinaries = List.copyOf(allowBinaries);
            excludes = List.copyOf(excludes);
        }

        public Options(boolean allowExistingReplacements, List<String> allowBinaries, boolean skipUnprocessable,
                       boolean verify, List<String> excludes, boolean strictSecrets, boolean credentialGate) {
            this(allowExistingReplacements, allowBinaries, skipUnprocessable, verify, excludes, strictSecrets,
                    credentialGate, false, false);
        }

        public Options(boolean allowExistingReplacements, List<String> allowBinaries, boolean skipUnprocessable,
                       boolean verify, List<String> excludes, boolean strictSecrets) {
            this(allowExistingReplacements, allowBinaries, skipUnprocessable, verify, excludes, strictSecrets, true);
        }

        public Options(boolean allowExistingReplacements, List<String> allowBinaries, boolean skipUnprocessable,
                       boolean verify, List<String> excludes) {
            this(allowExistingReplacements, allowBinaries, skipUnprocessable, verify, excludes, false);
        }

        public Options(boolean allowExistingReplacements, List<String> allowBinaries, boolean skipUnprocessable,
                       boolean verify) {
            this(allowExistingReplacements, allowBinaries, skipUnprocessable, verify, List.of());
        }

        public static Options defaults() {
            return new Options(false, List.of(), false, true);
        }
    }

    /**
     * @param binaryFiles          allowed binary files copied unchanged (sanitized paths)
     * @param existingReplacements fixed-mapping entries (by index) whose replacement already occurred in the input,
     *                             with the input paths it occurred in; only non-empty with --allow-existing-replacements
     * @param unprocessableFiles   files left out with --skip-unprocessable (input path and reason)
     * @param symlinks             symlinks that were not followed (input paths)
     * @param skippedDirectories   folders left out by a built-in rule, at any depth (.git/, a/node_modules/ ...)
     * @param excluded             folders (ending in '/') and files left out by an exclude glob, not copied
     * @param verified             whether the output verification gate ran
     * @param shortSecrets         where secrets too short to be propagated were found: sanitized path and line
     *                             ("path:line", or "path (file name)"), never the value
     * @param warningsFile         the file in the output folder that lists {@code shortSecrets}; null when there are none
     * @param exclusions           every excluded path by reason (built-in and user), console paths sanitised
     * @param excludedReport       the sibling file with every excluded input path; null when nothing was excluded
     * @param unprocessedReport    the sibling file with the original paths of unprocessable files and symlinks; null
     *                             when there are none
     *
     * <p>Every path list here that the console prints (unprocessable files, symlinks, existing-replacement files,
     * short secrets) holds sanitised paths; original paths go only to the sibling files.
     */
    public record Summary(int textFiles, List<String> binaryFiles, Map<EntityType, Integer> occurrences,
                          Map<EntityType, Integer> distinctValues, Map<Integer, Set<String>> existingReplacements,
                          List<String> unprocessableFiles, List<String> symlinks, List<String> skippedDirectories,
                          List<String> excluded, boolean verified, List<String> shortSecrets, String warningsFile,
                          Exclusions exclusions, Path excludedReport, Path unprocessedReport) {
    }

    /** Hits of one mappings-file entry in a dry run. */
    public record EntryHits(FixedMappings.Entry entry, int hits, int files) {
    }

    /**
     * Hits of one config term (brand.terms or project.codenames) in a dry run, named by list and 1-based position,
     * never by value.
     */
    public record TermHits(String label, int hits, int files) {
    }

    /**
     * The result of pass 1 alone: per-entry hits, replacements that already occur in the input, and what the job
     * would refuse or leave out.
     */
    public record DryRun(List<EntryHits> entries, Map<Integer, Set<String>> existingReplacements,
                         List<String> unprocessableFiles, List<String> symlinks, List<String> skippedDirectories,
                         List<String> excluded, List<TermHits> configTerms, Exclusions exclusions) {
    }

    /** A fixed replacement already occurs in the input, so restoring the output would be ambiguous. */
    public static final class ExistingReplacementsException extends IllegalStateException {
        ExistingReplacementsException(String message) {
            super(message);
        }
    }

    /** Two input files would be written to the same sanitised path; nothing was written. Names that path only. */
    public static final class PathCollisionException extends IllegalStateException {
        PathCollisionException(String sanitizedPath) {
            super("two files map to the same sanitized path: " + sanitizedPath);
        }
    }

    /** A fixed replacement equals a value detected in the input; nothing was written. Names the line only. */
    public static final class MappingsConflictException extends IllegalStateException {
        MappingsConflictException(String message) {
            super(message);
        }
    }

    /** Files that cannot be safely sanitised; nothing was written. */
    public static final class UnprocessableFilesException extends IllegalStateException {
        UnprocessableFilesException(String message) {
            super(message);
        }
    }

    /** --strict-secrets: secrets too short to be propagated were found; nothing was written. */
    public static final class ShortSecretsException extends IllegalStateException {
        ShortSecretsException(String message) {
            super(message);
        }
    }

    /** The output still contains a detectable or registered value; nothing was written. */
    public static final class VerificationFailedException extends IllegalStateException {
        VerificationFailedException(String message) {
            super(message);
        }
    }

    private record Pass1(Map<String, List<Detection>> pathHits, Map<String, List<Detection>> contentHits,
                         Map<Integer, Set<String>> existingReplacements) {
    }

    /** A file to process: text (with its encoding and byte-order mark) or an allowed binary (text null). */
    private record Source(String path, byte[] bytes, String text, Charset charset, byte[] bom) {
        boolean binary() {
            return text == null;
        }
    }

    /** Text, or the reason a file cannot be decoded as text. */
    private record Decoded(Source source, String problem) {
    }

    private record Inventory(List<Source> sources, List<String> unprocessable, List<String> symlinks,
                             Exclusions exclusions) {
        /** Folders a built-in rule left out. */
        List<String> skippedDirectories() {
            List<String> dirs = new ArrayList<>();
            exclusions.byReason().forEach((r, paths) -> {
                if (r != Exclusions.Reason.USER_EXCLUDE) {
                    paths.stream().filter(p -> p.endsWith("/")).forEach(dirs::add);
                }
            });
            dirs.sort(Comparator.naturalOrder());
            return dirs;
        }

        List<String> excluded() {
            return exclusions.paths(Exclusions.Reason.USER_EXCLUDE);
        }
    }

    /** Pass 2 result for one file, with the output spans that hold replacements. */
    private record Output(Source source, String path, List<int[]> pathSpans, String text, List<int[]> textSpans) {
    }

    private record Rewritten(String text, List<int[]> spans) {
    }

    /** Name of the short-secret list written to the output folder (another name if an input file already has it). */
    static final String WARNINGS_FILE = "warnings.txt";
    /** At most this many short-secret locations are printed; warnings.txt has them all. */
    public static final int SHORT_SECRET_LINES = 200;

    private final DetectionEngine engine;
    /** brand.terms and project.codenames as configured, and the terms left after the mappings removed theirs. */
    private final List<String> brandTerms;
    private final List<String> projectTerms;
    private final Set<String> activeTerms = new HashSet<>();
    private final DetectionEngine verifier;
    private final FixedMappingDetector replacementFinder;
    private final FixedMappings mappings;
    private final Options options;
    private final List<PathMatcher> allowedBinaries = new ArrayList<>();
    /** Exclude globs as given (files), and for globs ending in /** also without it (whole folders). */
    private final List<PathMatcher> excludedFiles = new ArrayList<>();
    private final List<PathMatcher> excludedFolders = new ArrayList<>();
    private final int propagationMinLength;
    private final int propagationMinLengthSecret;
    private final GlobalValueMapper mapper;
    private final Map<EntityType, Integer> occurrences = new EnumMap<>(EntityType.class);

    /** Propagated literals: original text to its type; and originals checked case-insensitively by the gate. */
    private final Map<String, EntityType> literals = new TreeMap<>();
    /** Secrets shorter than the general minimum: matched as whole tokens only, never inside a longer word. */
    private final Set<String> tokenLiterals = new HashSet<>();
    private final Set<String> foldedOriginals = new TreeSet<>();
    private final Set<String> strictOriginals = new TreeSet<>();
    /** Emails and IP addresses found in pass 1, as type + '|' + canonical value; the gate looks detections up here. */
    private final Set<String> detectedOriginals = new HashSet<>();
    /**
     * Emails and IP addresses found in pass 1, as written (de-duplicated ignoring case), to their type: the gate also
     * searches the text for them, so one that no detector recognises in the output (an IP in a version line, an email
     * after mailto:) is still found.
     */
    private final Map<String, EntityType> addressOriginals = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    /** Digits of every account number found in pass 1; found again in any space or hyphen layout. */
    private final Set<String> accountDigits = new TreeSet<>();
    private LiteralMatcher accountMatcher = new LiteralMatcher(List.of(), false);
    /**
     * BAN employee IDs found in pass 1, canonical (upper case): found again in any case, with no letter or digit
     * directly before or after, so BAN448045 and ban448045 are one original. Other employee IDs are {@link #literals}.
     */
    private final Set<String> banIds = new TreeSet<>();
    private LiteralMatcher banIdMatcher = new LiteralMatcher(List.of(), true);
    /** Per value of {@code foldedMatcher}: the boundary rule its matches need (RULE_DIGITS, RULE_EMAIL or RULE_IP). */
    private byte[] foldedRules = new byte[0];
    /** Built once at allocation: one scan per text finds every literal, '!' original and folded original. */
    private LiteralMatcher literalMatcher = new LiteralMatcher(List.of(), false);
    private LiteralMatcher strictMatcher = new LiteralMatcher(List.of(), false);
    private LiteralMatcher foldedMatcher = new LiteralMatcher(List.of(), true);

    /** Test hooks: called with every path the walk visits, and with every file just before its bytes are read. */
    Consumer<Path> visitSpy = p -> { };
    Consumer<Path> readSpy = p -> { };
    /** Most distinct input words kept for the replacement check; a test lowers it to exercise the cap. */
    int tokenCap = TokenSet.DEFAULT_CAP;
    /** Test hook: false leaves propagation out of pass 2 (the gate still searches), to prove the gate catches it. */
    boolean propagate = true;
    /** Lower-cased fixed replacements used in pass 1, to their mappings-file line. */
    private final Map<String, Integer> fixedReplacementLines = new TreeMap<>();

    public MaskingJob(ScrambleConfig config, byte[] key) {
        this(config, key, FixedMappings.empty(), Options.defaults());
    }

    public MaskingJob(ScrambleConfig config, byte[] key, FixedMappings mappings, boolean allowExistingReplacements) {
        this(config, key, mappings, new Options(allowExistingReplacements, List.of(), false, true));
    }

    /**
     * @param mappings fixed replacements; they take precedence over the config lists, which stay a fallback for
     *                 everything the mappings do not cover
     */
    public MaskingJob(ScrambleConfig config, byte[] key, FixedMappings mappings, Options options) {
        this(config, key, mappings, options, new DetectionEngine(config, mappings));
    }

    /** Pass 1 uses {@code pass1Engine}; the gate always uses the full engine. Tests pass a weakened pass-1 engine. */
    MaskingJob(ScrambleConfig config, byte[] key, FixedMappings mappings, Options options, DetectionEngine pass1Engine) {
        this.mappings = mappings;
        this.options = options;
        this.engine = pass1Engine;
        this.brandTerms = config.brandTerms();
        this.projectTerms = config.projectCodenames();
        ScrambleConfig active = mappings.applyTo(config);
        active.brandTerms().forEach(t -> activeTerms.add(t.toLowerCase(Locale.ROOT)));
        active.projectCodenames().forEach(t -> activeTerms.add(t.toLowerCase(Locale.ROOT)));
        this.verifier = new DetectionEngine(config, mappings);
        this.replacementFinder = new FixedMappingDetector(mappings.inverted(), false);
        this.propagationMinLength = config.propagationMinLength();
        this.propagationMinLengthSecret = config.propagationMinLengthSecret();
        String refused = refusedBinaryGlob(options.allowBinaries());
        if (refused != null) {
            throw new IllegalArgumentException(refused);
        }
        for (String glob : options.allowBinaries()) {
            allowedBinaries.add(FileSystems.getDefault().getPathMatcher("glob:" + glob.strip()));
        }
        List<String> excludes = new ArrayList<>(config.defaultExcludes());
        excludes.addAll(options.excludes());
        for (String glob : excludes) {
            String g = glob.strip();
            if (g.isEmpty()) {
                continue;
            }
            excludedFiles.add(FileSystems.getDefault().getPathMatcher("glob:" + g));
            excludedFolders.add(FileSystems.getDefault().getPathMatcher("glob:" + g));
            if (g.endsWith("/**") && g.length() > 3) {
                excludedFolders.add(FileSystems.getDefault().getPathMatcher("glob:" + g.substring(0, g.length() - 3)));
            }
        }
        this.mapper = new GlobalValueMapper(key, config.employeeIdSafePrefix());
        mapper.reserve(mappings.reservedReplacements());
    }

    public GlobalValueMapper mapper() {
        return mapper;
    }

    /** Masks in-memory files keyed by relative path ('/' separators). Returns sanitized path to sanitized content. */
    public Map<String, String> mask(Map<String, String> files) {
        List<Source> sources = new ArrayList<>();
        files.forEach((path, text) -> sources.add(new Source(path, null, text, StandardCharsets.UTF_8, new byte[0])));
        Pass1 pass1 = pass1(texts(sources));
        if (!pass1.existingReplacements().isEmpty() && !options.allowExistingReplacements()) {
            throw existingReplacementsFailure(pass1.existingReplacements());
        }
        allocate();
        List<Output> outputs = pass2(sources, pass1);
        if (options.verify()) {
            verify(outputs);
        }
        Map<String, String> out = new LinkedHashMap<>();
        outputs.forEach(o -> out.put(o.path(), o.text()));
        return out;
    }

    /** Masks a directory tree into an empty output directory that is not inside the input. */
    public Summary run(Path input, Path output) throws IOException {
        Path in = input.toRealPath();
        Path out = realPathOf(output);
        if (out.startsWith(in)) {
            throw new IllegalArgumentException("The output directory must not be inside the input directory");
        }
        if (Files.exists(out)) {
            try (Stream<Path> s = Files.list(out)) {
                if (s.findAny().isPresent()) {
                    throw new IllegalArgumentException("The output directory must be empty");
                }
            }
        }

        Inventory inventory = read(in);
        Exclusions exclusions = inventory.exclusions();
        if (options.strict()) {
            String refused = describeStrict(exclusions, inventory.unprocessable());
            if (refused != null) {
                exclusions.sanitise(this::displayPath);
                throw new UnprocessableFilesException(refused + "\nNothing was written (--strict)."
                        + writeSiblingReports(out, inventory));
            }
        }
        if (!inventory.unprocessable().isEmpty() && !options.skipUnprocessable()) {
            throw new UnprocessableFilesException(describeUnprocessable(displayEntries(inventory.unprocessable()))
                    + "\nNothing was written. Use --allow-binaries <globs> to copy named binary types unchanged,"
                    + " or --skip-unprocessable to leave these files out." + writeSiblingReports(out, inventory));
        }

        // Pass 1: detect and register everything before any replacement is chosen.
        Pass1 pass1 = pass1(texts(inventory.sources()));
        if (!pass1.existingReplacements().isEmpty() && !options.allowExistingReplacements()) {
            throw existingReplacementsFailure(pass1.existingReplacements());
        }
        allocate();
        // Pass 2 in memory, then the gate; nothing is written unless the output verifies.
        List<Output> outputs = pass2(inventory.sources(), pass1);
        if (options.verify()) {
            verify(outputs);
        }
        List<String> shortSecrets = shortSecretLocations(inventory.sources(), pass1, outputs);
        if (options.strictSecrets() && !shortSecrets.isEmpty()) {
            throw new ShortSecretsException(describeShortSecrets(shortSecrets, SHORT_SECRET_LINES)
                    + "\nNothing was written (--strict-secrets).");
        }

        List<String> binaries = new ArrayList<>();
        for (Output o : outputs) {
            Path target = out.resolve(o.path());
            Files.createDirectories(target.getParent());
            if (o.source().binary()) {
                Files.write(target, o.source().bytes());
                binaries.add(o.path());
            } else {
                Files.write(target, encode(o));
            }
        }
        String warningsFile = null;
        if (!shortSecrets.isEmpty()) {
            warningsFile = warningsFileName(outputs);
            StringBuilder b = new StringBuilder("Short secrets not propagated: " + shortSecrets.size()
                    + " (masked where found, not searched for elsewhere; paths and line numbers only)\n");
            shortSecrets.forEach(l -> b.append(l).append('\n'));
            Files.writeString(out.resolve(warningsFile), b.toString(), StandardCharsets.UTF_8);
        }
        // The original paths go beside the output folder, never inside it.
        writeSiblingReports(out, inventory);
        Path report = exclusions.isEmpty() ? null : Exclusions.reportFile(out);
        Path unprocessedReport = unprocessedReportNeeded(inventory) ? unprocessedReportFile(out) : null;
        exclusions.sanitise(this::displayPath);
        return new Summary(outputs.size() - binaries.size(), binaries, new EnumMap<>(occurrences),
                mapper.distinctValues(), displayExisting(pass1.existingReplacements()),
                displayEntries(inventory.unprocessable()), displayPaths(inventory.symlinks()),
                inventory.skippedDirectories(), inventory.excluded(), options.verify(), shortSecrets, warningsFile,
                exclusions, report, unprocessedReport);
    }

    /** "&lt;output&gt;-unprocessed-files.txt": original paths of unprocessable files and symlinks. */
    static Path unprocessedReportFile(Path output) {
        return Exclusions.siblingFile(output, "-unprocessed-files.txt");
    }

    private static boolean unprocessedReportNeeded(Inventory inventory) {
        return !inventory.unprocessable().isEmpty() || !inventory.symlinks().isEmpty();
    }

    /**
     * Writes the sensitive sibling lists of original paths (excluded files; unprocessable files and symlinks) that
     * have entries, beside the output folder. Returns a line naming them for a message, or "" when there are none.
     */
    private String writeSiblingReports(Path out, Inventory inventory) throws IOException {
        List<Path> written = new ArrayList<>();
        if (!inventory.exclusions().isEmpty()) {
            Path f = Exclusions.reportFile(out);
            inventory.exclusions().writeReport(f);
            written.add(f);
        }
        if (unprocessedReportNeeded(inventory)) {
            List<String> lines = new ArrayList<>();
            lines.add("[unprocessable] " + inventory.unprocessable().size());
            lines.addAll(inventory.unprocessable());
            lines.add("[symlink] " + inventory.symlinks().size());
            lines.addAll(inventory.symlinks());
            Path f = unprocessedReportFile(out);
            Exclusions.writeLines(f, "# SENSITIVE: original (unsanitised) paths of unprocessable files and symlinks."
                    + " Paths only, never contents. Do not share.", lines);
            written.add(f);
        }
        if (written.isEmpty()) {
            return "";
        }
        return "\nOriginal paths (SENSITIVE, keep private, outside the output folder): "
                + String.join(", ", written.stream().map(Path::toString).toList());
    }

    /**
     * The existing-replacements error. Allocates first, when it can, so the listed paths show the same replacements as
     * the output would; otherwise values in them are shown as [TYPE].
     */
    private ExistingReplacementsException existingReplacementsFailure(Map<Integer, Set<String>> existing) {
        try {
            allocate();
        } catch (IllegalStateException e) {
            // allocation itself would fail too; paths are then shown with [TYPE]
        }
        return new ExistingReplacementsException(describeExistingReplacements(mappings, displayExisting(existing))
                + "\nRerun with --allow-existing-replacements to proceed anyway.");
    }

    private List<String> displayPaths(List<String> paths) {
        return paths.stream().map(this::displayPath).toList();
    }

    /** "path (reason)" entries with the path sanitised and the reason kept. */
    private List<String> displayEntries(List<String> entries) {
        List<String> out = new ArrayList<>();
        for (String e : entries) {
            int reason = e.lastIndexOf(" (");
            out.add(reason < 0 ? displayPath(e) : displayPath(e.substring(0, reason)) + e.substring(reason));
        }
        return out;
    }

    private Map<Integer, Set<String>> displayExisting(Map<Integer, Set<String>> existing) {
        Map<Integer, Set<String>> out = new TreeMap<>();
        existing.forEach((entry, paths) -> {
            Set<String> shown = new TreeSet<>();
            paths.forEach(p -> shown.add(displayPath(p)));
            out.put(entry, shown);
        });
        return out;
    }

    /**
     * What --strict refuses: excluded keys and certificates (sanitised paths) and unprocessable files; null when there
     * is nothing to refuse.
     */
    private String describeStrict(Exclusions exclusions, List<String> unprocessable) {
        List<String> keys = exclusions.refusedWhenStrict();
        if (keys.isEmpty() && unprocessable.isEmpty()) {
            return null;
        }
        StringBuilder b = new StringBuilder("--strict: the job stops for these files:");
        if (!keys.isEmpty()) {
            b.append("\n").append(Exclusions.Reason.KEYS_AND_CERTIFICATES.label()).append(": ").append(keys.size());
            keys.stream().limit(Exclusions.SUMMARY_LIMIT).forEach(k -> b.append("\n  ").append(displayPath(k)));
            if (keys.size() > Exclusions.SUMMARY_LIMIT) {
                b.append("\n  and ").append(keys.size() - Exclusions.SUMMARY_LIMIT).append(" more");
            }
        }
        if (!unprocessable.isEmpty()) {
            b.append("\n").append(describeUnprocessable(displayEntries(unprocessable)));
        }
        return b.toString();
    }

    /**
     * An input path as the console shows it: everything path detection finds in it replaced, never registered. A
     * value the job already replaces gets that same replacement, as in the output; a value seen nowhere else (only in
     * an excluded or unprocessable path, or before allocation) is shown as [TYPE].
     */
    String displayPath(String rel) {
        List<Detection> candidates = new ArrayList<>(pathDetections(engine, rel));
        // Like the gate: a known email or IP is found even where detection misses it in a path.
        foldedMatcher.scan(rel, (start, end, v) -> {
            byte rule = foldedRules[v];
            if (rule != RULE_DIGITS && addressBoundaries(rel, start, end, rule == RULE_EMAIL)) {
                candidates.add(new Detection(start, end, addressOriginals.get(foldedMatcher.value(v)),
                        rel.substring(start, end)));
            }
        });
        List<Detection> hits = withLiterals(rel, withBanIds(rel, withAccountForms(rel,
                DetectionEngine.resolveOverlaps(candidates))), literalMatcher, literals, tokenLiterals, true);
        StringBuilder b = new StringBuilder(rel.length());
        int pos = 0;
        for (Detection d : hits) {
            b.append(rel, pos, d.start());
            String replacement;
            if (d.fixed() != null) {
                replacement = d.fixed().replacement();
            } else {
                try {
                    replacement = mapper.replacementFor(d.type(), d.value());
                } catch (IllegalStateException notRegistered) {
                    replacement = "[" + d.type() + "]";
                }
            }
            b.append(replacement);
            pos = d.end();
        }
        return b.append(rel, pos, rel.length()).toString();
    }

    /**
     * A message naming the first --include-binaries glob that would copy an archive or Office file, or null. A glob is
     * tried on names of every refused type in both cases, at the root and in folders, so *, ** and {png,zip} are
     * refused too.
     */
    public static String refusedBinaryGlob(List<String> globs) {
        for (String glob : globs) {
            String g = glob.strip();
            if (g.isEmpty()) {
                continue;
            }
            List<PathMatcher> matchers = new ArrayList<>();
            try {
                matchers.add(FileSystems.getDefault().getPathMatcher("glob:" + g));
                matchers.add(FileSystems.getDefault().getPathMatcher("glob:" + g.toLowerCase(Locale.ROOT)));
            } catch (java.util.regex.PatternSyntaxException e) {
                return "--include-binaries refuses \"" + g + "\": not a valid glob (globs are separated by commas,"
                        + " so {a,b} cannot be used).";
            }
            List<String> folders = new ArrayList<>(List.of("", "d/", "d/e/", "a/b/c/"));
            int slash = g.lastIndexOf('/');
            if (slash > 0) {
                folders.add(g.substring(0, slash).replace("**", "d").replace("*", "d").replace("?", "d") + "/");
            }
            for (String type : REFUSED_BINARY_TYPES) {
                for (String folder : folders) {
                    for (String name : List.of("x." + type, "X." + type.toUpperCase(Locale.ROOT))) {
                        Path candidate = Path.of(folder + name);
                        for (PathMatcher m : matchers) {
                            if (m.matches(candidate) || m.matches(candidate.getFileName())) {
                                return "--include-binaries refuses \"" + g + "\": it would copy ." + type
                                        + " files. Archives and Office files (" + String.join(", ", REFUSED_BINARY_TYPES)
                                        + ") are never copied unchanged, because their contents cannot be checked;"
                                        + " leave them out with --skip-unprocessable.";
                            }
                        }
                    }
                }
            }
        }
        return null;
    }

    /** {@link #WARNINGS_FILE}, or a prefixed name when a sanitized file already takes that path. */
    private static String warningsFileName(List<Output> outputs) {
        Set<String> taken = new HashSet<>();
        outputs.forEach(o -> taken.add(o.path()));
        String name = WARNINGS_FILE;
        while (taken.contains(name)) {
            name = "scramble-" + name;
        }
        return name;
    }

    /**
     * Where secrets shorter than propagation.min.length.secret were found, by sanitized path and line (file contents)
     * or sanitized path (file names). They are masked there but never propagated, so the gate cannot look for them.
     */
    private List<String> shortSecretLocations(List<Source> sources, Pass1 pass1, List<Output> outputs) {
        Set<String> found = new java.util.LinkedHashSet<>();
        for (int i = 0; i < sources.size(); i++) {
            Source s = sources.get(i);
            String outPath = outputs.get(i).path();
            for (Detection d : pass1.pathHits().get(s.path())) {
                if (shortSecret(d)) {
                    found.add(outPath + " (file name)");
                }
            }
            List<Detection> hits = pass1.contentHits().get(s.path());
            if (hits != null) {
                for (Detection d : hits) {
                    if (shortSecret(d)) {
                        found.add(location(outPath, s.text(), d.start()));
                    }
                }
            }
        }
        return new ArrayList<>(found);
    }

    private boolean shortSecret(Detection d) {
        return d.type() == EntityType.SECRET && d.value().length() < propagationMinLengthSecret;
    }

    /** The short-secret warning: a count and at most {@code max} locations. Never contains a value. */
    public static String describeShortSecrets(List<String> locations, int max) {
        StringBuilder b = new StringBuilder("Short secrets not propagated: " + locations.size());
        locations.stream().limit(max).forEach(l -> b.append("\n  ").append(l));
        if (locations.size() > max) {
            b.append("\n  ... and ").append(locations.size() - max).append(" more");
        }
        return b.toString();
    }

    /**
     * Pass 1 only, over a directory tree: nothing is written and no replacement is allocated. Reports, per
     * mappings-file entry, the replacements that would be made and in how many files, every fixed replacement that
     * already occurs in the input, and the files the job would refuse. Does not fail on any of these.
     */
    public DryRun dryRun(Path input) throws IOException {
        Inventory inventory = read(input.toRealPath());
        Map<String, String> texts = texts(inventory.sources());
        Map<String, List<Detection>> pathHits = new LinkedHashMap<>();
        Map<String, List<Detection>> contentHits = new LinkedHashMap<>();
        scanAll(texts, pathHits, contentHits);
        buildMatchers(); // only so paths are shown sanitised; nothing is allocated, so values show as [TYPE]
        inventory.exclusions().sanitise(this::displayPath);

        int n = mappings.entries().size();
        int[] hits = new int[n];
        List<Set<String>> files = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            files.add(new HashSet<>());
        }
        for (Map<String, List<Detection>> byFile : List.of(pathHits, contentHits)) {
            byFile.forEach((path, detections) -> detections.stream().filter(d -> d.fixed() != null).forEach(d -> {
                hits[d.fixed().entry()]++;
                files.get(d.fixed().entry()).add(path);
            }));
        }
        List<EntryHits> table = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            table.add(new EntryHits(mappings.entries().get(i), hits[i], files.get(i).size()));
        }
        List<TermHits> terms = new ArrayList<>();
        addTermHits(terms, "brand.terms", brandTerms, EntityType.BRAND, pathHits, contentHits);
        addTermHits(terms, "project.codenames", projectTerms, EntityType.PROJECT_CODE, pathHits, contentHits);
        return new DryRun(table, displayExisting(existingReplacements(texts)), displayEntries(inventory.unprocessable()),
                displayPaths(inventory.symlinks()),
                inventory.skippedDirectories(), inventory.excluded(), terms, inventory.exclusions());
    }

    /**
     * One row per config term still in use (a term the mappings cover is counted under its mappings entry): random
     * detections of that type whose text equals the term in any case, and the files they are in.
     */
    private void addTermHits(List<TermHits> out, String list, List<String> terms, EntityType type,
                             Map<String, List<Detection>> pathHits, Map<String, List<Detection>> contentHits) {
        for (int i = 0; i < terms.size(); i++) {
            String term = terms.get(i);
            if (!activeTerms.contains(term.toLowerCase(Locale.ROOT))) {
                continue;
            }
            int hits = 0;
            Set<String> files = new HashSet<>();
            for (Map<String, List<Detection>> byFile : List.of(pathHits, contentHits)) {
                for (Map.Entry<String, List<Detection>> f : byFile.entrySet()) {
                    for (Detection d : f.getValue()) {
                        if (d.fixed() == null && d.type() == type && d.value().equalsIgnoreCase(term)) {
                            hits++;
                            files.add(f.getKey());
                        }
                    }
                }
            }
            out.add(new TermHits(list + " #" + (i + 1), hits, files.size()));
        }
    }

    /**
     * The warning for fixed replacements that already occur in the input. Names entries by section and line and lists
     * input paths; never prints a value from the mappings file.
     */
    public static String describeExistingReplacements(FixedMappings mappings, Map<Integer, Set<String>> existing) {
        StringBuilder b = new StringBuilder(existing.size() + " fixed replacement(s) already occur in the input,"
                + " which would make restoring the output ambiguous:");
        existing.forEach((entry, paths) -> {
            b.append("\n  ").append(mappings.entries().get(entry).describe()).append(" found in ")
                    .append(paths.size()).append(" file(s):");
            paths.forEach(p -> b.append("\n      ").append(p));
        });
        return b.toString();
    }

    /** Lists the files; for files inside build-output folders, suggests the --exclude glob that covers them. */
    public static String describeUnprocessable(List<String> files) {
        StringBuilder b = new StringBuilder(files.size() + " file(s) cannot be safely sanitised:");
        Set<String> globs = new java.util.LinkedHashSet<>();
        for (String f : files) {
            b.append("\n  ").append(f);
            int reason = f.lastIndexOf(" (");
            String[] parts = (reason < 0 ? f : f.substring(0, reason)).split("/");
            for (int i = 0; i < parts.length - 1; i++) { // folders only
                if (BUILD_OUTPUT_DIRECTORIES.contains(parts[i])) {
                    globs.add((i == 0 ? "" : "**/") + parts[i] + "/**");
                    break;
                }
            }
        }
        if (!globs.isEmpty()) {
            b.append("\nSome of these are in build-output folders; to leave such folders out, add: --exclude \"")
                    .append(String.join(",", globs)).append('"');
        }
        return b.toString();
    }

    // --- pass 1 ---

    /** Path to text; null text for a binary file, whose path is still scanned. */
    private static Map<String, String> texts(List<Source> sources) {
        Map<String, String> texts = new LinkedHashMap<>();
        sources.forEach(s -> texts.put(s.path(), s.text()));
        return texts;
    }

    /**
     * Detects and registers everything, and finds where fixed replacements already occur (the caller decides whether
     * that fails). Also collects the input's word tokens, which no random replacement may equal; past
     * {@link #tokenCap} distinct tokens the rest are ignored, so that check covers only the first {@link #tokenCap}.
     */
    private Pass1 pass1(Map<String, String> texts) {
        Map<String, List<Detection>> pathHits = new LinkedHashMap<>();
        Map<String, List<Detection>> contentHits = new LinkedHashMap<>();
        scanAll(texts, pathHits, contentHits);
        TokenSet words = new TokenSet(tokenCap);
        for (Map.Entry<String, String> f : texts.entrySet()) {
            words.addTokens(f.getKey());
            if (f.getValue() != null) {
                words.addTokens(f.getValue());
            }
        }
        mapper.inputWords(words);
        return new Pass1(pathHits, contentHits, existingReplacements(texts));
    }

    private void scanAll(Map<String, String> texts, Map<String, List<Detection>> pathHits,
                         Map<String, List<Detection>> contentHits) {
        for (Map.Entry<String, String> f : texts.entrySet()) {
            List<Detection> pathDetections = pathDetections(engine, f.getKey()); // the full engine on paths too
            register(pathDetections);
            pathHits.put(f.getKey(), pathDetections);
            if (f.getValue() != null) {
                contentHits.put(f.getKey(), scan(f.getValue()));
            }
        }
    }

    /** Entry index to the input paths where that entry's replacement already occurs (case-insensitive). */
    private Map<Integer, Set<String>> existingReplacements(Map<String, String> texts) {
        Map<Integer, Set<String>> found = new TreeMap<>();
        if (mappings.entries().isEmpty()) {
            return found;
        }
        for (Map.Entry<String, String> f : texts.entrySet()) {
            List<Detection> hits = new ArrayList<>(replacementFinder.detect(f.getKey()));
            if (f.getValue() != null) {
                hits.addAll(replacementFinder.detect(f.getValue()));
            }
            hits.forEach(d -> found.computeIfAbsent(d.fixed().entry(), e -> new TreeSet<>()).add(f.getKey()));
        }
        return found;
    }

    /** Detections in a relative path: the engine's, plus emails and IPs in path segments that text detection misses. */
    static List<Detection> pathDetections(DetectionEngine e, String path) {
        List<Detection> hits = e.detect(path);
        List<Detection> addresses = PathAddressDetector.detect(path);
        if (addresses.isEmpty()) {
            return hits;
        }
        // In a path the segment rules decide where an email ends: text detection reads "a@b.in.txt" at the start of
        // a path as one address in a ".txt" domain, which would swallow the extension.
        List<Detection> all = new ArrayList<>();
        for (Detection d : hits) {
            boolean overlapsPathEmail = d.type() == EntityType.EMAIL && addresses.stream().anyMatch(a ->
                    a.type() == EntityType.EMAIL && a.start() < d.end() && d.start() < a.end());
            if (!overlapsPathEmail) {
                all.add(d); // first: wins exact ties
            }
        }
        all.addAll(addresses);
        return DetectionEngine.resolveOverlaps(all);
    }

    private List<Detection> scan(String text) {
        List<Detection> hits = engine.detect(text);
        register(hits);
        return hits;
    }

    private void register(List<Detection> hits) {
        for (Detection d : hits) {
            if (d.fixed() != null) {
                mapper.registerFixed(d.type(), d.value(), d.fixed().replacement());
                fixedReplacementLines.merge(d.fixed().replacement().toLowerCase(Locale.ROOT),
                        mappings.entries().get(d.fixed().entry()).line(), Math::min);
            } else {
                mapper.register(d.type(), d.value());
            }
            occurrences.merge(d.type(), 1, Integer::sum);
            remember(d);
        }
    }

    /** Records an original for propagation (pass 2) and for the output gate. */
    private void remember(Detection d) {
        if (d.type() == EntityType.EMPLOYEE_ID && d.fixed() == null && GlobalValueMapper.isBanId(d.value())) {
            if (d.value().length() >= propagationMinLength) {
                banIds.add(GlobalValueMapper.canonical(d.type(), d.value()));
            }
        } else if (PROPAGATED.contains(d.type())) {
            addLiteral(d.value(), d.type());
            if (DIGIT_TYPES.contains(d.type())) {
                addLiteral(Texts.digitsOf(d.value()), d.type()); // 4111 1111 ... also as 4111111...
            }
            if (d.type() == EntityType.ACCOUNT) {
                accountDigits.add(Texts.digitsOf(d.value()));
            }
        } else if (d.fixed() != null && mappings.entries().get(d.fixed().entry()).strict()) {
            strictOriginals.add(d.value());
        } else if (d.fixed() == null && GATE_BY_DETECTION.contains(d.type())) {
            detectedOriginals.add(detectedKey(d));
            addressOriginals.putIfAbsent(d.value(), d.type());
        } else if (d.type() != EntityType.PRIVATE_KEY) {
            foldedOriginals.add(d.value().toLowerCase(Locale.ROOT));
        }
    }

    private void addLiteral(String value, EntityType type) {
        boolean secret = type == EntityType.SECRET;
        if (value.length() >= (secret ? propagationMinLengthSecret : propagationMinLength)) {
            // One literal, one type, chosen independently of file order.
            literals.merge(value, type, (a, b) -> a.ordinal() <= b.ordinal() ? a : b);
            if (secret && value.length() < propagationMinLength) {
                tokenLiterals.add(value);
            }
        }
    }

    private static String detectedKey(Detection d) {
        return d.type() + "|" + GlobalValueMapper.canonical(d.type(), d.value());
    }

    private void allocate() {
        // Named by mappings-file line before the mapper refuses it: a fixed replacement equal to a detected value.
        TreeSet<Integer> conflicts = new TreeSet<>();
        fixedReplacementLines.forEach((replacement, line) -> {
            if (mapper.isOriginal(replacement)) {
                conflicts.add(line);
            }
        });
        if (!conflicts.isEmpty()) {
            throw new MappingsConflictException("Mappings file line " + conflicts.first()
                    + ": the replacement equals a value detected in the input; choose another replacement");
        }
        mapper.allocate();
        buildMatchers();
    }

    /** The matchers pass 2 and the gate use, built from every original pass 1 found. */
    private void buildMatchers() {
        literalMatcher = new LiteralMatcher(new ArrayList<>(literals.keySet()), false);
        strictMatcher = new LiteralMatcher(new ArrayList<>(strictOriginals), false);
        // One case-insensitive matcher for every other original: the folded ones first, then emails and IPs.
        List<String> folded = new ArrayList<>(foldedOriginals);
        int plain = folded.size();
        folded.addAll(addressOriginals.keySet());
        foldedRules = new byte[folded.size()];
        for (int i = plain; i < folded.size(); i++) {
            foldedRules[i] = addressOriginals.get(folded.get(i)) == EntityType.EMAIL ? RULE_EMAIL : RULE_IP;
        }
        foldedMatcher = new LiteralMatcher(folded, true);
        accountMatcher = new LiteralMatcher(new ArrayList<>(accountDigits), false);
        banIdMatcher = new LiteralMatcher(new ArrayList<>(banIds), true);
    }

    /** Every occurrence of a known BAN employee ID, in any case, with no ASCII letter or digit directly around it. */
    private void banIdForms(String text, LiteralMatcher.Sink sink) {
        banIdMatcher.scan(text, (start, end, v) -> {
            if ((start == 0 || !Texts.isAsciiAlphanumeric(text.charAt(start - 1)))
                    && (end == text.length() || !Texts.isAsciiAlphanumeric(text.charAt(end)))) {
                sink.accept(start, end, v);
            }
        });
    }

    /** Hits plus every occurrence of a known BAN employee ID; the longest span wins. */
    private List<Detection> withBanIds(String text, List<Detection> hits) {
        List<Detection> candidates = new ArrayList<>(hits);
        banIdForms(text, (start, end, v) ->
                candidates.add(new Detection(start, end, EntityType.EMPLOYEE_ID, text.substring(start, end))));
        return candidates.size() == hits.size() ? hits : DetectionEngine.resolveOverlaps(candidates);
    }

    /** Pass-1 hits plus every propagated original (account layouts, BAN IDs, literals); just the hits if switched off. */
    private List<Detection> propagated(String text, List<Detection> hits, boolean path) {
        if (!propagate) {
            return hits;
        }
        return withLiterals(text, withBanIds(text, withAccountForms(text, hits)), literalMatcher, literals,
                tokenLiterals, path);
    }

    /**
     * Every occurrence of a known account number in any layout: its digits in one run of digits joined by single
     * spaces or hyphens (1234 5678 9012, 1234-5678-9012, 123456789012), with no digit directly before or after.
     * Reported as [start, end) of the occurrence and the index of the account in {@link #accountMatcher}.
     */
    private void accountForms(String text, LiteralMatcher.Sink sink) {
        if (accountMatcher.isEmpty()) {
            return;
        }
        int n = text.length();
        int i = 0;
        while (i < n) {
            if (!isDigit(text.charAt(i))) {
                i++;
                continue;
            }
            StringBuilder digits = new StringBuilder();
            List<Integer> positions = new ArrayList<>();
            int j = i;
            while (j < n) {
                char c = text.charAt(j);
                if (isDigit(c)) {
                    digits.append(c);
                    positions.add(j);
                    j++;
                } else if ((c == ' ' || c == '-') && j + 1 < n && isDigit(text.charAt(j + 1))) {
                    j++;
                } else {
                    break;
                }
            }
            accountMatcher.scan(digits.toString(), (s, e, v) -> {
                int start = positions.get(s);
                int end = positions.get(e - 1) + 1;
                if ((start == 0 || !isDigit(text.charAt(start - 1))) && (end == n || !isDigit(text.charAt(end)))) {
                    sink.accept(start, end, v);
                }
            });
            i = j;
        }
    }

    /** Pass-1 hits plus every other layout of a known account number; the longest span wins. */
    private List<Detection> withAccountForms(String text, List<Detection> hits) {
        List<Detection> candidates = new ArrayList<>(hits);
        accountForms(text, (start, end, v) -> {
            String digits = accountMatcher.value(v);
            candidates.add(new Detection(start, end, literals.getOrDefault(digits, EntityType.ACCOUNT),
                    text.substring(start, end)));
        });
        return candidates.size() == hits.size() ? hits : DetectionEngine.resolveOverlaps(candidates);
    }

    private static final byte RULE_DIGITS = 0;
    private static final byte RULE_EMAIL = 1;
    private static final byte RULE_IP = 2;

    /**
     * Whether a known email or IP found at [start, end) stands alone. An IP needs no letter, digit or '.' directly
     * before or after it (10.0.0.1 is not inside 110.0.0.12 or 10.0.0.15); an email needs no letter, digit, '.', '_'
     * or '-' there. A '.' after it that ends a sentence still counts as a boundary: one followed by the end of the
     * text or by anything but a letter or digit ("at 10.0.0.1." matches; "10.0.0.1.5" does not).
     */
    static boolean addressBoundaries(String text, int start, int end, boolean email) {
        if (start > 0 && addressChar(text.charAt(start - 1), email)) {
            return false;
        }
        if (end == text.length()) {
            return true;
        }
        char after = text.charAt(end);
        if (after == '.') {
            return end + 1 == text.length() || !Character.isLetterOrDigit(text.charAt(end + 1));
        }
        return !addressChar(after, email);
    }

    private static boolean addressChar(char c, boolean email) {
        return Character.isLetterOrDigit(c) || c == '.' || (email && (c == '_' || c == '-'));
    }

    // --- pass 2 ---

    private List<Output> pass2(List<Source> sources, Pass1 pass1) {
        List<Output> outputs = new ArrayList<>();
        Set<String> written = new HashSet<>();
        for (Source s : sources) {
            Rewritten path = rewrite(s.path(), propagated(s.path(), pass1.pathHits().get(s.path()), true));
            if (!written.add(path.text())) {
                throw new PathCollisionException(path.text());
            }
            Rewritten text = s.binary() ? null : rewrite(s.text(),
                    propagated(s.text(), pass1.contentHits().get(s.path()), false));
            outputs.add(new Output(s, path.text(), path.spans(), text == null ? null : text.text(),
                    text == null ? List.of() : text.spans()));
        }
        return outputs;
    }

    /**
     * Pass-1 detections plus every accepted literal occurrence of a propagated original, found in one scan; the
     * longest span wins. The matcher reports every occurrence, so the candidates and the choice among them are the
     * same as one search per literal.
     *
     * @param literals      original text to its type; {@code matcher} must be built from these keys
     * @param tokenLiterals short secrets: whole tokens only, and never in a path
     * @param path          whether {@code text} is a relative path rather than file contents
     */
    static List<Detection> withLiterals(String text, List<Detection> hits, LiteralMatcher matcher,
                                        Map<String, EntityType> literals, Set<String> tokenLiterals, boolean path) {
        List<Detection> candidates = new ArrayList<>(hits); // first: wins exact ties
        matcher.scan(text, (start, end, v) -> {
            String literal = matcher.value(v);
            if (literalAt(text, literal, start, tokenLiterals, path)) {
                candidates.add(new Detection(start, end, literals.get(literal), literal));
            }
        });
        return candidates.size() == hits.size() ? hits : DetectionEngine.resolveOverlaps(candidates);
    }

    /**
     * Whether the occurrence of {@code literal} at {@code start} counts: short secrets only as whole tokens and only in
     * file contents (a password "test" must not rename src/test); everything else with digit boundaries.
     */
    static boolean literalAt(String text, String literal, int start, Set<String> tokenLiterals, boolean path) {
        int end = start + literal.length();
        if (tokenLiterals.contains(literal)) {
            return !path && tokenBoundaries(text, start, end);
        }
        return digitBoundaries(text, start, end);
    }

    /** No letter, number or '_' (by code point, as regex {@code [\\p{L}\\p{N}_]}) directly before or after. */
    static boolean wordBoundaries(String text, int start, int end) {
        return (start == 0 || !isWordCodePoint(text.codePointBefore(start)))
                && (end == text.length() || !isWordCodePoint(text.codePointAt(end)));
    }

    private static boolean isWordCodePoint(int cp) {
        int type = Character.getType(cp);
        return Character.isLetter(cp) || type == Character.DECIMAL_DIGIT_NUMBER || type == Character.LETTER_NUMBER
                || type == Character.OTHER_NUMBER || cp == '_';
    }

    /** No letter, digit or '_' directly before or after: tig3r is not inside tig3rs or my_tig3r. */
    private static boolean tokenBoundaries(String text, int start, int end) {
        return (start == 0 || !isWordChar(text.charAt(start - 1))) && (end == text.length() || !isWordChar(text.charAt(end)));
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    /** A value that starts (ends) with a digit must not have a digit before (after) it: 123 is not inside 91234. */
    private static boolean digitBoundaries(String text, int start, int end) {
        boolean before = isDigit(text.charAt(start)) && start > 0 && isDigit(text.charAt(start - 1));
        boolean after = isDigit(text.charAt(end - 1)) && end < text.length() && isDigit(text.charAt(end));
        return !before && !after;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private Rewritten rewrite(String text, List<Detection> hits) {
        StringBuilder b = new StringBuilder(text.length());
        List<int[]> spans = new ArrayList<>();
        int pos = 0;
        for (Detection d : hits) {
            b.append(text, pos, d.start());
            int start = b.length();
            b.append(mapper.replacementFor(d.type(), d.value()));
            spans.add(new int[]{start, b.length()});
            pos = d.end();
        }
        return new Rewritten(b.append(text, pos, text.length()).toString(), spans);
    }

    // --- verification gate ---

    /**
     * Rescans every output path and text with all detectors and searches it for every registered original. A detection
     * that lies inside a replacement is expected (a scrambled PAN is still PAN-shaped); anything else fails the job.
     * Findings name the file and line only.
     */
    private void verify(List<Output> outputs) {
        Set<String> findings = new TreeSet<>();
        for (Output o : outputs) {
            check(o.path(), o.pathSpans(), o.path() + " (file name)", null, true, findings);
            if (o.text() != null) {
                check(o.text(), o.textSpans(), o.path(), o.text(), false, findings);
            }
        }
        if (!findings.isEmpty()) {
            StringBuilder b = new StringBuilder("Output verification failed: " + findings.size()
                    + " location(s) still hold a sensitive value. Nothing was written:");
            findings.forEach(f -> b.append("\n  ").append(f));
            throw new VerificationFailedException(b.toString());
        }
    }

    /**
     * One file's checks: every detection outside a replacement, or equal to a known email or IP; then one scan each
     * for propagated literals, '!' originals (exact case, whole word) and all other originals, emails and IPs included
     * (any case; digit boundaries, or the address boundaries for emails and IPs); known account numbers in any layout;
     * known BAN employee IDs in any case;
     * and, unless switched off, key=value credentials left outside every replacement
     * ({@link PatternDetector#leftoverCredentials}).
     */
    private void check(String text, List<int[]> spans, String where, String lines, boolean path, Set<String> findings) {
        TreeMap<Integer, Integer> replaced = new TreeMap<>();
        spans.forEach(s -> replaced.put(s[0], s[1]));
        for (Detection d : path ? pathDetections(verifier, text) : verifier.detect(text)) {
            Map.Entry<Integer, Integer> span = replaced.floorEntry(d.start());
            if (span == null || d.end() > span.getValue()
                    || (GATE_BY_DETECTION.contains(d.type()) && detectedOriginals.contains(detectedKey(d)))) {
                findings.add(location(where, lines, d.start()));
            }
        }
        literalMatcher.scan(text, (start, end, v) -> {
            if (literalAt(text, literalMatcher.value(v), start, tokenLiterals, path)) {
                findings.add(location(where, lines, start));
            }
        });
        strictMatcher.scan(text, (start, end, v) -> {
            if (wordBoundaries(text, start, end)) {
                findings.add(location(where, lines, start));
            }
        });
        foldedMatcher.scan(text, (start, end, v) -> {
            byte rule = foldedRules[v];
            boolean hit = rule == RULE_DIGITS ? digitBoundaries(text, start, end)
                    : addressBoundaries(text, start, end, rule == RULE_EMAIL);
            if (hit) {
                findings.add(location(where, lines, start));
            }
        });
        accountForms(text, (start, end, v) -> {
            if (!insideReplacement(replaced, start, end)) {
                findings.add(location(where, lines, start));
            }
        });
        banIdForms(text, (start, end, v) -> findings.add(location(where, lines, start)));
        if (options.credentialGate()) {
            for (int start : PatternDetector.leftoverCredentials(text, (s, e) -> insideReplacement(replaced, s, e))) {
                findings.add(location(where, lines, start));
            }
        }
    }

    private static boolean insideReplacement(TreeMap<Integer, Integer> replaced, int start, int end) {
        Map.Entry<Integer, Integer> span = replaced.floorEntry(start);
        return span != null && end <= span.getValue();
    }

    private static String location(String where, String text, int pos) {
        if (text == null) {
            return where;
        }
        int line = 1;
        for (int i = 0; i < pos; i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return where + ":" + line;
    }

    // --- reading and encodings ---

    /** The real path of a directory that may not exist yet, so symlinks (macOS /var) cannot hide nesting. */
    private static Path realPathOf(Path path) throws IOException {
        Path absolute = path.toAbsolutePath().normalize();
        Path existing = absolute;
        while (existing != null && !Files.exists(existing)) {
            existing = existing.getParent();
        }
        return existing == null ? absolute : existing.toRealPath().resolve(existing.relativize(absolute));
    }

    /**
     * Walks the tree without following links. A folder an exclude glob or a built-in rule names is pruned
     * ({@link FileVisitResult#SKIP_SUBTREE}) at any depth: nothing in it is listed or opened. A file an exclude glob or
     * a built-in rule names is recorded and never read. Keys and certificates are excluded even with
     * --no-default-excludes.
     */
    private Inventory read(Path root) throws IOException {
        List<Path> files = new ArrayList<>();
        List<String> symlinks = new ArrayList<>();
        Exclusions exclusions = new Exclusions();
        List<String> unprocessable = new ArrayList<>();
        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                visitSpy.accept(dir);
                if (dir.equals(root)) {
                    return FileVisitResult.CONTINUE;
                }
                Exclusions.Reason reason = excludedFolder(root, dir);
                if (reason != null) {
                    exclusions.add(reason, relative(root, dir) + "/");
                    return FileVisitResult.SKIP_SUBTREE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                visitSpy.accept(file);
                String rel = relative(root, file);
                Exclusions.Reason reason = matchesAny(excludedFiles, rel) ? Exclusions.Reason.USER_EXCLUDE : null;
                if (reason == null && !attrs.isSymbolicLink()) {
                    reason = excludedFileByName(file.getFileName().toString());
                }
                if (reason != null) {
                    exclusions.add(reason, rel);
                } else if (attrs.isSymbolicLink()) {
                    symlinks.add(rel);
                } else if (attrs.isRegularFile()) {
                    files.add(file);
                } else {
                    unprocessable.add(rel + " (not a regular file)");
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException e) {
                // A folder that cannot be opened is still left out by name when a rule names it.
                if (!file.equals(root) && Files.isDirectory(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                    Exclusions.Reason reason = excludedFolder(root, file);
                    if (reason != null) {
                        exclusions.add(reason, relative(root, file) + "/");
                        return FileVisitResult.CONTINUE;
                    }
                }
                unprocessable.add(relative(root, file) + " (unreadable)");
                return FileVisitResult.CONTINUE;
            }
        });
        files.sort(Comparator.naturalOrder());

        List<Source> sources = new ArrayList<>();
        for (Path p : files) {
            String rel = relative(root, p);
            byte[] bytes;
            try {
                readSpy.accept(p);
                bytes = Files.readAllBytes(p);
            } catch (IOException e) {
                unprocessable.add(rel + " (unreadable)");
                continue;
            }
            Decoded decoded = decode(rel, bytes);
            if (decoded.source() != null) {
                sources.add(decoded.source());
            } else if (decoded.problem().equals(BINARY) && allowedBinary(rel)) {
                sources.add(new Source(rel, bytes, null, null, null));
            } else {
                unprocessable.add(rel + " (" + decoded.problem() + ")");
            }
        }
        unprocessable.sort(Comparator.naturalOrder());
        symlinks.sort(Comparator.naturalOrder());
        exclusions.sort();
        return new Inventory(sources, unprocessable, symlinks, exclusions);
    }

    /** The reason a folder is pruned: an exclude glob first, then (unless switched off) a built-in rule; or null. */
    private Exclusions.Reason excludedFolder(Path root, Path dir) {
        if (matchesAny(excludedFolders, relative(root, dir))) {
            return Exclusions.Reason.USER_EXCLUDE;
        }
        return options.noDefaultExcludes() ? null : Exclusions.builtInFolder(dir);
    }

    /** The built-in reason a file is never read, by name; with --no-default-excludes only keys and certificates. */
    private Exclusions.Reason excludedFileByName(String name) {
        if (options.noDefaultExcludes()) {
            return Exclusions.isKeyOrCertificate(name) ? Exclusions.Reason.KEYS_AND_CERTIFICATES : null;
        }
        return Exclusions.builtInFile(name);
    }

    private static boolean matchesAny(List<PathMatcher> matchers, String rel) {
        Path path = Path.of(rel);
        for (PathMatcher m : matchers) {
            if (m.matches(path)) {
                return true;
            }
        }
        return false;
    }

    private static String relative(Path root, Path p) {
        return root.relativize(p).toString().replace('\\', '/');
    }

    private boolean allowedBinary(String rel) {
        Path path = Path.of(rel);
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        int dot = name.lastIndexOf('.');
        if (Exclusions.isKeyOrCertificate(name)
                || (dot >= 0 && REFUSED_BINARY_TYPES.contains(name.substring(dot + 1)))) {
            return false; // never copied unchanged, whatever the glob
        }
        for (int i = 0; i < allowedBinaries.size(); i++) {
            boolean byPath = options.allowBinaries().get(i).contains("/");
            if (allowedBinaries.get(i).matches(byPath ? path : path.getFileName())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Keystore by extension; PDF by its %PDF- header (binary, like a compressed PDF); UTF-32/UTF-16 by byte-order mark; UTF-16 without one by its NUL pattern, or by its content
     * when the bytes read as ISO-8859-1 are mostly control characters (non-Latin text such as Hindi); then UTF-8,
     * falling back to ISO-8859-1 (which maps every byte, so unchanged bytes are written back exactly). Anything else
     * with NUL bytes is binary; mostly-control text without NUL bytes that is not clearly UTF-16 is unprocessable.
     */
    private static Decoded decode(String rel, byte[] bytes) {
        int dot = rel.lastIndexOf('.');
        if (dot >= 0 && KEYSTORE_EXTENSIONS.contains(rel.substring(dot + 1).toLowerCase(Locale.ROOT))) {
            return new Decoded(null, "keystore");
        }
        // A PDF is never masked as text, even when uncompressed: rewriting it as Latin-1 text leaks and corrupts it.
        if (startsWith(bytes, '%', 'P', 'D', 'F', '-')) {
            return new Decoded(null, BINARY);
        }
        if (startsWith(bytes, 0x00, 0x00, 0xFE, 0xFF)) {
            return strict(rel, bytes, Charset.forName("UTF-32BE"), 4);
        }
        if (startsWith(bytes, 0xFF, 0xFE, 0x00, 0x00)) {
            return strict(rel, bytes, Charset.forName("UTF-32LE"), 4);
        }
        if (startsWith(bytes, 0xFE, 0xFF)) {
            return strict(rel, bytes, StandardCharsets.UTF_16BE, 2);
        }
        if (startsWith(bytes, 0xFF, 0xFE)) {
            return strict(rel, bytes, StandardCharsets.UTF_16LE, 2);
        }
        if (hasNul(bytes)) {
            Charset utf16 = utf16ByNulPattern(bytes);
            if (utf16 != null) {
                return strict(rel, bytes, utf16, 0);
            }
            Decoded byContent = mostlyControl(bytes) ? utf16ByContent(rel, bytes) : null;
            return byContent != null ? byContent : new Decoded(null, BINARY);
        }
        if (mostlyControl(bytes)) { // not plausible as single-byte text: UTF-16 or nothing, never a silent guess
            Decoded byContent = utf16ByContent(rel, bytes);
            return byContent != null ? byContent : new Decoded(null, UNKNOWN_ENCODING);
        }
        Decoded utf8 = strict(rel, bytes, StandardCharsets.UTF_8, 0);
        return utf8.source() != null ? utf8
                : new Decoded(new Source(rel, null, new String(bytes, StandardCharsets.ISO_8859_1),
                StandardCharsets.ISO_8859_1, new byte[0]), null);
    }

    private static Decoded strict(String rel, byte[] bytes, Charset charset, int bomLength) {
        try {
            String text = charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes, bomLength, bytes.length - bomLength)).toString();
            if (bomLength > 0 || charset != StandardCharsets.UTF_8) {
                if (text.indexOf('\0') >= 0) {
                    return new Decoded(null, UNKNOWN_ENCODING);
                }
            }
            byte[] bom = new byte[bomLength];
            System.arraycopy(bytes, 0, bom, 0, bomLength);
            return new Decoded(new Source(rel, null, text, charset, bom), null);
        } catch (CharacterCodingException e) {
            return new Decoded(null, charset == StandardCharsets.UTF_8 ? BINARY : UNKNOWN_ENCODING);
        }
    }

    /**
     * UTF-16 without a byte-order mark: mostly-ASCII text has a NUL in every high byte, so NULs sit almost only on odd
     * positions (little-endian) or even positions (big-endian).
     */
    private static Charset utf16ByNulPattern(byte[] bytes) {
        if (bytes.length % 2 != 0) {
            return null;
        }
        int pairs = Math.min(bytes.length, SNIFF) / 2;
        int evenNul = 0;
        int oddNul = 0;
        for (int i = 0; i < pairs; i++) {
            evenNul += bytes[2 * i] == 0 ? 1 : 0;
            oddNul += bytes[2 * i + 1] == 0 ? 1 : 0;
        }
        if (oddNul >= pairs * 0.6 && evenNul <= pairs * 0.05) {
            return StandardCharsets.UTF_16LE;
        }
        if (evenNul >= pairs * 0.6 && oddNul <= pairs * 0.05) {
            return StandardCharsets.UTF_16BE;
        }
        return null;
    }

    /**
     * UTF-16 without a byte-order mark or NUL pattern, recognised by content: an even length, a strict decode (no
     * unpaired surrogates) that is mostly letters, combining marks or spaces. When both byte orders qualify, the one
     * whose high bytes take far fewer distinct values wins (Hindi: 0x09 and 0x00); otherwise the encoding is doubtful
     * and the file is unprocessable. Null when neither byte order qualifies.
     */
    private static Decoded utf16ByContent(String rel, byte[] bytes) {
        if (bytes.length == 0 || bytes.length % 2 != 0) {
            return null;
        }
        String le = plausibleUtf16(bytes, StandardCharsets.UTF_16LE);
        String be = plausibleUtf16(bytes, StandardCharsets.UTF_16BE);
        if (le != null && be != null) {
            int leHigh = distinctBytes(bytes, 1);
            int beHigh = distinctBytes(bytes, 0);
            if (leHigh * 2 <= beHigh) {
                be = null;
            } else if (beHigh * 2 <= leHigh) {
                le = null;
            } else {
                return new Decoded(null, UNKNOWN_ENCODING);
            }
        }
        if (le != null) {
            return new Decoded(new Source(rel, null, le, StandardCharsets.UTF_16LE, new byte[0]), null);
        }
        if (be != null) {
            return new Decoded(new Source(rel, null, be, StandardCharsets.UTF_16BE, new byte[0]), null);
        }
        return null;
    }

    /** The strict decode when it is mostly (at least 70%) letters, combining marks or whitespace; else null. */
    private static String plausibleUtf16(byte[] bytes, Charset charset) {
        String text;
        try {
            text = charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return null; // includes unpaired surrogates
        }
        if (text.indexOf('\0') >= 0) {
            return null; // text has no U+0000; a 00 00 pair means binary
        }
        int total = 0;
        int wordLike = 0;
        for (int i = 0; i < text.length(); ) {
            int cp = text.codePointAt(i);
            i += Character.charCount(cp);
            total++;
            int type = Character.getType(cp);
            if ((Character.isLetter(cp) || Character.isWhitespace(cp) || type == Character.NON_SPACING_MARK
                    || type == Character.COMBINING_SPACING_MARK || type == Character.ENCLOSING_MARK)) {
                wordLike++;
            }
        }
        return wordLike >= total * 0.7 ? text : null;
    }

    /** Distinct byte values at positions offset, offset + 2, ... within the sniffed prefix. */
    private static int distinctBytes(byte[] bytes, int offset) {
        boolean[] seen = new boolean[256];
        int distinct = 0;
        for (int i = offset; i < Math.min(bytes.length, SNIFF); i += 2) {
            if (!seen[bytes[i] & 0xFF]) {
                seen[bytes[i] & 0xFF] = true;
                distinct++;
            }
        }
        return distinct;
    }

    /**
     * Read as ISO-8859-1, more than half of the sniffed bytes are control characters (C0 or C1, tab included, line
     * breaks not): not plausible as single-byte text.
     */
    private static boolean mostlyControl(byte[] bytes) {
        int n = Math.min(bytes.length, SNIFF);
        int control = 0;
        for (int i = 0; i < n; i++) {
            int c = bytes[i] & 0xFF;
            if (Character.isISOControl(c) && c != '\n' && c != '\r') {
                control++;
            }
        }
        return n > 0 && control * 2 > n;
    }

    private static boolean hasNul(byte[] bytes) {
        for (int i = 0; i < Math.min(bytes.length, SNIFF); i++) {
            if (bytes[i] == 0) {
                return true;
            }
        }
        return false;
    }

    private static boolean startsWith(byte[] bytes, int... prefix) {
        if (bytes.length < prefix.length) {
            return false;
        }
        for (int i = 0; i < prefix.length; i++) {
            if ((bytes[i] & 0xFF) != prefix[i]) {
                return false;
            }
        }
        return true;
    }

    /** The masked text in the file's own encoding, byte-order mark included; fails rather than write a '?'. */
    private static byte[] encode(Output o) {
        Source s = o.source();
        try {
            ByteBuffer body = s.charset().newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(o.text()));
            byte[] out = new byte[s.bom().length + body.remaining()];
            System.arraycopy(s.bom(), 0, out, 0, s.bom().length);
            body.get(out, s.bom().length, body.remaining());
            return out;
        } catch (CharacterCodingException e) {
            throw new IllegalStateException("The masked text of " + o.path() + " cannot be written in " + s.charset());
        }
    }
}
