package com.scramble;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * What a job leaves out of the output, and why. Built-in rules decide, by name alone and without opening anything,
 * which folders (version control, dependency and tool folders, build output, system metadata) and which files (system
 * metadata, compiled files, keys and certificates) are never read, masked or copied; every left-out path is recorded
 * under one reason so the summary can list it.
 *
 * <p>Paths are relative to the input with '/' separators; folders end in '/'. Only paths are kept, never contents.
 * Each path is kept as in the input (for the sensitive sibling report) and, once {@link #sanitise} has run, as shown
 * on the console.
 */
public final class Exclusions {

    /** Why a path was left out. The order is the order of the summary. */
    public enum Reason {
        VERSION_CONTROL("version control"),
        DEPENDENCY_FOLDER("dependency and tool folders"),
        BUILD_OUTPUT("build output"),
        SYSTEM_METADATA("system metadata"),
        COMPILED("compiled files"),
        KEYS_AND_CERTIFICATES("keys and certificates"),
        USER_EXCLUDE("user --exclude / default.excludes");

        private final String label;

        Reason(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        /** Whether --strict stops the job for this reason. Folders, metadata and compiled files never do. */
        public boolean refusedWhenStrict() {
            return this == KEYS_AND_CERTIFICATES;
        }
    }

    /** Most paths printed per reason in the summary; the full list goes to {@link #reportFile}. */
    public static final int SUMMARY_LIMIT = 200;

    private static final Set<String> VERSION_CONTROL = Set.of(".git", ".svn", ".hg");
    private static final Set<String> DEPENDENCY_FOLDERS = Set.of("node_modules", ".venv", "venv", "__pycache__",
            ".idea", ".vscode", ".gradle", ".m2", ".tox", "bower_components", ".pytest_cache", ".mypy_cache");
    /** Two-level folders: parent name, then folder name. */
    private static final Map<String, String> NESTED_DEPENDENCY_FOLDERS = Map.of(".mvn", "wrapper");
    private static final Set<String> METADATA_FOLDERS = Set.of("__MACOSX");
    /** Build-output names: excluded only when one of {@link #BUILD_FILES} sits in the parent folder. */
    private static final Set<String> BUILD_OUTPUT_NAMES = Set.of("target", "build", "dist", "out");
    private static final List<String> BUILD_FILES = List.of("pom.xml", "build.gradle", "build.gradle.kts",
            "package.json", "setup.py", "pyproject.toml", "Cargo.toml");
    /** .NET / Eclipse output: excluded only beside a *.csproj, .project or .classpath. */
    private static final Set<String> DOTNET_OUTPUT_NAMES = Set.of("bin", "obj");
    private static final List<String> DOTNET_PROJECT_FILES = List.of(".project", ".classpath");

    private static final Set<String> METADATA_FILES = Set.of(".ds_store", "thumbs.db");
    private static final Set<String> COMPILED_EXTENSIONS = Set.of("class", "jar", "war", "ear", "so", "dylib",
            "dll", "exe", "pyc", "o", "a");
    /** Keys, certificates and keystores (jceks and bks too: they are keystores like jks). Never copied. */
    private static final Set<String> KEY_EXTENSIONS = Set.of("key", "pem", "crt", "cer", "csr", "der", "ppk", "pub",
            "jks", "p12", "pfx", "keystore", "jceks", "bks");
    private static final Set<String> KEY_NAMES = Set.of("id_rsa", "known_hosts", "authorized_keys");

    /** One left-out path: as in the input, and as shown on the console (null until sanitised). */
    private static final class Item {
        final String original;
        String display;

        Item(String original) {
            this.original = original;
        }
    }

    private final Map<Reason, List<Item>> items = new EnumMap<>(Reason.class);

    /**
     * The built-in reason a folder is never opened, or null. Matched at any depth by folder name; build-output names
     * only when their parent holds a build file, so a source package named build is kept. Reads at most the parent's
     * listing, never the folder itself.
     */
    static Reason builtInFolder(Path dir) {
        Path nameOf = dir.getFileName();
        if (nameOf == null) {
            return null;
        }
        String name = nameOf.toString();
        if (VERSION_CONTROL.contains(name)) {
            return Reason.VERSION_CONTROL;
        }
        if (DEPENDENCY_FOLDERS.contains(name)) {
            return Reason.DEPENDENCY_FOLDER;
        }
        if (METADATA_FOLDERS.contains(name)) {
            return Reason.SYSTEM_METADATA;
        }
        Path parent = dir.getParent();
        if (parent == null) {
            return null;
        }
        if (parent.getFileName() != null && name.equals(NESTED_DEPENDENCY_FOLDERS.get(parent.getFileName().toString()))) {
            return Reason.DEPENDENCY_FOLDER;
        }
        if (BUILD_OUTPUT_NAMES.contains(name) && anyRegularFile(parent, BUILD_FILES)) {
            return Reason.BUILD_OUTPUT;
        }
        if (DOTNET_OUTPUT_NAMES.contains(name)
                && (anyRegularFile(parent, DOTNET_PROJECT_FILES) || hasCsproj(parent))) {
            return Reason.BUILD_OUTPUT;
        }
        return null;
    }

    private static boolean anyRegularFile(Path parent, List<String> names) {
        for (String n : names) {
            if (Files.isRegularFile(parent.resolve(n), LinkOption.NOFOLLOW_LINKS)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasCsproj(Path parent) {
        try (DirectoryStream<Path> s = Files.newDirectoryStream(parent, "*.csproj")) {
            for (Path p : s) {
                if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                    return true;
                }
            }
        } catch (IOException e) {
            return false;
        }
        return false;
    }

    /** The built-in reason a file is never opened, decided by its name alone (case ignored), or null. */
    static Reason builtInFile(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (KEY_NAMES.contains(lower)) {
            return Reason.KEYS_AND_CERTIFICATES;
        }
        if (METADATA_FILES.contains(lower) || fileName.startsWith("._")) {
            return Reason.SYSTEM_METADATA;
        }
        int dot = lower.lastIndexOf('.');
        if (dot < 0) {
            return null;
        }
        String ext = lower.substring(dot + 1);
        if (KEY_EXTENSIONS.contains(ext)) {
            return Reason.KEYS_AND_CERTIFICATES;
        }
        if (COMPILED_EXTENSIONS.contains(ext)) {
            return Reason.COMPILED;
        }
        return null;
    }

    /** Whether a file name is a key, certificate or keystore: never copied, even with --no-default-excludes. */
    static boolean isKeyOrCertificate(String fileName) {
        return builtInFile(fileName) == Reason.KEYS_AND_CERTIFICATES;
    }

    /** "&lt;output&gt;-excluded-files.txt" beside the output folder, never inside it. */
    public static Path reportFile(Path output) {
        return siblingFile(output, "-excluded-files.txt");
    }

    /** "&lt;output&gt;&lt;suffix&gt;" beside the output folder, never inside it. */
    static Path siblingFile(Path output, String suffix) {
        Path abs = output.toAbsolutePath().normalize();
        String name = (abs.getFileName() == null ? "output" : abs.getFileName().toString()) + suffix;
        return abs.resolveSibling(name);
    }

    /**
     * Writes {@code header} and then {@code lines} to {@code file} (replacing it; a link there is refused), creating
     * its folder. Used for the sensitive sibling lists of original paths.
     */
    static void writeLines(Path file, String header, List<String> lines) throws IOException {
        if (file.getParent() != null) {
            Files.createDirectories(file.getParent());
        }
        try (Writer w = Files.newBufferedWriter(file, StandardCharsets.UTF_8, StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            w.write(header);
            w.write('\n');
            for (String l : lines) {
                w.write(l);
                w.write('\n');
            }
        }
    }

    void add(Reason reason, String path) {
        items.computeIfAbsent(reason, r -> new ArrayList<>()).add(new Item(path));
    }

    void sort() {
        items.values().forEach(l -> l.sort(Comparator.comparing(i -> i.original)));
    }

    /** Sets the console form of the paths the summary prints (at most {@link #SUMMARY_LIMIT} per reason). */
    void sanitise(UnaryOperator<String> display) {
        items.values().forEach(l -> l.stream().limit(SUMMARY_LIMIT).forEach(i -> i.display = display.apply(i.original)));
    }

    /** The paths left out for {@code reason}, as in the input, sorted; empty when there are none. */
    public List<String> paths(Reason reason) {
        return items.getOrDefault(reason, List.of()).stream().map(i -> i.original).toList();
    }

    /** Every reason with at least one path, in summary order, with the input paths. */
    public Map<Reason, List<String>> byReason() {
        Map<Reason, List<String>> copy = new EnumMap<>(Reason.class);
        items.forEach((r, l) -> copy.put(r, l.stream().map(i -> i.original).toList()));
        return Collections.unmodifiableMap(copy);
    }

    public int total() {
        return items.values().stream().mapToInt(List::size).sum();
    }

    public boolean isEmpty() {
        return total() == 0;
    }

    /** The input paths of every reason --strict refuses. */
    public List<String> refusedWhenStrict() {
        List<String> refused = new ArrayList<>();
        items.forEach((r, l) -> {
            if (r.refusedWhenStrict()) {
                l.forEach(i -> refused.add(i.original));
            }
        });
        return refused;
    }

    /**
     * The summary section: per reason, the count and at most {@code limit} sanitised paths, then "and N more". Never
     * prints an input path that was not sanitised.
     */
    public String describe(int limit) {
        StringBuilder b = new StringBuilder("Excluded (not read, not masked, not copied): ").append(total());
        items.forEach((reason, list) -> {
            b.append("\n  ").append(reason.label()).append(": ").append(list.size());
            list.stream().limit(limit).forEach(i -> b.append("\n    ").append(i.display == null ? "[path not shown]" : i.display));
            if (list.size() > limit) {
                b.append("\n    and ").append(list.size() - limit).append(" more");
            }
        });
        return b.toString();
    }

    /**
     * Writes every input path, by reason, to {@code file} (replacing it; a link there is refused). Paths only, never
     * contents. The file is sensitive: the paths are not sanitised.
     */
    void writeReport(Path file) throws IOException {
        List<String> lines = new ArrayList<>();
        for (Map.Entry<Reason, List<Item>> e : items.entrySet()) {
            lines.add("[" + e.getKey().label() + "] " + e.getValue().size());
            e.getValue().forEach(i -> lines.add(i.original));
        }
        writeLines(file, "# SENSITIVE: original (unsanitised) paths left out of the output. Paths only, never contents."
                + " Do not share.", lines);
    }
}
