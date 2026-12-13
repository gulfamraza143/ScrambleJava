package com.scramble;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The fixed-replacement mappings file (scramble-mappings.properties): brand names, project names and domains
 * with the exact replacement the bank chose.
 *
 * <pre>
 * [brands]
 * ICICI Bank=Acme Bank        # case-insensitive; also matches IciciBank, icici_bank, ICICI-Bank, icici.bank
 * !SBI=Zeta                   # '!': exact case, whole word only
 * [projects]
 * FXTP=Orion
 * [domains]
 * icici.bank.in = acme.bank.in   # the domain and every subdomain, as whole hosts
 * icicibank.com                  # no '=': random replacement host, as before
 * </pre>
 *
 * <p>The file is sensitive: error messages carry line numbers only, never values.
 */
public final class FixedMappings {

    public enum Section {
        BRANDS("brands", EntityType.BRAND),
        PROJECTS("projects", EntityType.PROJECT_CODE),
        DOMAINS("domains", EntityType.BANK_DOMAIN);

        private final String label;
        private final EntityType type;

        Section(String label, EntityType type) {
            this.label = label;
            this.type = type;
        }

        public String label() {
            return label;
        }

        public EntityType type() {
            return type;
        }

        static Section byLabel(String label) {
            for (Section s : values()) {
                if (s.label.equals(label)) {
                    return s;
                }
            }
            return null;
        }
    }

    /** One mapping. {@code line} is the 1-based line in the file, used in messages instead of the values. */
    public record Entry(Section section, String original, String replacement, boolean strict, int line) {

        /** Words of a brand or project original (split on whitespace). */
        List<String> originalWords() {
            return Arrays.asList(original.split(" "));
        }

        /** Words of a brand or project replacement (split on whitespace and the separators _ - .). */
        List<String> replacementWords() {
            return Arrays.stream(replacement.split("[\\s_.-]+")).filter(w -> !w.isEmpty()).toList();
        }

        public String describe() {
            return "[" + section.label() + "] line " + line + (strict ? " (!)" : "");
        }
    }

    private static final Pattern DOMAIN = Pattern.compile(
            "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+");

    private final List<Entry> entries;
    private final List<String> randomDomains;

    private FixedMappings(List<Entry> entries, List<String> randomDomains) {
        this.entries = List.copyOf(entries);
        this.randomDomains = List.copyOf(randomDomains);
    }

    public static FixedMappings empty() {
        return new FixedMappings(List.of(), List.of());
    }

    /** Reads and validates the file; throws {@link IllegalArgumentException} naming the offending line. */
    public static FixedMappings load(Path file) throws IOException {
        return parse(Files.readAllLines(file, StandardCharsets.UTF_8));
    }

    static FixedMappings parse(List<String> lines) {
        Section section = null;
        List<Entry> entries = new ArrayList<>();
        List<String> randomDomains = new ArrayList<>();
        Map<String, Integer> originalLines = new HashMap<>(); // section + lower-case original -> line
        Map<String, Integer> allOriginals = new HashMap<>();  // lower-case original -> line, every section

        for (int i = 0; i < lines.size(); i++) {
            int n = i + 1;
            String line = lines.get(i);
            if (i == 0 && line.startsWith("﻿")) {
                line = line.substring(1);
            }
            line = line.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            if (line.startsWith("[")) {
                if (!line.endsWith("]")) {
                    throw error(n, "malformed section header");
                }
                section = Section.byLabel(line.substring(1, line.length() - 1).strip().toLowerCase(Locale.ROOT));
                if (section == null) {
                    throw error(n, "unknown section; expected [brands], [projects] or [domains]");
                }
                continue;
            }
            if (section == null) {
                throw error(n, "entry before any [brands], [projects] or [domains] section");
            }
            int eq = line.indexOf('=');
            String original = (eq < 0 ? line : line.substring(0, eq)).strip();
            String replacement = eq < 0 ? null : line.substring(eq + 1).strip();
            boolean strict = false;

            if (section == Section.DOMAINS) {
                if (original.startsWith("!")) {
                    throw error(n, "'!' is only allowed in [brands] and [projects]");
                }
                original = original.toLowerCase(Locale.ROOT);
                if (original.isEmpty() || (replacement != null && replacement.isEmpty())) {
                    throw error(n, "empty original or replacement");
                }
                if (!DOMAIN.matcher(original).matches()) {
                    throw error(n, "the original is not a domain name");
                }
                if (replacement != null) {
                    replacement = replacement.toLowerCase(Locale.ROOT);
                    if (!DOMAIN.matcher(replacement).matches()) {
                        throw error(n, "the replacement is not a domain name");
                    }
                }
            } else {
                if (eq < 0) {
                    throw error(n, "expected Original=Replacement");
                }
                if (original.startsWith("!")) {
                    strict = true;
                    original = original.substring(1).strip();
                }
                if (original.isEmpty() || replacement.isEmpty()) {
                    throw error(n, "empty original or replacement");
                }
                original = original.replaceAll("\\s+", " ");
            }

            Integer previous = originalLines.putIfAbsent(section + "|" + original.toLowerCase(Locale.ROOT), n);
            if (previous != null) {
                throw error(n, "the same original already appears on line " + previous + " of this section");
            }
            allOriginals.putIfAbsent(original.toLowerCase(Locale.ROOT), n);
            if (replacement == null) {
                randomDomains.add(original);
            } else {
                entries.add(new Entry(section, original, replacement, strict, n));
            }
        }
        validate(entries, allOriginals);
        return new FixedMappings(entries, randomDomains);
    }

    private static void validate(List<Entry> entries, Map<String, Integer> allOriginals) {
        Map<String, Integer> replacements = new HashMap<>();
        for (Entry e : entries) {
            String r = e.replacement().toLowerCase(Locale.ROOT);
            Integer shared = replacements.putIfAbsent(r, e.line());
            if (shared != null) {
                throw error(e.line(), "has the same replacement as line " + shared);
            }
            Integer original = allOriginals.get(r);
            if (original != null) {
                throw error(e.line(), "the replacement equals the original on line " + original);
            }
        }
        // A replacement that starts or ends another one makes restoration ambiguous, unless the originals are related
        // the same way (ICICI=Acme with ICICI Bank=Acme Bank). Brands and projects share one namespace; domains are
        // compared among themselves (a brand Acme and a domain acme.bank.in are expected).
        for (int i = 0; i < entries.size(); i++) {
            for (int j = i + 1; j < entries.size(); j++) {
                Entry a = entries.get(i);
                Entry b = entries.get(j);
                if ((a.section() == Section.DOMAINS) != (b.section() == Section.DOMAINS)) {
                    continue;
                }
                String x = a.replacement().toLowerCase(Locale.ROOT);
                String y = b.replacement().toLowerCase(Locale.ROOT);
                String ox = a.original().toLowerCase(Locale.ROOT);
                String oy = b.original().toLowerCase(Locale.ROOT);
                boolean clash = (x.startsWith(y) && !ox.startsWith(oy)) || (y.startsWith(x) && !oy.startsWith(ox))
                        || (x.endsWith(y) && !ox.endsWith(oy)) || (y.endsWith(x) && !oy.endsWith(ox));
                if (clash) {
                    throw error(b.line(), "the replacement is a prefix or suffix of the replacement on line " + a.line()
                            + " (or the other way round)");
                }
            }
        }
    }

    private static IllegalArgumentException error(int line, String message) {
        return new IllegalArgumentException("Mappings file line " + line + ": " + message);
    }

    public List<Entry> entries() {
        return entries;
    }

    /** [domains] lines without '=': hosts under them keep the random replacement. */
    public List<String> randomDomains() {
        return randomDomains;
    }

    public boolean isEmpty() {
        return entries.isEmpty() && randomDomains.isEmpty();
    }

    public long count(Section section) {
        return entries.stream().filter(e -> e.section() == section).count();
    }

    /**
     * The config lists with every term and domain covered by a fixed entry removed, so one value is never given both
     * a fixed and a random replacement; random-host domains are added to the bank domains. Without mappings the
     * config is returned unchanged.
     */
    ScrambleConfig applyTo(ScrambleConfig config) {
        if (isEmpty()) {
            return config;
        }
        Set<String> covered = new java.util.HashSet<>();
        Set<String> mappedDomains = new java.util.HashSet<>();
        for (Entry e : entries) {
            if (e.section() == Section.DOMAINS) {
                mappedDomains.add(e.original());
            } else {
                for (String sep : FixedMappingDetector.SEPARATORS) {
                    covered.add(String.join(sep, e.originalWords()).toLowerCase(Locale.ROOT));
                }
            }
        }
        Set<String> bankDomains = new LinkedHashSet<>();
        config.bankDomains().stream().filter(d -> !mappedDomains.contains(d.toLowerCase(Locale.ROOT))).forEach(bankDomains::add);
        bankDomains.addAll(randomDomains);
        return new ScrambleConfig(
                config.brandTerms().stream().filter(t -> !covered.contains(t.toLowerCase(Locale.ROOT))).toList(),
                config.projectCodenames().stream().filter(t -> !covered.contains(t.toLowerCase(Locale.ROOT))).toList(),
                List.copyOf(bankDomains),
                config.internalDomainSuffixes(),
                config.propagationMinLength(),
                config.propagationMinLengthSecret(),
                config.defaultExcludes(),
                config.ifscBrandPrefixes(),
                config.employeeIdSafePrefix(),
                config.employeeIdPatterns());
    }

    /**
     * Every form a fixed replacement can take in the output, lower-cased: random replacements must never equal one.
     */
    Set<String> reservedReplacements() {
        Set<String> out = new LinkedHashSet<>();
        for (Entry e : entries) {
            out.add(e.replacement().toLowerCase(Locale.ROOT));
            if (e.section() != Section.DOMAINS) {
                for (String sep : FixedMappingDetector.SEPARATORS) {
                    out.add(String.join(sep, e.replacementWords()).toLowerCase(Locale.ROOT));
                }
            }
        }
        return out;
    }

    /**
     * The replacements as non-strict originals (same section and line), so a detector built from this finds
     * replacements that already occur in the input. Not validated: it is only used for searching.
     */
    FixedMappings inverted() {
        List<Entry> inverted = entries.stream()
                .map(e -> new Entry(e.section(), e.section() == Section.DOMAINS
                        ? e.replacement() : e.replacement().strip().replaceAll("\\s+", " "),
                        e.original(), false, e.line()))
                .toList();
        return new FixedMappings(inverted, List.of());
    }
}
