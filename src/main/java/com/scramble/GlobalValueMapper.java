package com.scramble;

import java.util.Collection;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The single source of replacements for one masking job.
 *
 * <p>Usage is two-phase: {@link #register} every detected value (pass 1), call {@link #allocate} once, then ask
 * {@link #replacementFor} while rewriting (pass 2). Allocation walks the values in sorted order, so the result
 * depends only on the set of values and the key, never on the order files were read.
 *
 * <p>Guarantees, per job: one original (after normalisation) always gets the same replacement; no two
 * originals share a replacement; and no replacement equals any original value seen anywhere in the job.
 * Original values are held in memory only and are never logged.
 *
 * <p>Fixed replacements from the mappings file are registered with {@link #registerFixed} and used as given, never
 * generated; every form they can take is {@link #reserve reserved} first, so no random replacement can equal one.
 */
public final class GlobalValueMapper {

    private static final int MAX_ATTEMPTS = 1000;
    private static final Set<String> JAVA_KEYWORDS = Set.of(
            "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "const", "continue",
            "default", "do", "double", "else", "enum", "extends", "false", "final", "finally", "float", "for", "goto",
            "if", "implements", "import", "instanceof", "int", "interface", "long", "native", "new", "null", "package",
            "private", "protected", "public", "record", "return", "short", "static", "strictfp", "super", "switch",
            "synchronized", "this", "throw", "throws", "transient", "true", "try", "var", "void", "volatile", "while",
            "yield");

    private record Key(EntityType type, String canonical) {
    }

    /** No unused replacement is left for a value of {@link #type()}; the message names the type only, never a value. */
    public static final class ValueSpaceExhaustedException extends IllegalStateException {
        private final EntityType type;

        ValueSpaceExhaustedException(EntityType type) {
            super("No unique replacement left for a " + type + " value; the value space is exhausted");
            this.type = type;
        }

        public EntityType type() {
            return type;
        }
    }

    private final Scrambler scrambler;
    private final Map<EntityType, TreeSet<String>> registered = new EnumMap<>(EntityType.class);
    private final Set<String> originals = new HashSet<>();
    private final Set<String> issued = new HashSet<>();
    private final Map<Key, String> forward = new HashMap<>();
    private final Map<Key, String> reverse = new HashMap<>();
    /** Fixed replacements keyed by the exact occurrence text, which already fixes its case and separators. */
    private final Map<Key, String> fixedForward = new HashMap<>();
    private final Map<Key, String> fixedReverse = new HashMap<>();
    private final Map<EntityType, TreeSet<String>> fixedRegistered = new EnumMap<>(EntityType.class);
    private boolean allocated;
    /** Ordinary words of the input; no random replacement may equal one (see {@link TokenSet} for the cap). */
    private TokenSet inputWords = new TokenSet(0);

    public GlobalValueMapper(byte[] key) {
        this(key, "");
    }

    /** @param employeeIdSafePrefix employee.id.safe.prefix from the config; empty for none */
    public GlobalValueMapper(byte[] key, String employeeIdSafePrefix) {
        if (key.length < 16) {
            throw new IllegalArgumentException("The job key must be at least 16 bytes");
        }
        this.scrambler = new Scrambler(key, employeeIdSafePrefix);
    }

    /** Pass 1: records a detected value. */
    public void register(EntityType type, String raw) {
        if (allocated) {
            throw new IllegalStateException("Values cannot be registered after allocation");
        }
        String canonical = canonical(type, raw);
        registered.computeIfAbsent(type, t -> new TreeSet<>()).add(canonical);
        originals.add(canonical.toLowerCase(Locale.ROOT));
        originals.add(raw.toLowerCase(Locale.ROOT));
    }

    /** Before registration: values (any case) that random replacements must never take, e.g. fixed replacements. */
    public void reserve(Collection<String> values) {
        if (allocated) {
            throw new IllegalStateException("Values cannot be reserved after allocation");
        }
        values.forEach(v -> issued.add(v.toLowerCase(Locale.ROOT)));
    }

    /** Before allocation: the input's word tokens, which random replacements must never equal. */
    void inputWords(TokenSet words) {
        if (allocated) {
            throw new IllegalStateException("Words cannot be set after allocation");
        }
        this.inputWords = words;
    }

    /** Whether {@code value} (any case) equals an original registered in pass 1. */
    boolean isOriginal(String value) {
        return originals.contains(value.toLowerCase(Locale.ROOT));
    }

    /** Pass 1: records a detected value whose replacement was chosen in the mappings file. */
    public void registerFixed(EntityType type, String raw, String replacement) {
        if (allocated) {
            throw new IllegalStateException("Values cannot be registered after allocation");
        }
        String previous = fixedForward.putIfAbsent(new Key(type, raw), replacement);
        if (previous != null && !previous.equals(replacement)) {
            throw new IllegalStateException("A " + type + " value matched two fixed mappings with different replacements");
        }
        fixedReverse.putIfAbsent(new Key(type, replacement), raw);
        fixedRegistered.computeIfAbsent(type, t -> new TreeSet<>()).add(raw.toLowerCase(Locale.ROOT));
        originals.add(raw.toLowerCase(Locale.ROOT));
    }

    /** Assigns a replacement to every registered value. */
    public void allocate() {
        if (allocated) {
            throw new IllegalStateException("Already allocated");
        }
        // One original must never get both a fixed and a random replacement.
        for (Map.Entry<EntityType, TreeSet<String>> entry : registered.entrySet()) {
            TreeSet<String> fixed = fixedRegistered.get(entry.getKey());
            if (fixed != null && entry.getValue().stream().anyMatch(fixed::contains)) {
                throw new IllegalStateException("A " + entry.getKey() + " value matched both a fixed mapping and a"
                        + " configured term; remove it from the config lists");
            }
        }
        // A fixed replacement must not equal any original detected in the job.
        for (Map.Entry<Key, String> f : fixedForward.entrySet()) {
            if (originals.contains(f.getValue().toLowerCase(Locale.ROOT))) {
                throw new IllegalStateException("A fixed replacement for a " + f.getKey().type()
                        + " value equals an original value detected in the input");
            }
        }
        for (Map.Entry<EntityType, TreeSet<String>> entry : registered.entrySet()) {
            EntityType type = entry.getKey();
            for (String canonical : entry.getValue()) {
                String replacement = uniqueReplacement(type, canonical);
                forward.put(new Key(type, canonical), replacement);
                reverse.put(new Key(type, replacement), canonical);
            }
        }
        allocated = true;
    }

    private String uniqueReplacement(EntityType type, String canonical) {
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            String candidate = scrambler.generate(type, canonical, attempt);
            String folded = candidate.toLowerCase(Locale.ROOT);
            boolean keyword = (type == EntityType.BRAND || type == EntityType.PROJECT_CODE)
                    && JAVA_KEYWORDS.contains(folded);
            if (!keyword && !originals.contains(folded) && !inputWords.contains(folded) && issued.add(folded)) {
                return candidate;
            }
        }
        // The value itself is deliberately left out of the message.
        throw new ValueSpaceExhaustedException(type);
    }

    /** Pass 2: the replacement for one occurrence, with the occurrence's case and separators reapplied. */
    public String replacementFor(EntityType type, String raw) {
        String fixed = fixedForward.get(new Key(type, raw));
        if (fixed != null) {
            return fixed;
        }
        String replacement = forward.get(new Key(type, canonical(type, raw)));
        if (replacement == null) {
            throw new IllegalStateException("A " + type + " value was not registered in pass 1");
        }
        return render(type, raw, replacement);
    }

    /** Reverse lookup: the original behind a replacement produced by this job, or null if it is not one. */
    public String restore(EntityType type, String replacementRaw) {
        String fixed = fixedReverse.get(new Key(type, replacementRaw));
        if (fixed != null) {
            return fixed;
        }
        String original = reverse.get(new Key(type, canonical(type, replacementRaw)));
        return original == null ? null : render(type, replacementRaw, original);
    }

    /** Number of distinct original values per type. */
    public Map<EntityType, Integer> distinctValues() {
        Map<EntityType, Integer> counts = new EnumMap<>(EntityType.class);
        registered.forEach((type, values) -> counts.put(type, values.size()));
        fixedRegistered.forEach((type, values) -> counts.merge(type, values.size(), Integer::sum));
        return counts;
    }

    /**
     * The form two occurrences must share to count as the same value: case is ignored where it carries no
     * meaning (brands, hosts, emails, IPv6, IFSC, PAN, the BAN of a BAN employee ID), and separators are ignored for numbers (a card written with or
     * without spaces is the same card).
     */
    static String canonical(EntityType type, String raw) {
        return switch (type) {
            case BRAND, PROJECT_CODE, BANK_DOMAIN, INTERNAL_HOST, EMAIL, IP_ADDRESS, IFSC -> raw.toLowerCase(Locale.ROOT);
            case PAN -> raw.toUpperCase(Locale.ROOT); // abcpe1234f and ABCPE1234F are one PAN
            case CARD, AADHAAR, ACCOUNT, PHONE -> Texts.digitsOf(raw);
            case EMPLOYEE_ID -> isBanId(raw) ? raw.toUpperCase(Locale.ROOT) : raw; // ban448045 is BAN448045
            default -> raw;
        };
    }

    /** BAN, in any case, then six ASCII digits, and nothing else. */
    static boolean isBanId(String s) {
        if (s.length() != 9 || !s.regionMatches(true, 0, "BAN", 0, 3)) {
            return false;
        }
        for (int i = 3; i < 9; i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    /** Puts a canonical value back into the layout of an occurrence. Symmetric, so it also serves restoration. */
    private static String render(EntityType type, String template, String value) {
        return switch (type) {
            case BRAND, PROJECT_CODE, IFSC, PAN -> applyCase(template, value);
            case EMAIL -> {
                int t = template.lastIndexOf('@');
                int v = value.lastIndexOf('@');
                yield applyCase(template.substring(0, t), value.substring(0, v)) + value.substring(v);
            }
            case CARD, AADHAAR, ACCOUNT, PHONE -> fillDigits(template, value);
            // The occurrence keeps its own prefix case: Ban448045 becomes Ban plus the new digits.
            case EMPLOYEE_ID -> isBanId(template) && isBanId(value) ? template.substring(0, 3) + value.substring(3) : value;
            default -> value;
        };
    }

    private static String applyCase(String template, String value) {
        StringBuilder b = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean upper = i < template.length() && Character.isUpperCase(template.charAt(i));
            b.append(upper ? Character.toUpperCase(c) : Character.toLowerCase(c));
        }
        return b.toString();
    }

    private static String fillDigits(String template, String digits) {
        StringBuilder b = new StringBuilder(template.length());
        int next = 0;
        for (int i = 0; i < template.length(); i++) {
            char c = template.charAt(i);
            b.append(c >= '0' && c <= '9' ? digits.charAt(next++) : c);
        }
        return b.toString();
    }
}
