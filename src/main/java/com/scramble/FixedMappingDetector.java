package com.scramble;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the originals of a {@link FixedMappings} file and attaches the bank's chosen replacement, rendered in the
 * occurrence's case style and separator, to each {@link Detection}.
 *
 * <p>Brands and projects match case-insensitively, also inside identifiers (the same word-part rule as
 * {@link DictionaryDetector}); a multi-word original also matches its joined, snake, hyphen and dot forms.
 * Entries of {@link DictionaryDetector#SUBSTRING_MIN_LENGTH} or more characters that are not marked '!' also match
 * inside a longer word (Zenbanking); only the matched part is replaced, so the rest of the word is kept.
 * Entries marked '!' match only the exact text as a whole word. Domains match whole hosts, including subdomains,
 * and the longest listed domain wins. All candidates are returned; {@link DetectionEngine#resolveOverlaps} keeps
 * the longest.
 */
final class FixedMappingDetector implements Detector {

    /** Word separators of the multi-word variants: "ICICI Bank", IciciBank, icici_bank, ICICI-Bank, icici.bank. */
    static final List<String> SEPARATORS = List.of(" ", "", "_", "-", ".");

    private enum Style { UPPER, LOWER, TITLE, CAMEL, AS_WRITTEN }

    private record Term(int entry, Pattern pattern, String separator, boolean strict, int length, boolean anywhere) {
    }

    private record Domain(int entry, String original, String replacement) {
    }

    private final List<FixedMappings.Entry> entries;
    private final List<Term> terms = new ArrayList<>();
    private final List<Domain> domains = new ArrayList<>();

    FixedMappingDetector(FixedMappings mappings) {
        this(mappings, true);
    }

    /**
     * @param substrings whether long non-'!' entries also match inside longer words; false keeps the whole-word and
     *                   identifier-part rule for every entry (used to look for replacements already in the input)
     */
    FixedMappingDetector(FixedMappings mappings, boolean substrings) {
        entries = mappings.entries();
        for (int i = 0; i < entries.size(); i++) {
            FixedMappings.Entry e = entries.get(i);
            if (e.section() == FixedMappings.Section.DOMAINS) {
                domains.add(new Domain(i, e.original(), e.replacement()));
            } else if (e.strict()) {
                terms.add(new Term(i, Pattern.compile(Pattern.quote(e.original())), " ", true, e.original().length(), false));
            } else {
                Set<String> variants = new LinkedHashSet<>();
                for (String sep : SEPARATORS) {
                    String variant = String.join(sep, e.originalWords());
                    if (variants.add(variant)) {
                        terms.add(new Term(i, Pattern.compile(Pattern.quote(variant), Pattern.CASE_INSENSITIVE),
                                sep, false, variant.length(),
                                substrings && variant.length() >= DictionaryDetector.SUBSTRING_MIN_LENGTH));
                    }
                }
            }
        }
        terms.sort(Comparator.comparingInt(Term::length).reversed());
        domains.sort(Comparator.comparingInt((Domain d) -> d.original().length()).reversed());
    }

    @Override
    public List<Detection> detect(String text) {
        List<Detection> out = new ArrayList<>();
        for (Term t : terms) {
            Matcher m = t.pattern().matcher(text);
            while (m.find()) {
                boolean boundary = t.strict()
                        ? wholeWord(text, m.start(), m.end())
                        : t.anywhere() || DictionaryDetector.isWordPart(text, m.start(), m.end());
                if (boundary) {
                    FixedMappings.Entry e = entries.get(t.entry());
                    out.add(new Detection(m.start(), m.end(), e.section().type(), m.group(),
                            new Detection.Fixed(render(e, m.group(), t.separator()), t.entry())));
                }
            }
        }
        if (!domains.isEmpty()) {
            Matcher m = DictionaryDetector.HOST.matcher(text);
            while (m.find()) {
                String host = m.group().toLowerCase(Locale.ROOT);
                for (Domain d : domains) { // longest first, so ext.x.bank.in wins over x.bank.in
                    if (host.equals(d.original()) || host.endsWith("." + d.original())) {
                        String prefix = m.group().substring(0, host.length() - d.original().length());
                        out.add(new Detection(m.start(), m.end(), EntityType.BANK_DOMAIN, m.group(),
                                new Detection.Fixed(prefix + d.replacement(), d.entry())));
                        break;
                    }
                }
            }
        }
        return out;
    }

    /** Exact-case entries: the neighbours must not be letters, digits or underscores. */
    private static boolean wholeWord(String text, int start, int end) {
        return (start == 0 || !isWordChar(text.charAt(start - 1))) && (end == text.length() || !isWordChar(text.charAt(end)));
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    /**
     * The replacement in the occurrence's form. For a multi-word original the replacement's words are joined with the
     * occurrence's separator; a single-word original keeps the replacement's own separators. The case style of the
     * occurrence (UPPER, lower, Title, camelCase) is applied; a mixed style such as "ICICI Bank" keeps the
     * replacement as written in the mappings file. The result depends only on the matched text, so one original
     * always gets one replacement.
     */
    static String render(FixedMappings.Entry e, String matched, String separator) {
        List<String> originalWords = e.originalWords();
        boolean single = originalWords.size() == 1;
        List<String> matchedWords = single ? List.of(matched) : split(matched, originalWords, separator);
        Style style = styleOf(matchedWords, separator);

        if (single) {
            if (style == Style.AS_WRITTEN) {
                return e.replacement();
            }
            // Restyle the words of the replacement and keep whatever separates them.
            Matcher words = Pattern.compile("[\\p{L}\\p{N}]+").matcher(e.replacement());
            StringBuilder b = new StringBuilder();
            int pos = 0;
            int index = 0;
            while (words.find()) {
                b.append(e.replacement(), pos, words.start()).append(restyle(words.group(), style, index++));
                pos = words.end();
            }
            return b.append(e.replacement().substring(pos)).toString();
        }
        List<String> replacementWords = e.replacementWords();
        if (style == Style.AS_WRITTEN) {
            return separator.equals(" ") ? e.replacement() : String.join(separator, replacementWords);
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < replacementWords.size(); i++) {
            out.add(restyle(replacementWords.get(i), style, i));
        }
        return String.join(separator, out);
    }

    /** The matched text cut into the original's words; a case-insensitive match has the same lengths. */
    private static List<String> split(String matched, List<String> originalWords, String separator) {
        List<String> out = new ArrayList<>();
        int pos = 0;
        for (String w : originalWords) {
            out.add(matched.substring(pos, pos + w.length()));
            pos += w.length() + separator.length();
        }
        return out;
    }

    private static Style styleOf(List<String> words, String separator) {
        if (words.stream().allMatch(FixedMappingDetector::isUpper)) {
            return Style.UPPER;
        }
        if (words.stream().allMatch(FixedMappingDetector::isLower)) {
            return Style.LOWER;
        }
        if (words.stream().allMatch(FixedMappingDetector::isTitle)) {
            return Style.TITLE; // also PascalCase when joined
        }
        boolean restTitle = words.stream().skip(1).allMatch(FixedMappingDetector::isTitle);
        if (words.size() > 1 && separator.isEmpty() && isLower(words.get(0)) && restTitle) {
            return Style.CAMEL;
        }
        return Style.AS_WRITTEN;
    }

    private static String restyle(String word, Style style, int index) {
        return switch (style) {
            case UPPER -> word.toUpperCase(Locale.ROOT);
            case LOWER -> word.toLowerCase(Locale.ROOT);
            case TITLE -> title(word);
            case CAMEL -> index == 0 ? word.toLowerCase(Locale.ROOT) : title(word);
            case AS_WRITTEN -> word;
        };
    }

    private static String title(String word) {
        return word.isEmpty() ? word : word.substring(0, 1).toUpperCase(Locale.ROOT) + word.substring(1).toLowerCase(Locale.ROOT);
    }

    private static boolean isUpper(String w) {
        return w.chars().anyMatch(Character::isLetter) && w.chars().noneMatch(Character::isLowerCase);
    }

    private static boolean isLower(String w) {
        return w.chars().anyMatch(Character::isLetter) && w.chars().noneMatch(Character::isUpperCase);
    }

    private static boolean isTitle(String w) {
        return !w.isEmpty() && Character.isUpperCase(w.charAt(0)) && w.chars().skip(1).noneMatch(Character::isUpperCase)
                && w.length() > 1;
    }
}
