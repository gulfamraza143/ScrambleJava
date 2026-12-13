package com.scramble;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Category 1 and the internal-host part of category 3: configured brand terms, codenames and domains, and IFSC codes
 * (by keyword or configured bank prefix).
 */
final class DictionaryDetector implements Detector {

    static final Pattern HOST = Pattern.compile(
            "(?<![A-Za-z0-9._-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\\.)+[A-Za-z][A-Za-z0-9-]*[A-Za-z0-9]"
                    + "(?![A-Za-z0-9-]|\\.[A-Za-z0-9])");

    /**
     * Terms of at least this many characters match anywhere, also inside a longer word (Zenbanking, myzenbank,
     * zenbankonline.com); shorter ones only as a whole word or camelCase / snake_case part, so a short term such as
     * "SBI" does not hit every word that contains those letters.
     */
    static final int SUBSTRING_MIN_LENGTH = 5;

    /** An IFSC: four letters (the bank), the reserved 0, six alphanumerics (the branch). */
    static final Pattern IFSC = Pattern.compile("(?<![A-Za-z0-9])[A-Za-z]{4}0[A-Za-z0-9]{6}(?![A-Za-z0-9])");
    private static final Pattern IFSC_CONTEXT = Pattern.compile("(?i)ifsc");

    private record Term(EntityType type, Pattern pattern, boolean anywhere) {
    }

    private final List<Term> terms = new ArrayList<>();
    private final List<String> bankDomains;
    private final List<String> internalSuffixes;
    private final List<String> ifscPrefixes;

    DictionaryDetector(ScrambleConfig config) {
        addTerms(EntityType.BRAND, config.brandTerms());
        addTerms(EntityType.PROJECT_CODE, config.projectCodenames());
        bankDomains = lower(config.bankDomains());
        internalSuffixes = lower(config.internalDomainSuffixes());
        ifscPrefixes = lower(config.ifscBrandPrefixes());
    }

    private void addTerms(EntityType type, List<String> words) {
        words.stream().sorted(Comparator.comparingInt(String::length).reversed()).forEach(word ->
                terms.add(new Term(type, Pattern.compile(Pattern.quote(word), Pattern.CASE_INSENSITIVE),
                        word.length() >= SUBSTRING_MIN_LENGTH)));
    }

    private static List<String> lower(List<String> values) {
        return values.stream().map(v -> v.toLowerCase(Locale.ROOT)).toList();
    }

    @Override
    public List<Detection> detect(String text) {
        List<Detection> out = detectTerms(text);
        Matcher m = HOST.matcher(text);
        while (m.find()) {
            String host = m.group().toLowerCase(Locale.ROOT);
            if (underAny(host, bankDomains)) {
                out.add(new Detection(m.start(), m.end(), EntityType.BANK_DOMAIN, m.group()));
            } else if (underAny(host, internalSuffixes) && looksLikeHostname(text, m.start(), m.end())) {
                out.add(new Detection(m.start(), m.end(), EntityType.INTERNAL_HOST, m.group()));
            }
        }
        Matcher ifsc = IFSC.matcher(text);
        while (ifsc.find()) {
            String bank = ifsc.group().substring(0, 4).toLowerCase(Locale.ROOT);
            if (ifscPrefixes.contains(bank) || IFSC_CONTEXT.matcher(Texts.linesAround(text, ifsc.start(), 2)).find()) {
                out.add(new Detection(ifsc.start(), ifsc.end(), EntityType.IFSC, ifsc.group()));
            }
        }
        return out;
    }

    /**
     * Brand terms and codenames only: anywhere for terms of {@link #SUBSTRING_MIN_LENGTH} or more characters, else as a
     * whole word or identifier part. Only the term itself is replaced, so Zenbanking keeps its "ing".
     */
    List<Detection> detectTerms(String text) {
        List<Detection> out = new ArrayList<>();
        for (Term term : terms) {
            Matcher m = term.pattern().matcher(text);
            while (m.find()) {
                if (term.anywhere() || isWordPart(text, m.start(), m.end())) {
                    out.add(new Detection(m.start(), m.end(), term.type(), m.group()));
                }
            }
        }
        return out;
    }

    /**
     * True when the match is a whole word or a camelCase / snake_case part: {@code ICICI_URL}, {@code getIciciUrl},
     * {@code com.icici.app}; but not the middle of an unrelated word.
     */
    static boolean isWordPart(String text, int start, int end) {
        if (start > 0) {
            char before = text.charAt(start - 1);
            if (Character.isLetter(before)
                    && !(Character.isLowerCase(before) && Character.isUpperCase(text.charAt(start)))) {
                return false;
            }
        }
        if (end < text.length()) {
            char after = text.charAt(end);
            return !Character.isLetter(after) || Character.isUpperCase(after);
        }
        return true;
    }

    private static boolean underAny(String host, List<String> domains) {
        for (String d : domains) {
            if (host.equals(d) || host.endsWith("." + d)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Generic suffixes like {@code .local} also end Java expressions ({@code config.local}) and file names, so an
     * internal host must sit in a URL or after {@code @}, or be an all-lowercase name of three or more labels
     * that is not followed by a call or statement end.
     */
    private static boolean looksLikeHostname(String text, int start, int end) {
        if ((start >= 3 && text.startsWith("://", start - 3)) || (start > 0 && text.charAt(start - 1) == '@')) {
            return true;
        }
        String host = text.substring(start, end);
        if (!host.equals(host.toLowerCase(Locale.ROOT)) || host.startsWith("this.") || host.split("\\.").length < 3) {
            return false;
        }
        return end >= text.length() || (text.charAt(end) != '(' && text.charAt(end) != ';');
    }
}
