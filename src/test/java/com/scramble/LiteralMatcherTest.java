package com.scramble;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The one-pass matcher against the per-value search it replaced, on randomized synthetic texts, and the boundary
 * rules applied to its matches.
 */
class LiteralMatcherTest {

    private static final int TEXTS = 1500;

    /** Values that overlap and are prefixes or suffixes of each other, drawn from a small alphabet. */
    private static List<String> randomValues(Random r, String alphabet, int maxLength) {
        Set<String> values = new LinkedHashSet<>();
        int n = 1 + r.nextInt(8);
        while (values.size() < n) {
            String v = randomString(r, alphabet, 1 + r.nextInt(maxLength));
            values.add(v);
            if (v.length() > 1 && r.nextBoolean()) {
                values.add(v.substring(0, 1 + r.nextInt(v.length() - 1))); // a prefix
            }
            if (v.length() > 1 && r.nextBoolean()) {
                values.add(v.substring(1 + r.nextInt(v.length() - 1)) + randomString(r, alphabet, 1)); // an overlap
            }
        }
        return new ArrayList<>(values);
    }

    private static String randomString(Random r, String alphabet, int length) {
        StringBuilder b = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            b.append(alphabet.charAt(r.nextInt(alphabet.length())));
        }
        return b.toString();
    }

    /** Random characters mixed with copies of the values, so matches are frequent and often overlap. */
    private static String randomText(Random r, String alphabet, List<String> values) {
        StringBuilder b = new StringBuilder();
        int parts = r.nextInt(12);
        for (int i = 0; i < parts; i++) {
            b.append(r.nextBoolean() ? values.get(r.nextInt(values.size())) : randomString(r, alphabet, 1 + r.nextInt(3)));
        }
        return b.toString();
    }

    private static Set<List<Integer>> asSet(List<LiteralMatcher.Match> matches) {
        Set<List<Integer>> out = new HashSet<>();
        matches.forEach(m -> out.add(List.of(m.start(), m.end(), m.value())));
        return out;
    }

    @Test
    void caseSensitiveMatchesEqualOneIndexOfLoopPerValue() {
        Random r = new Random(1);
        for (int t = 0; t < TEXTS; t++) {
            List<String> values = randomValues(r, "ab1_ ", 6);
            String text = randomText(r, "ab1_ ", values);
            Set<List<Integer>> expected = new HashSet<>();
            for (int v = 0; v < values.size(); v++) {
                String value = values.get(v);
                for (int i = text.indexOf(value); i >= 0; i = text.indexOf(value, i + 1)) {
                    expected.add(List.of(i, i + value.length(), v));
                }
            }
            List<LiteralMatcher.Match> found = new LiteralMatcher(values, false).findAll(text);
            assertEquals(expected.size(), found.size(), "no duplicates");
            assertEquals(expected, asSet(found));
        }
    }

    @Test
    void caseInsensitiveMatchesEqualOneRegexPerValue() {
        Random r = new Random(2);
        for (int t = 0; t < TEXTS; t++) {
            // Lower-cased and de-duplicated, as the gate's folded originals are.
            List<String> values = new ArrayList<>(new LinkedHashSet<>(
                    randomValues(r, "aAbB1é", 5).stream().map(v -> v.toLowerCase(Locale.ROOT)).toList()));
            String text = randomText(r, "aAbBÉé1 ", values.stream().map(v -> r.nextBoolean() ? v.toUpperCase(Locale.ROOT) : v).toList());
            Set<List<Integer>> expected = new HashSet<>();
            for (int v = 0; v < values.size(); v++) {
                Matcher m = Pattern.compile(Pattern.quote(values.get(v)), Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE)
                        .matcher(text);
                for (int i = 0; i <= text.length() && m.find(i); i = m.start() + 1) {
                    expected.add(List.of(m.start(), m.end(), v));
                }
            }
            assertEquals(expected, asSet(new LiteralMatcher(values, true).findAll(text)), text);
        }
    }

    // --- the literal selection of pass 2, against the per-literal search it replaced ---

    /** The previous implementation, kept here as the reference: one indexOf loop per literal, longest first. */
    private static List<Detection> oldWithLiterals(String text, List<Detection> hits, Map<String, EntityType> literals,
                                                   Set<String> tokenLiterals) {
        List<String> longestFirst = new ArrayList<>(literals.keySet());
        longestFirst.sort(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()));
        List<Detection> candidates = new ArrayList<>(hits);
        for (String literal : longestFirst) {
            for (int i = text.indexOf(literal); i >= 0; i = text.indexOf(literal, i + 1)) {
                int end = i + literal.length();
                boolean ok = tokenLiterals.contains(literal) ? oldTokenBoundaries(text, i, end) : oldDigitBoundaries(text, i, end);
                if (ok) {
                    candidates.add(new Detection(i, end, literals.get(literal), literal));
                }
            }
        }
        return candidates.size() == hits.size() ? hits : DetectionEngine.resolveOverlaps(candidates);
    }

    private static boolean oldTokenBoundaries(String text, int start, int end) {
        return (start == 0 || !oldWordChar(text.charAt(start - 1))) && (end == text.length() || !oldWordChar(text.charAt(end)));
    }

    private static boolean oldWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private static boolean oldDigitBoundaries(String text, int start, int end) {
        boolean before = oldIsDigit(text.charAt(start)) && start > 0 && oldIsDigit(text.charAt(start - 1));
        boolean after = oldIsDigit(text.charAt(end - 1)) && end < text.length() && oldIsDigit(text.charAt(end));
        return !before && !after;
    }

    private static boolean oldIsDigit(char c) {
        return c >= '0' && c <= '9';
    }

    @Test
    void literalSelectionEqualsThePerLiteralSearchIncludingPassOneHits() {
        Random r = new Random(3);
        EntityType[] types = {EntityType.SECRET, EntityType.ACCOUNT, EntityType.CARD, EntityType.PHONE, EntityType.PAN};
        String alphabet = "0123ab_-";
        for (int t = 0; t < TEXTS; t++) {
            Map<String, EntityType> literals = new TreeMap<>();
            Set<String> tokenLiterals = new HashSet<>();
            for (String v : randomValues(r, alphabet, 10)) {
                EntityType type = types[r.nextInt(types.length)];
                literals.put(v, type);
                if (type == EntityType.SECRET && v.length() < 8) {
                    tokenLiterals.add(v);
                }
            }
            String text = randomText(r, alphabet + " /", new ArrayList<>(literals.keySet()));
            List<Detection> hits = new ArrayList<>();
            for (int h = 0; h < r.nextInt(3) && !text.isEmpty(); h++) {
                int start = r.nextInt(text.length());
                int end = start + 1 + r.nextInt(Math.min(6, text.length() - start));
                hits.add(new Detection(start, end, types[r.nextInt(types.length)], text.substring(start, end)));
            }
            hits = DetectionEngine.resolveOverlaps(hits);

            LiteralMatcher matcher = new LiteralMatcher(new ArrayList<>(literals.keySet()), false);
            assertEquals(oldWithLiterals(text, hits, literals, tokenLiterals),
                    MaskingJob.withLiterals(text, hits, matcher, literals, tokenLiterals, false), text);

            // In a path, short secrets are left out; everything else is chosen exactly as before.
            Map<String, EntityType> withoutShort = new TreeMap<>(literals);
            withoutShort.keySet().removeAll(tokenLiterals);
            assertEquals(oldWithLiterals(text, hits, withoutShort, Set.of()),
                    MaskingJob.withLiterals(text, hits, matcher, literals, tokenLiterals, true), text);
        }
    }

    @Test
    void theLongerOfTwoLiteralsStartingAtTheSamePlaceWins() {
        Map<String, EntityType> literals = new TreeMap<>(Map.of("12345678", EntityType.ACCOUNT, "1234567890", EntityType.ACCOUNT));
        LiteralMatcher matcher = new LiteralMatcher(new ArrayList<>(literals.keySet()), false);
        List<Detection> out = MaskingJob.withLiterals("id 1234567890 x", List.of(), matcher, literals, Set.of(), false);
        assertEquals(List.of(new Detection(3, 13, EntityType.ACCOUNT, "1234567890")), out);
    }

    // --- boundary rules ---

    @Test
    void digitEdgedValuesNeedNoDigitBeforeOrAfter() {
        Set<String> none = Set.of();
        assertTrue(MaskingJob.literalAt("x12345678y", "12345678", 1, none, false));
        assertFalse(MaskingJob.literalAt("912345678", "12345678", 1, none, false));
        assertFalse(MaskingJob.literalAt("123456789", "12345678", 0, none, false));
        assertTrue(MaskingJob.literalAt("a1234567890b", "a1234567890b", 0, none, false), "letter-edged: no rule");
        assertTrue(MaskingJob.literalAt("9ab12345cd9", "ab12345cd", 1, none, false), "letter-edged inside digits");
    }

    @Test
    void shortSecretsAreWholeTokensAndNeverInPaths() {
        Set<String> token = Set.of("tig3r");
        assertTrue(MaskingJob.literalAt("(tig3r)", "tig3r", 1, token, false));
        assertTrue(MaskingJob.literalAt("tig3r", "tig3r", 0, token, false));
        assertTrue(MaskingJob.literalAt("a-tig3r.b", "tig3r", 2, token, false));
        assertFalse(MaskingJob.literalAt("tig3rs", "tig3r", 0, token, false));
        assertFalse(MaskingJob.literalAt("my_tig3r", "tig3r", 3, token, false));
        assertFalse(MaskingJob.literalAt("xtig3r", "tig3r", 1, token, false));
        assertFalse(MaskingJob.literalAt("tig3r9", "tig3r", 0, token, false));
        assertFalse(MaskingJob.literalAt("src/tig3r/App.java", "tig3r", 4, token, true), "never in a path");
        assertTrue(MaskingJob.literalAt("src/Pa55wordX.txt", "Pa55wordX", 4, token, true), "long secrets still in paths");
    }

    @Test
    void strictOriginalsNeedAWholeWordAsTheOldRegexDid() {
        Pattern old = Pattern.compile("(?<![\\p{L}\\p{N}_])" + Pattern.quote("Zeta") + "(?![\\p{L}\\p{N}_])");
        for (String text : List.of("Zeta", "Zeta Corp", "(Zeta)", "Zetax", "xZeta", "Zeta2", "_Zeta", "Zeta²", "éZeta",
                "Zeta-1", "ZetaⅣ", "a.Zeta.b")) {
            int start = text.indexOf("Zeta");
            assertEquals(old.matcher(text).find(), MaskingJob.wordBoundaries(text, start, start + 4), text);
        }
    }

    @Test
    void anIpNeedsNoLetterDigitOrDotNextToIt() {
        String ip = "10.0.0.1";
        assertFalse(MaskingJob.addressBoundaries("110.0.0.12", 1, 1 + ip.length(), false));
        assertFalse(MaskingJob.addressBoundaries("10.0.0.15", 0, ip.length(), false));
        assertFalse(MaskingJob.addressBoundaries("v10.0.0.1", 1, 1 + ip.length(), false));
        assertFalse(MaskingJob.addressBoundaries("10.0.0.1.5", 0, ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("10.0.0.1", 0, ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("ip=10.0.0.1:8080", 3, 3 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("(10.0.0.1)", 1, 1 + ip.length(), false));
        assertTrue(MaskingJob.addressBoundaries("a-10.0.0.1_b", 2, 2 + ip.length(), false), "'-' and '_' are not IP edges");

        // Through the matcher, as the gate runs it: only the standalone occurrence is a hit.
        String text = "110.0.0.12 10.0.0.15 10.0.0.1";
        List<Integer> hits = new LiteralMatcher(List.of(ip), true).findAll(text).stream()
                .filter(m -> MaskingJob.addressBoundaries(text, m.start(), m.end(), false))
                .map(LiteralMatcher.Match::start).toList();
        assertEquals(List.of(text.lastIndexOf(ip)), hits);
    }

    @Test
    void anEmailNeedsNoLetterDigitDotUnderscoreOrHyphenNextToIt() {
        String email = "a.b@mail.in";
        int n = email.length();
        assertTrue(MaskingJob.addressBoundaries("mailto:a.b@mail.in\"", 7, 7 + n, true));
        assertTrue(MaskingJob.addressBoundaries("<a.b@mail.in>", 1, 1 + n, true));
        assertFalse(MaskingJob.addressBoundaries("xa.b@mail.in", 1, 1 + n, true));
        assertFalse(MaskingJob.addressBoundaries("_a.b@mail.in", 1, 1 + n, true));
        assertFalse(MaskingJob.addressBoundaries("-a.b@mail.in", 1, 1 + n, true));
        assertFalse(MaskingJob.addressBoundaries("a.b@mail.in.au", 0, n, true));
        assertFalse(MaskingJob.addressBoundaries("a.b@mail.in-x", 0, n, true));
        assertFalse(MaskingJob.addressBoundaries("a.b@mail.in2", 0, n, true));
    }

    @Test
    void ipv6IsFoundInUpperAndLowerCase() {
        String known = "fe80::1ff:fe23:4567:890a"; // as it was written in pass 1
        LiteralMatcher matcher = new LiteralMatcher(List.of(known), true);
        for (String text : List.of("ip6=fe80::1ff:fe23:4567:890a\n", "ip6=FE80::1FF:FE23:4567:890A\n",
                "[Fe80::1fF:FE23:4567:890a]:443")) {
            List<LiteralMatcher.Match> found = matcher.findAll(text);
            assertEquals(1, found.size(), text);
            assertTrue(MaskingJob.addressBoundaries(text, found.get(0).start(), found.get(0).end(), false), text);
        }
        String longer = "fe80::1ff:fe23:4567:890ab"; // a longer address is not a hit
        LiteralMatcher.Match m = matcher.findAll(longer).get(0);
        assertFalse(MaskingJob.addressBoundaries(longer, m.start(), m.end(), false));
    }

    @Test
    void anEmptyMatcherFindsNothing() {
        assertTrue(new LiteralMatcher(List.of(), false).findAll("anything").isEmpty());
        assertTrue(new LiteralMatcher(List.of(""), true).findAll("anything").isEmpty());
    }
}
