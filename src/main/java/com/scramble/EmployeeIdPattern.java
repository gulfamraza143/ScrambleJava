package com.scramble;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * One {@code employee.id.patterns} entry: a regular expression whose matches are {@link EntityType#EMPLOYEE_ID}
 * values, and optional keywords of which one must be on the match's line or within the three lines before it
 * (case-insensitive, as plain text). With no keywords every match counts.
 *
 * <p>The config value is a comma-separated list of {@code regex|keyword1;keyword2} entries. Commas and '|' inside
 * brackets, braces or parentheses, or escaped with a backslash, belong to the regex, so {@code EMP[0-9]{6,8}} needs
 * no quoting. The keywords follow the last top-level '|'; a regex with top-level alternation must therefore be
 * grouped: {@code (?:A|B)}. Errors name the entry by its 1-based index only, never its text.
 */
record EmployeeIdPattern(Pattern pattern, List<String> keywords) {

    static final String KEY = "employee.id.patterns";

    EmployeeIdPattern {
        keywords = List.copyOf(keywords);
    }

    /** Whether a match at {@code start} of {@code text} has a keyword nearby (always, when there are none). */
    boolean keywordNear(String text, int start) {
        if (keywords.isEmpty()) {
            return true;
        }
        String around = Texts.linesAround(text, start, 3).toLowerCase(Locale.ROOT);
        for (String k : keywords) {
            if (around.contains(k)) {
                return true;
            }
        }
        return false;
    }

    /** Parses the whole config value; null or blank gives no patterns. */
    static List<EmployeeIdPattern> parseAll(String value) {
        List<EmployeeIdPattern> out = new ArrayList<>();
        if (value == null || value.isBlank()) {
            return out;
        }
        List<String> entries = splitTopLevel(value, ',');
        for (int i = 0; i < entries.size(); i++) {
            String entry = entries.get(i).strip();
            if (!entry.isEmpty()) {
                out.add(parse(entry, i + 1));
            }
        }
        return out;
    }

    private static EmployeeIdPattern parse(String entry, int index) {
        List<String> parts = splitTopLevel(entry, '|');
        String regex = entry;
        List<String> keywords = new ArrayList<>();
        if (parts.size() > 1) {
            String last = parts.get(parts.size() - 1);
            regex = entry.substring(0, entry.length() - last.length() - 1);
            for (String k : last.split(";")) {
                String keyword = k.strip().toLowerCase(Locale.ROOT);
                if (!keyword.isEmpty()) {
                    keywords.add(keyword);
                }
            }
        }
        regex = regex.strip();
        if (regex.isEmpty()) {
            throw invalid(index, "the regular expression is empty");
        }
        Pattern pattern;
        try {
            pattern = Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            // The cause is dropped on purpose: its message quotes the regex.
            throw invalid(index, "not a valid regular expression");
        }
        if (pattern.matcher("").matches()) {
            throw invalid(index, "the regular expression matches the empty string");
        }
        return new EmployeeIdPattern(pattern, keywords);
    }

    private static IllegalArgumentException invalid(int index, String reason) {
        return new IllegalArgumentException(KEY + " entry " + index + ": " + reason);
    }

    /** Splits at {@code sep} outside [...], {...} and (...) and not after a backslash. */
    static List<String> splitTopLevel(String s, char sep) {
        List<String> out = new ArrayList<>();
        int depth = 0;
        boolean inClass = false;
        int from = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') {
                i++;
            } else if (inClass) {
                inClass = c != ']';
            } else if (c == '[') {
                inClass = true;
            } else if (c == '(' || c == '{') {
                depth++;
            } else if ((c == ')' || c == '}') && depth > 0) {
                depth--;
            } else if (c == sep && depth == 0) {
                out.add(s.substring(from, i));
                from = i + 1;
            }
        }
        out.add(s.substring(from));
        return out;
    }
}
