package com.scramble;

/** Small text helpers shared by the detectors and generators. */
final class Texts {

    private Texts() {
    }

    static int lineStart(String text, int pos) {
        return text.lastIndexOf('\n', pos - 1) + 1;
    }

    static int lineEnd(String text, int pos) {
        int end = text.indexOf('\n', pos);
        return end < 0 ? text.length() : end;
    }

    /** The line containing {@code pos}. */
    static String lineAt(String text, int pos) {
        return text.substring(lineStart(text, pos), lineEnd(text, pos));
    }

    /** The line containing {@code pos} together with up to {@code before} preceding lines. */
    static String linesAround(String text, int pos, int before) {
        int start = lineStart(text, pos);
        for (int i = 0; i < before && start > 0; i++) {
            start = lineStart(text, start - 1);
        }
        return text.substring(start, lineEnd(text, pos));
    }

    static String digitsOf(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                b.append(c);
            }
        }
        return b.toString();
    }

    static boolean hasAlphanumeric(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (isAsciiAlphanumeric(s.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    static boolean isAsciiAlphanumeric(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }
}
