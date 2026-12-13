package com.scramble;

/**
 * The ordinary words of the input: every run of letters and digits of length 3 or more, lower-cased, stored compactly
 * as 64-bit hashes in an open-addressing table (no strings are kept). Random replacements must not equal one of them.
 *
 * <p>The set holds at most {@code cap} tokens; once full, further tokens are ignored, so the check covers only the
 * first {@code cap} distinct tokens seen (in file order). A hash collision can only make a candidate look taken, which
 * costs one more attempt; it can never let a word through.
 */
final class TokenSet {

    /** Default cap: 5 million tokens (a 2^23-slot table, 64 MiB, when full). */
    static final int DEFAULT_CAP = 5_000_000;
    static final int MIN_LENGTH = 3;

    private final int cap;
    private long[] table = new long[1 << 10];
    private int size;

    TokenSet() {
        this(DEFAULT_CAP);
    }

    TokenSet(int cap) {
        this.cap = cap;
    }

    int size() {
        return size;
    }

    boolean full() {
        return size >= cap;
    }

    /** Adds every token of {@code text}. */
    void addTokens(String text) {
        int n = text.length();
        int i = 0;
        while (i < n && !full()) {
            if (!Character.isLetterOrDigit(text.charAt(i))) {
                i++;
                continue;
            }
            int start = i;
            while (i < n && Character.isLetterOrDigit(text.charAt(i))) {
                i++;
            }
            if (i - start >= MIN_LENGTH) {
                add(hash(text, start, i));
            }
        }
    }

    /** Whether {@code word} (any case) is a token of the input; false for anything that is not one token. */
    boolean contains(String word) {
        if (size == 0 || word.length() < MIN_LENGTH) {
            return false;
        }
        for (int i = 0; i < word.length(); i++) {
            if (!Character.isLetterOrDigit(word.charAt(i))) {
                return false;
            }
        }
        long h = hash(word, 0, word.length());
        int mask = table.length - 1;
        for (int slot = (int) h & mask; ; slot = (slot + 1) & mask) {
            if (table[slot] == 0) {
                return false;
            }
            if (table[slot] == h) {
                return true;
            }
        }
    }

    private void add(long h) {
        if (insert(table, h)) {
            size++;
            if (size * 4L > table.length * 3L) { // load factor at most 3/4
                long[] bigger = new long[table.length * 2];
                for (long v : table) {
                    if (v != 0) {
                        insert(bigger, v);
                    }
                }
                table = bigger;
            }
        }
    }

    private static boolean insert(long[] t, long h) {
        int mask = t.length - 1;
        for (int slot = (int) h & mask; ; slot = (slot + 1) & mask) {
            if (t[slot] == 0) {
                t[slot] = h;
                return true;
            }
            if (t[slot] == h) {
                return false;
            }
        }
    }

    /** FNV-1a over the lower-cased chars, then a 64-bit finaliser; never 0 (0 marks an empty slot). */
    private static long hash(String s, int start, int end) {
        long h = 0xcbf29ce484222325L;
        for (int i = start; i < end; i++) {
            h ^= Character.toLowerCase(s.charAt(i));
            h *= 0x100000001b3L;
        }
        h ^= h >>> 33;
        h *= 0xff51afd7ed558ccdL;
        h ^= h >>> 33;
        h *= 0xc4ceb9fe1a85ec53L;
        h ^= h >>> 33;
        return h == 0 ? 1 : h;
    }
}
