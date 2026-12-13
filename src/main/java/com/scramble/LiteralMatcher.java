package com.scramble;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Finds every occurrence of many fixed strings in one pass over a text (Aho-Corasick). Built once from the list of
 * values; each scan is linear in the text length plus the number of occurrences reported.
 *
 * <p>Every occurrence is reported, overlapping ones included, exactly as one {@code indexOf} loop per value would find
 * them. Boundary rules and the choice between overlapping matches are left to the caller, so the result can be fed to
 * {@link DetectionEngine#resolveOverlaps} unchanged.
 *
 * <p>With {@code ignoreCase}, each character is folded on its own ({@code toLowerCase(toUpperCase(c))}, as regex
 * {@code CASE_INSENSITIVE | UNICODE_CASE} does), so positions in the text are never shifted. Values that fold to the
 * same string are reported once, under the first of them.
 */
final class LiteralMatcher {

    /** One occurrence: [start, end) of the text, and the index of the value in the list given to the constructor. */
    record Match(int start, int end, int value) {
    }

    @FunctionalInterface
    interface Sink {
        void accept(int start, int end, int value);
    }

    private final List<String> values;
    private final boolean ignoreCase;
    /** Per node: sorted transition characters and their target nodes. Node 0 is the root. */
    private final char[][] labels;
    private final int[][] targets;
    private final int[] fail;
    /** Per node: the value ending here (-1 if none), and the nearest proper suffix node that ends a value (-1). */
    private final int[] valueAt;
    private final int[] outputLink;
    private final int[] depth;

    LiteralMatcher(List<String> values, boolean ignoreCase) {
        this.values = List.copyOf(values);
        this.ignoreCase = ignoreCase;

        List<TreeMap<Character, Integer>> children = new ArrayList<>();
        List<Integer> ends = new ArrayList<>();
        List<Integer> depths = new ArrayList<>();
        children.add(new TreeMap<>());
        ends.add(-1);
        depths.add(0);
        for (int v = 0; v < this.values.size(); v++) {
            String value = this.values.get(v);
            if (value.isEmpty()) {
                continue;
            }
            int node = 0;
            for (int i = 0; i < value.length(); i++) {
                char c = fold(value.charAt(i));
                Integer next = children.get(node).get(c);
                if (next == null) {
                    next = children.size();
                    children.add(new TreeMap<>());
                    ends.add(-1);
                    depths.add(depths.get(node) + 1);
                    children.get(node).put(c, next);
                }
                node = next;
            }
            if (ends.get(node) < 0) {
                ends.set(node, v);
            }
        }

        int n = children.size();
        labels = new char[n][];
        targets = new int[n][];
        valueAt = new int[n];
        depth = new int[n];
        for (int i = 0; i < n; i++) {
            Map<Character, Integer> ch = children.get(i);
            labels[i] = new char[ch.size()];
            targets[i] = new int[ch.size()];
            int k = 0;
            for (Map.Entry<Character, Integer> e : ch.entrySet()) { // TreeMap: labels sorted for binary search
                labels[i][k] = e.getKey();
                targets[i][k] = e.getValue();
                k++;
            }
            valueAt[i] = ends.get(i);
            depth[i] = depths.get(i);
        }

        fail = new int[n];
        outputLink = new int[n];
        Arrays.fill(outputLink, -1);
        ArrayDeque<Integer> queue = new ArrayDeque<>();
        for (int child : targets[0]) {
            fail[child] = 0;
            queue.add(child);
        }
        while (!queue.isEmpty()) {
            int node = queue.poll();
            for (int k = 0; k < labels[node].length; k++) {
                char c = labels[node][k];
                int child = targets[node][k];
                int f = fail[node];
                int to;
                while ((to = step(f, c)) < 0 && f != 0) {
                    f = fail[f];
                }
                fail[child] = to < 0 ? 0 : to;
                int suffix = fail[child];
                outputLink[child] = valueAt[suffix] >= 0 ? suffix : outputLink[suffix];
                queue.add(child);
            }
        }
    }

    /** The value at {@code index} as given to the constructor. */
    String value(int index) {
        return values.get(index);
    }

    boolean isEmpty() {
        return labels[0].length == 0;
    }

    /** Every occurrence of every value, ordered by end position, then longest first. */
    List<Match> findAll(String text) {
        List<Match> out = new ArrayList<>();
        scan(text, (s, e, v) -> out.add(new Match(s, e, v)));
        return out;
    }

    /** Reports every occurrence of every value to {@code sink}, in one pass over {@code text}. */
    void scan(String text, Sink sink) {
        if (isEmpty()) {
            return;
        }
        int node = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = fold(text.charAt(i));
            int to;
            while ((to = step(node, c)) < 0 && node != 0) {
                node = fail[node];
            }
            node = to < 0 ? 0 : to;
            for (int m = valueAt[node] >= 0 ? node : outputLink[node]; m >= 0; m = outputLink[m]) {
                sink.accept(i + 1 - depth[m], i + 1, valueAt[m]);
            }
        }
    }

    private int step(int node, char c) {
        int k = Arrays.binarySearch(labels[node], c);
        return k < 0 ? -1 : targets[node][k];
    }

    private char fold(char c) {
        return ignoreCase ? Character.toLowerCase(Character.toUpperCase(c)) : c;
    }
}
