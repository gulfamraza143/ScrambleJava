package com.scramble;

/**
 * A sensitive value found at [start, end) of a text. {@code fixed} is set when the value comes from the mappings
 * file: it carries the replacement to use, already in the occurrence's case and separators, and the entry index.
 */
public record Detection(int start, int end, EntityType type, String value, Fixed fixed) {

    /** A replacement chosen in the mappings file, and the index of its entry in {@link FixedMappings#entries()}. */
    public record Fixed(String replacement, int entry) {
    }

    public Detection(int start, int end, EntityType type, String value) {
        this(start, end, type, value, null);
    }

    public int length() {
        return end - start;
    }

    boolean overlaps(Detection other) {
        return start < other.end && other.start < end;
    }
}
