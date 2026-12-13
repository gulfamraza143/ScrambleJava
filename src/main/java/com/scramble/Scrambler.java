package com.scramble;

/**
 * Generates one type-preserving replacement candidate per (type, canonical original, attempt).
 * Uniqueness is enforced by {@link GlobalValueMapper}, which retries with the next attempt number.
 */
final class Scrambler {

    /**
     * Fourth character of a generated PAN. It is outside the published PAN holder-type letters
     * (A, B, C, F, G, H, J, L, P, T), so a generated PAN cannot be an issued one. The bank should confirm this.
     */
    static final char UNISSUED_PAN_HOLDER_TYPE = 'Z';

    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String DIGITS = "0123456789";
    private static final String ALPHANUMERIC = UPPER + LOWER + DIGITS;

    private final byte[] key;
    /** employee.id.safe.prefix: digits every employee ID replacement's digit part starts with; may be empty. */
    private final String employeeIdSafePrefix;

    Scrambler(byte[] key) {
        this(key, "");
    }

    Scrambler(byte[] key, String employeeIdSafePrefix) {
        this.key = key.clone();
        this.employeeIdSafePrefix = employeeIdSafePrefix;
    }

    String generate(EntityType type, String canonical, int attempt) {
        KeyedRandom r = new KeyedRandom(key, type.name(), canonical, Integer.toString(attempt));
        return switch (type) {
            case BRAND, PROJECT_CODE, ACCOUNT -> shape(canonical, r, false);
            case BANK_DOMAIN, INTERNAL_HOST -> host(canonical, attempt);
            case EMAIL -> email(canonical, r);
            case IP_ADDRESS -> canonical.indexOf(':') >= 0 ? ipv6(r) : ipv4(r);
            case CARD -> card(canonical, r);
            case AADHAAR -> aadhaar(r);
            case PAN -> pan(r);
            case PHONE -> phone(canonical, r);
            case COST_CENTRE -> digitsOnly(canonical, r);
            case SECRET -> secret(canonical, r);
            case PRIVATE_KEY -> privateKey(canonical, r);
            case IFSC -> ifsc(canonical, r);
            case EMPLOYEE_ID -> employeeId(canonical, r);
        };
    }

    /**
     * Replaces each ASCII letter and digit with a random one of the same class and keeps everything else,
     * so length, case pattern, separators and punctuation survive. A leading non-zero digit stays non-zero.
     * With {@code escapes}, backslash escapes such as {@code \n} and {@code A} are copied unchanged.
     */
    static String shape(String s, KeyedRandom r, boolean escapes) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (escapes && c == '\\' && i + 1 < s.length()) {
                int keep = s.charAt(i + 1) == 'u' ? 6 : 2;
                int end = Math.min(s.length(), i + keep);
                b.append(s, i, end);
                i = end - 1;
            } else if (c >= '0' && c <= '9') {
                b.append(i == 0 && c != '0' ? (char) ('1' + r.nextInt(9)) : r.pick(DIGITS));
            } else if (c >= 'A' && c <= 'Z') {
                b.append(r.pick(UPPER));
            } else if (c >= 'a' && c <= 'z') {
                b.append(r.pick(LOWER));
            } else {
                b.append(c);
            }
        }
        return b.toString();
    }

    /**
     * Scrambles every label except the top-level domain, which becomes the reserved {@code invalid} (RFC 6761),
     * so the result can never resolve to a real host. Each label is scrambled the same way wherever it appears,
     * so related hosts stay related; a collision changes only the first label.
     */
    private String host(String canonical, int attempt) {
        String[] labels = canonical.split("\\.");
        int keep = Math.max(1, labels.length - 1);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < keep; i++) {
            KeyedRandom r = i == 0 && attempt > 0
                    ? new KeyedRandom(key, "HOST", canonical, Integer.toString(attempt))
                    : new KeyedRandom(key, "LABEL", labels[i]);
            b.append(shape(labels[i], r, false)).append('.');
        }
        return b.append("invalid").toString();
    }

    private String email(String canonical, KeyedRandom r) {
        int at = canonical.lastIndexOf('@');
        return shape(canonical.substring(0, at), r, false) + "@" + host(canonical.substring(at + 1), 0);
    }

    /** An address in 198.18.0.0/15, reserved for benchmarking (RFC 2544) and never routed publicly. */
    private static String ipv4(KeyedRandom r) {
        int x = r.nextInt(512);
        return "198." + (18 + x / 256) + "." + (x % 256) + "." + (1 + r.nextInt(254));
    }

    /** An address in 2001:db8::/32, reserved for documentation (RFC 3849). */
    private static String ipv6(KeyedRandom r) {
        StringBuilder b = new StringBuilder("2001:db8");
        for (int i = 0; i < 6; i++) {
            b.append(':').append(Integer.toHexString(r.nextInt(65536)));
        }
        return b.toString();
    }

    /** Keeps the first digit (card network) and length; the last digit is chosen so the Luhn check fails. */
    private static String card(String digits, KeyedRandom r) {
        StringBuilder b = new StringBuilder().append(digits.charAt(0));
        for (int i = 1; i < digits.length() - 1; i++) {
            b.append(r.pick(DIGITS));
        }
        return b.append(invalidCheckDigit(Checksums.luhnCheckDigit(b.toString()), r)).toString();
    }

    /** Twelve digits starting 2-9 like a real Aadhaar, with a deliberately wrong Verhoeff check digit. */
    private static String aadhaar(KeyedRandom r) {
        StringBuilder b = new StringBuilder().append((char) ('2' + r.nextInt(8)));
        for (int i = 1; i < 11; i++) {
            b.append(r.pick(DIGITS));
        }
        return b.append(invalidCheckDigit(Checksums.verhoeffCheckDigit(b.toString()), r)).toString();
    }

    private static char invalidCheckDigit(int valid, KeyedRandom r) {
        return (char) ('0' + (valid + 1 + r.nextInt(9)) % 10);
    }

    private static String pan(KeyedRandom r) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 3; i++) {
            b.append(r.pick(UPPER));
        }
        b.append(UNISSUED_PAN_HOLDER_TYPE).append(r.pick(UPPER));
        for (int i = 0; i < 4; i++) {
            b.append(r.pick(DIGITS));
        }
        return b.append(r.pick(UPPER)).toString();
    }

    /** Keeps any country or trunk prefix (digits before the last ten) and an Indian mobile's 6-9 leading digit. */
    private static String phone(String digits, KeyedRandom r) {
        int keep = Math.max(0, digits.length() - 10);
        StringBuilder b = new StringBuilder(digits.substring(0, keep));
        for (int i = keep; i < digits.length(); i++) {
            boolean mobileLead = i == keep && digits.charAt(i) >= '6';
            b.append(mobileLead ? (char) ('6' + r.nextInt(4)) : r.pick(DIGITS));
        }
        return b.toString();
    }

    /**
     * Letters stay letters and digits stay digits (case is reapplied from the occurrence); the fifth character stays
     * the reserved 0, so the result still has the IFSC shape.
     */
    private static String ifsc(String s, KeyedRandom r) {
        StringBuilder b = new StringBuilder(shape(s, r, false));
        if (b.length() > 4) {
            b.setCharAt(4, '0');
        }
        return b.toString();
    }

    /** Keeps letters and separators (the CC prefix, department codes) and replaces the digits. */
    private static String digitsOnly(String s, KeyedRandom r) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            b.append(c >= '0' && c <= '9' ? r.pick(DIGITS) : c);
        }
        return b.toString();
    }

    /**
     * A BAN ID (canonical upper case) keeps BAN and gets six new digits, the first non-zero if the original's was;
     * an all-digit ID gets as many random digits, the first non-zero; any other (configured) form keeps its shape.
     * The digit part starts with the safe prefix when one is configured (for a configured form, only when it has more
     * digits than the prefix).
     */
    private String employeeId(String canonical, KeyedRandom r) {
        if (GlobalValueMapper.isBanId(canonical)) {
            return canonical.substring(0, 3) + employeeDigits(canonical.substring(3), canonical.charAt(3) != '0', r);
        }
        if (!canonical.isEmpty() && Texts.digitsOf(canonical).length() == canonical.length()) {
            return employeeDigits(canonical, true, r);
        }
        StringBuilder b = new StringBuilder(shape(canonical, r, false));
        int digits = Texts.digitsOf(canonical).length();
        if (digits > employeeIdSafePrefix.length()) {
            int next = 0;
            for (int i = 0; i < b.length() && next < employeeIdSafePrefix.length(); i++) {
                if (b.charAt(i) >= '0' && b.charAt(i) <= '9') {
                    b.setCharAt(i, employeeIdSafePrefix.charAt(next++));
                }
            }
        }
        return b.toString();
    }

    /** {@code original.length()} digits: the safe prefix, then random digits (the first non-zero if asked). */
    private String employeeDigits(String original, boolean nonZeroFirst, KeyedRandom r) {
        StringBuilder b = new StringBuilder(employeeIdSafePrefix);
        while (b.length() < original.length()) {
            b.append(b.isEmpty() && nonZeroFirst ? (char) ('1' + r.nextInt(9)) : r.pick(DIGITS));
        }
        return b.toString();
    }

    private static String secret(String s, KeyedRandom r) {
        if (!Texts.hasAlphanumeric(s)) { // e.g. "!@#$": nothing to shape, so generate fresh characters
            StringBuilder b = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                b.append(r.pick(ALPHANUMERIC));
            }
            return b.toString();
        }
        return shape(s, r, true);
    }

    /** Keeps the BEGIN/END lines and the layout, and replaces the key material, so the key no longer parses or works. */
    private static String privateKey(String block, KeyedRandom r) {
        int bodyStart = block.indexOf("-----", 5) + 5;
        int bodyEnd = block.lastIndexOf("-----END");
        return block.substring(0, bodyStart)
                + shape(block.substring(bodyStart, bodyEnd), r, true)
                + block.substring(bodyEnd);
    }
}
