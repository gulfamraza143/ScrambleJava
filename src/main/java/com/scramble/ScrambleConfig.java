package com.scramble;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;

/**
 * The bank-specific dictionaries. Everything else SCRAMBLE detects is built in.
 *
 * @param brandTerms             brand names, matched case-insensitively as whole words or camelCase parts
 * @param projectCodenames       internal project codenames, matched like brand terms
 * @param bankDomains            the bank's public web domains; any host under them is replaced
 * @param internalDomainSuffixes internal DNS suffixes; hosts under them are replaced when they look like hostnames
 * @param propagationMinLength   shortest PII or secret original that is also replaced wherever it occurs literally,
 *                               in every file and path, without its keyword
 * @param propagationMinLengthSecret shortest secret original that is propagated; secrets shorter than
 *                               {@code propagationMinLength} are matched as whole tokens only
 * @param defaultExcludes        globs on relative paths of files and folders never read or copied; empty by default
 * @param ifscBrandPrefixes      IFSC bank codes (first four letters) masked without an "ifsc" keyword nearby
 * @param employeeIdSafePrefix   {@code employee.id.safe.prefix}: digits that start the digit part of every employee ID
 *                               replacement; empty (the default) for none. The bank can reserve a range of employee IDs
 *                               it never issues (for example every ID whose digits start with 99) and set it here, so a
 *                               replacement can never be a real employee ID. It must be shorter than the shortest digit
 *                               part (the six digits of a BAN ID); a longer one is rejected at load time.
 * @param employeeIdPatterns     {@code employee.id.patterns}: extra employee ID formats, a comma-separated list of
 *                               {@code regex|keyword1;keyword2} entries (keywords optional; see
 *                               {@link EmployeeIdPattern}). A match is an EMPLOYEE_ID whose replacement keeps its shape:
 *                               digits random, letters random in the same case, other characters kept. Empty by
 *                               default. A bad entry is rejected at load time, named by its 1-based index only.
 */
public record ScrambleConfig(List<String> brandTerms, List<String> projectCodenames,
                             List<String> bankDomains, List<String> internalDomainSuffixes, int propagationMinLength,
                             int propagationMinLengthSecret, List<String> defaultExcludes,
                             List<String> ifscBrandPrefixes, String employeeIdSafePrefix,
                             List<EmployeeIdPattern> employeeIdPatterns) {

    public static final int DEFAULT_PROPAGATION_MIN_LENGTH = 8;
    public static final int DEFAULT_PROPAGATION_MIN_LENGTH_SECRET = 4;
    public static final List<String> DEFAULT_IFSC_BRAND_PREFIXES = List.of("ICIC");
    /** Digits in the shortest employee ID digit part (BAN plus six digits); a safe prefix must be shorter. */
    public static final int EMPLOYEE_ID_MIN_DIGITS = 6;

    public ScrambleConfig {
        if (propagationMinLength < 1) {
            throw new IllegalArgumentException("propagation.min.length must be at least 1");
        }
        if (propagationMinLengthSecret < 1) {
            throw new IllegalArgumentException("propagation.min.length.secret must be at least 1");
        }
        defaultExcludes = List.copyOf(defaultExcludes);
        ifscBrandPrefixes = List.copyOf(ifscBrandPrefixes);
        employeeIdSafePrefix = employeeIdSafePrefix == null ? "" : employeeIdSafePrefix.strip();
        // The messages never repeat the configured value.
        if (!employeeIdSafePrefix.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new IllegalArgumentException("employee.id.safe.prefix must contain digits only");
        }
        if (employeeIdSafePrefix.length() >= EMPLOYEE_ID_MIN_DIGITS) {
            throw new IllegalArgumentException("employee.id.safe.prefix must be shorter than " + EMPLOYEE_ID_MIN_DIGITS
                    + " digits, the digit part of a BAN employee ID");
        }
        employeeIdPatterns = List.copyOf(employeeIdPatterns);
    }

    public ScrambleConfig(List<String> brandTerms, List<String> projectCodenames, List<String> bankDomains,
                          List<String> internalDomainSuffixes, int propagationMinLength,
                          int propagationMinLengthSecret, List<String> defaultExcludes,
                          List<String> ifscBrandPrefixes) {
        this(brandTerms, projectCodenames, bankDomains, internalDomainSuffixes, propagationMinLength,
                propagationMinLengthSecret, defaultExcludes, ifscBrandPrefixes, "", List.of());
    }

    public ScrambleConfig(List<String> brandTerms, List<String> projectCodenames, List<String> bankDomains,
                          List<String> internalDomainSuffixes, int propagationMinLength,
                          int propagationMinLengthSecret, List<String> defaultExcludes) {
        this(brandTerms, projectCodenames, bankDomains, internalDomainSuffixes, propagationMinLength,
                propagationMinLengthSecret, defaultExcludes, DEFAULT_IFSC_BRAND_PREFIXES);
    }

    public ScrambleConfig(List<String> brandTerms, List<String> projectCodenames,
                          List<String> bankDomains, List<String> internalDomainSuffixes, int propagationMinLength) {
        this(brandTerms, projectCodenames, bankDomains, internalDomainSuffixes, propagationMinLength,
                DEFAULT_PROPAGATION_MIN_LENGTH_SECRET, List.of());
    }

    public ScrambleConfig(List<String> brandTerms, List<String> projectCodenames,
                          List<String> bankDomains, List<String> internalDomainSuffixes) {
        this(brandTerms, projectCodenames, bankDomains, internalDomainSuffixes, DEFAULT_PROPAGATION_MIN_LENGTH);
    }

    public static ScrambleConfig defaults() {
        return new ScrambleConfig(
                List.of("ICICI", "ICICIBank"),
                List.of(),
                List.of("icicibank.com", "icici.bank.in"),
                List.of("corp", "internal", "intranet", "local", "lan"));
    }

    /**
     * Reads comma-separated lists from a properties file: {@code brand.terms}, {@code project.codenames},
     * {@code bank.domains}, {@code internal.domain.suffixes}, {@code default.excludes} and {@code ifsc.brand.prefixes}, and the numbers
     * {@code propagation.min.length} and {@code propagation.min.length.secret}, {@code employee.id.safe.prefix} and
     * {@code employee.id.patterns}. A missing key keeps its default.
     */
    public static ScrambleConfig load(Path file) throws IOException {
        Properties p = new Properties();
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(reader);
        }
        ScrambleConfig d = defaults();
        return new ScrambleConfig(
                list(p, "brand.terms", d.brandTerms()),
                list(p, "project.codenames", d.projectCodenames()),
                list(p, "bank.domains", d.bankDomains()),
                list(p, "internal.domain.suffixes", d.internalDomainSuffixes()),
                Integer.parseInt(p.getProperty("propagation.min.length", String.valueOf(DEFAULT_PROPAGATION_MIN_LENGTH)).strip()),
                Integer.parseInt(p.getProperty("propagation.min.length.secret",
                        String.valueOf(DEFAULT_PROPAGATION_MIN_LENGTH_SECRET)).strip()),
                list(p, "default.excludes", d.defaultExcludes()),
                list(p, "ifsc.brand.prefixes", d.ifscBrandPrefixes()),
                p.getProperty("employee.id.safe.prefix", ""),
                EmployeeIdPattern.parseAll(p.getProperty(EmployeeIdPattern.KEY)));
    }

    private static List<String> list(Properties p, String key, List<String> fallback) {
        String value = p.getProperty(key);
        if (value == null) {
            return fallback;
        }
        return Arrays.stream(value.split(",")).map(String::strip).filter(s -> !s.isEmpty()).toList();
    }
}
