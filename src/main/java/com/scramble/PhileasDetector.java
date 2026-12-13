package com.scramble;

import ai.philterd.phileas.PhileasConfiguration;
import ai.philterd.phileas.model.filtering.FilterType;
import ai.philterd.phileas.model.filtering.Span;
import ai.philterd.phileas.policy.Policy;
import ai.philterd.phileas.services.context.DefaultContextService;
import ai.philterd.phileas.services.disambiguation.vector.InMemoryVectorService;
import ai.philterd.phileas.services.filters.filtering.PlainTextFilterService;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Email, IP address, card and phone detection through Phileas 4.6.0. Only Phileas's span positions are used;
 * its redacted text is discarded, because all replacements come from {@link GlobalValueMapper}.
 * Every span is re-validated, because Phileas reports source-code values such as versions and IDs.
 */
final class PhileasDetector implements Detector {

    private static final String POLICY = "REDACT EMAIL_ADDRESS, IP_ADDRESS, CREDIT_CARD, PHONE_NUMBER WITH REDACT;";

    private static final Pattern EMAIL = Pattern.compile(
            "[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\\.[A-Za-z]{2,}");
    private static final Pattern EMAIL_AT_END = Pattern.compile("[A-Za-z0-9._%+-]+@[^@]+$");
    private static final Pattern RESERVED_EMAIL_DOMAIN = Pattern.compile(
            "(?:.*\\.)?(?:example\\.(?:com|org|net)|example|invalid|test|localhost)");
    private static final Pattern IPV4 = Pattern.compile("(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)");
    private static final Pattern IPV6 = Pattern.compile("(?=.*:.*:)[0-9A-Fa-f:]{3,39}");
    private static final Pattern VERSION_CONTEXT = Pattern.compile("(?i)version|release|build|^ver$|^oid$");
    private static final Pattern TRAILING_DELIMITERS = Pattern.compile("[\\s\"'=:>(,]*$");
    private static final Pattern LAST_NAME = Pattern.compile("[A-Za-z_.-]+$");
    private static final Pattern PHONE_CONTEXT = Pattern.compile("(?i)phone|mobile|\\bmob\\b|\\btel\\b|contact|\\bcell\\b|whatsapp|\\bfax\\b");

    private final PlainTextFilterService service;
    private final Policy policy;

    PhileasDetector() {
        service = new PlainTextFilterService(
                new PhileasConfiguration(new Properties()),
                new DefaultContextService(),
                new InMemoryVectorService(),
                null); // HttpClient is only needed for remote (Ph-Eye) detection
        policy = Policy.fromPhiSQL(POLICY);
    }

    @Override
    public List<Detection> detect(String text) {
        List<Span> spans;
        try {
            spans = service.filter(policy, "scramble", text).getExplanation().appliedSpans();
        } catch (Exception e) {
            // Phileas messages can quote the input, so only the exception type is passed on.
            throw new IllegalStateException("Phileas detection failed: " + e.getClass().getSimpleName());
        }
        List<Detection> out = new ArrayList<>();
        for (Span span : spans) {
            int start = span.getCharacterStart();
            int end = span.getCharacterEnd();
            if (span.getFilterType() == FilterType.EMAIL_ADDRESS) {
                // '=' is legal in an RFC local part, so Phileas reads support.email=john@x.com as one address.
                Matcher tail = EMAIL_AT_END.matcher(text.substring(start, end));
                if (!tail.find()) {
                    continue;
                }
                start += tail.start();
            }
            String value = text.substring(start, end);
            EntityType type = accept(span.getFilterType(), text, start, end, value);
            if (type != null) {
                out.add(new Detection(start, end, type, value));
            }
        }
        return out;
    }

    private static EntityType accept(FilterType filter, String text, int start, int end, String value) {
        if (filter == FilterType.EMAIL_ADDRESS) {
            return isEmail(text, start, value) ? EntityType.EMAIL : null;
        }
        if (filter == FilterType.IP_ADDRESS) {
            return isIp(text, start, end, value) ? EntityType.IP_ADDRESS : null;
        }
        if (filter == FilterType.CREDIT_CARD) {
            String digits = Texts.digitsOf(value);
            return digits.length() >= 13 && digits.length() <= 19 && Checksums.luhnValid(digits) ? EntityType.CARD : null;
        }
        if (filter == FilterType.PHONE_NUMBER) {
            return isPhone(text, start, value) ? EntityType.PHONE : null;
        }
        return null;
    }

    private static boolean isEmail(String text, int start, String value) {
        if (!EMAIL.matcher(value).matches()) {
            return false;
        }
        // user:password@host in a URL is a credential, handled by PatternDetector
        if (start > 0 && (text.charAt(start - 1) == ':' || text.charAt(start - 1) == '/')) {
            return false;
        }
        // ... also when the "local part" is only the tail of a password: svc/Tiger#2024@db01 is not 2024@db01
        if (PatternDetector.credentialAt(text, start + value.lastIndexOf('@'))) {
            return false;
        }
        String domain = value.substring(value.lastIndexOf('@') + 1).toLowerCase(Locale.ROOT);
        return !RESERVED_EMAIL_DOMAIN.matcher(domain).matches();
    }

    /** Email syntax alone, reserved domains included; used for path segments. */
    static boolean emailSyntax(String value) {
        return EMAIL.matcher(value).matches();
    }

    /** An email shape whose domain is not reserved (example.org, .invalid ...); used for path segments. */
    static boolean emailShape(String value) {
        if (!emailSyntax(value)) {
            return false;
        }
        String domain = value.substring(value.lastIndexOf('@') + 1).toLowerCase(Locale.ROOT);
        return !RESERVED_EMAIL_DOMAIN.matcher(domain).matches();
    }

    /** A valid IPv4 that identifies something (not loopback, unspecified or a netmask); used for path segments. */
    static boolean ipv4Shape(String value) {
        return IPV4.matcher(value).matches()
                && !(value.startsWith("127.") || value.equals("0.0.0.0") || value.startsWith("255."));
    }

    /** Also used by {@link PatternDetector}'s IPv4 rule, because Phileas misses an IP inside an email-shaped span. */
    static boolean isIp(String text, int start, int end, String value) {
        if (value.indexOf(':') >= 0) {
            String v = value.toLowerCase(Locale.ROOT);
            return IPV6.matcher(v).matches() && !v.equals("::1") && !v.equals("::") && v.chars().anyMatch(Character::isDigit);
        }
        if (!IPV4.matcher(value).matches()) {
            return false;
        }
        // Part of a longer dotted number (1.2.3.4.5, an OID) or a version string (v1.2.3.4, <version>2.17.1.0)
        char previous = start > 0 ? text.charAt(start - 1) : ' ';
        if (Character.isLetterOrDigit(previous) || previous == '.' || previous == '-') {
            return false;
        }
        if (end + 1 < text.length() && text.charAt(end) == '.' && Character.isDigit(text.charAt(end + 1))) {
            return false;
        }
        // The key or tag the value belongs to: "version" in <version>1.2.3.4, version = "1.2.3.4", "version": ...
        String before = TRAILING_DELIMITERS.matcher(text.substring(Texts.lineStart(text, start), start)).replaceFirst("");
        Matcher key = LAST_NAME.matcher(before);
        if (key.find() && VERSION_CONTEXT.matcher(key.group()).find()) {
            return false;
        }
        // Loopback, unspecified and netmasks identify nothing
        return !(value.startsWith("127.") || value.equals("0.0.0.0") || value.startsWith("255."));
    }

    /** Phone-like digits are everywhere in code (IDs, serialVersionUID), so require a + prefix or a phone keyword. */
    private static boolean isPhone(String text, int start, String value) {
        int digits = Texts.digitsOf(value).length();
        if (digits < 10 || digits > 13) {
            return false;
        }
        return value.startsWith("+") || PHONE_CONTEXT.matcher(Texts.linesAround(text, start, 1)).find();
    }
}
