package com.scramble;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Emails and IPv4 addresses in a relative path ('/' separators), which text detection misses there: it rejects an
 * email right after '/' (a URL credential in text) and an IP after '-' (a version in text). Used for paths only, in
 * pass 1, the output gate and console paths, never for file contents.
 *
 * <p>Each segment is searched on its own. In the last segment (a file name) an email that runs into the extension
 * loses that last label when what is left is still an email: "ravi.k@mailbox-synth.in.pem" yields
 * "ravi.k@mailbox-synth.in".
 */
final class PathAddressDetector {

    private static final Pattern EMAIL = Pattern.compile(
            "(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+");
    private static final Pattern IPV4 = Pattern.compile("(?<![A-Za-z0-9.])(?:\\d{1,3}\\.){3}\\d{1,3}(?![0-9]|\\.[0-9])");

    private PathAddressDetector() {
    }

    static List<Detection> detect(String path) {
        List<Detection> out = new ArrayList<>();
        int segStart = 0;
        while (segStart <= path.length()) {
            int slash = path.indexOf('/', segStart);
            int segEnd = slash < 0 ? path.length() : slash;
            boolean last = slash < 0;
            String seg = path.substring(segStart, segEnd);
            Matcher m = EMAIL.matcher(seg);
            while (m.find()) {
                String value = m.group();
                if (last && m.end() == seg.length()) {
                    int dot = value.lastIndexOf('.');
                    String trimmed = value.substring(0, dot);
                    // By syntax alone: a replacement (…@….invalid) plus extension is that reserved address, not
                    // an address in the ".invalid.txt" domain.
                    if (dot > value.indexOf('@') && PhileasDetector.emailSyntax(trimmed)) {
                        value = trimmed;
                    }
                }
                if (PhileasDetector.emailShape(value)) {
                    out.add(new Detection(segStart + m.start(), segStart + m.start() + value.length(), EntityType.EMAIL, value));
                }
            }
            Matcher ip = IPV4.matcher(seg);
            while (ip.find()) {
                if (PhileasDetector.ipv4Shape(ip.group())) {
                    out.add(new Detection(segStart + ip.start(), segStart + ip.end(), EntityType.IP_ADDRESS, ip.group()));
                }
            }
            if (last) {
                break;
            }
            segStart = segEnd + 1;
        }
        return out;
    }
}
