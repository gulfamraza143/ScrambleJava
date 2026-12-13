package com.scramble;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiPredicate;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Regex detection for what Phileas does not cover: Indian PII (PAN, Aadhaar, account numbers, employee IDs), cost centres,
 * and credentials (private keys, API tokens, passwords, connection-string credentials).
 * Numbers and credentials are matched with context or checksums to keep source-code false positives down.
 */
final class PatternDetector implements Detector {

    @FunctionalInterface
    private interface Check {
        boolean accept(String text, Matcher m, int group);
    }

    private record Rule(EntityType type, Pattern pattern, int[] groups, Check check) {
        Rule(EntityType type, String regex, Check check, int... groups) {
            this(type, Pattern.compile(regex), groups.length == 0 ? new int[]{0} : groups, check);
        }
    }

    /** Key names whose value is a credential, e.g. password, db.password, apiKey, client_secret, DB_USER. */
    private static final String SECRET_KEYS =
            "password|passwd|pwd|passphrase|passcode|secret|token|api[_.-]?key|access[_.-]?key|secret[_.-]?key"
                    + "|private[_.-]?key|signing[_.-]?key|encryption[_.-]?key|credentials?|username|user[_.-]name"
                    + "|db[_.-]?user";
    /**
     * The key of a key=value pair: a {@link #SECRET_KEYS} suffix, or one of the short keys pass, pw and pin as a whole
     * key segment (pass, db_pass, DB.PIN, dbPass, cardPin), never as the end of an unrelated word (bypass, spin).
     */
    private static final String KEY_NAME = "(?:[A-Za-z0-9_.-]*(?:" + SECRET_KEYS + ")"
            + "|(?:[A-Za-z0-9_.-]*[_.-])?(?:pass|pw|pin)"
            + "|[A-Za-z0-9_.-]*(?-i:[a-z0-9](?:Pass|Pw|Pin)))";
    private static final Pattern SECRET_KEYWORD = Pattern.compile(
            "password|passwd|pwd|passphrase|passcode|pass|pin|secret|token|key|user|credential");
    private static final Set<String> NOT_SECRETS = Set.of(
            "null", "true", "false", "none", "nil", "undefined", "empty");
    private static final String QUOTED = "\"((?:[^\"\\\\\\r\\n]|\\\\.){3,256})\"";
    /** URI schemes written scheme:user@host without a password: mailto:john@x.com is not user "mailto", password "john". */
    private static final Set<String> NO_PASSWORD_SCHEMES = Set.of("mailto", "sip", "sips", "tel", "xmpp", "im", "pres");
    /**
     * One token that may precede a key=value pair on its line without making it prose: a YAML "name:" (group 1), a
     * statement word (ENV, ARG, export, set), a list dash or bracket, a quote, a comment opener or closer
     * (<!--, /*, *, //, #, --, ;), a Markdown backtick, an RTF control word or brace, or a markup tag.
     */
    private static final Pattern PREFIX_TOKEN = Pattern.compile(
            "(?i)(?:<!--|/\\*+|\\*+/?|//+|#+|--|;+|`+|\\[|\\]|\\{|\\}|,|\"|'|\\\\[a-z]+-?[0-9]*|<[a-z!?/][^<>]*>"
                    + "|(?:env|arg|export|set)(?![A-Za-z0-9_.-])|-|([A-Za-z0-9_.-]+:))");
    /**
     * Comment, code-span and string-literal openers that may start later on a line: what follows them is checked as a
     * prefix, so {@code x = 1  # password=v} and {@code of("export DB_PASSWORD=v")} count, but prose does not.
     */
    private static final Pattern INLINE_OPENER = Pattern.compile("<!--|/\\*|//|#|--|`|\"|'");
    /** Unquoted values that read a value rather than state one: os.environ['X'], System.getenv, config.x. */
    private static final List<String> ACCESSORS = List.of("os.", "system.", "process.env", "getenv", "config.", "env.");
    private static final Pattern CODE_IDENTIFIER = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$.]*");
    private static final Set<String> CODE_WORDS = Set.of("new", "this", "super", "return", "await", "yield", "typeof",
            "function", "lambda", "not", "and", "or", "if", "else", "None", "String", "string", "str", "char");

    /** What precedes a key on its line: prose (reject), statement or comment tokens, or a YAML "name:" chain. */
    enum Prefix { PROSE, STATEMENT, YAML }

    // The userinfo before an '@', as the token ending at that '@': scheme://user:password, jdbc:oracle:thin:user/password,
    // and a bare user:password at a token start. Used to keep Phileas from reading "2024@db01.corp" in
    // "svc/Tiger#2024@db01.corp" as an email.
    private static final Pattern URL_USERINFO_END = Pattern.compile(
            "(?i)[a-z][a-z0-9+.-]*://[^:/@\\s\"'<>]{0,64}:[^@/\\s\"'<>]{1,128}$");
    private static final Pattern JDBC_THIN_END = Pattern.compile("(?i)jdbc:oracle:thin:[^/@:\\s\"']{1,64}/[^@\\s\"']{1,128}$");
    private static final Pattern BARE_USERINFO_END = Pattern.compile(
            "(?:^|[=,(\\[{])([A-Za-z0-9._-]{1,64}):[^@/:\\s\"'<>]{1,128}$");
    private static final int MAX_TOKEN = 512;

    private static final Pattern ACCOUNT_CONTEXT = Pattern.compile(
            "(?i)account|acct|a/c|\\bacc\\b|acc[_-]?(?:no|num)|beneficiary");
    private static final Pattern AADHAAR_CONTEXT = Pattern.compile("(?i)aadhaa?r|\\buid");
    private static final Pattern CREATE_USER = Pattern.compile("(?i)\\b(?:create|alter)\\s+user\\b");
    private static final Pattern PAN_CONTEXT = Pattern.compile(
            "(?i)(?<![a-z])pan(?:[ _.-]?(?:no|num|number|card|id))?(?![a-z])|permanent[ _-]?account");
    /**
     * Employee ID keywords; the words may be joined by a space, '_', '.' or '-' or written together, so key names
     * such as empId, employee_id and EMP-NO count. Not after another letter (temp_id), except at a camelCase boundary
     * (loginUserId); not followed by a letter (userIdentity).
     */
    private static final Pattern EMPLOYEE_ID_CONTEXT = Pattern.compile(
            "(?i)(?:(?<![a-z])|(?-i:(?<=[a-z])(?=[A-Z])))(?:employee[ _.-]?(?:id|no|number|code)|emp[ _.-]?(?:id|no|code)"
                    + "|staff[ _.-]?(?:id|no)|ban[ _.-]?id|pf[ _.-]?no|sap[ _.-]?id|user[ _.-]?id|login[ _.-]?id"
                    + "|created[ _.-]?by|approved[ _.-]?by|maker[ _.-]?id|checker[ _.-]?id)(?![a-z])");
    private static final Pattern COST_CONTEXT = Pattern.compile("(?i)cost|cent(?:re|er)");
    private static final int AADHAAR_SEPARATED_LENGTH = 14;

    private static final int UNQUOTED_GROUP = 4;

    private static final List<Rule> RULES = List.of(
            // Category 4: credentials and secrets
            new Rule(EntityType.PRIVATE_KEY,
                    "-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\\s\\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----",
                    PatternDetector::always),
            new Rule(EntityType.SECRET,
                    "(?i)(?<![A-Za-z0-9_.-])(" + KEY_NAME + ")[\"']?[ \\t]*(?::|=>|=(?!=))[ \\t]*"
                            + "(?:@?" + QUOTED + "|'([^'\\r\\n]{3,256})'|([^\\s\"'`,;<>(){}\\[\\]]{3,256}))",
                    PatternDetector::keyValueSecret, 2, 3, UNQUOTED_GROUP),
            new Rule(EntityType.SECRET, // Dockerfile ENV and ARG in the space form: ENV DB_PASSWORD x
                    "(?im)^[ \\t]*(?:ENV|ARG)[ \\t]+(" + KEY_NAME + ")[ \\t]+(?:" + QUOTED + "|'([^'\\r\\n]{3,256})'|([^\\s\"'=]{3,256}))",
                    (t, m, g) -> plausibleSecret(t, m, g) && (g != UNQUOTED_GROUP || !isExpression(m.group(g), t, m.end(g))),
                    2, 3, UNQUOTED_GROUP),
            new Rule(EntityType.SECRET, // Kotlin, TypeScript, Swift: val pass: String = "x"
                    "(?i)(?<![A-Za-z0-9_.-])(" + KEY_NAME + ")[ \\t]*:[ \\t]*[A-Za-z_][A-Za-z0-9_.<>?\\[\\]]*[ \\t]*=[ \\t]*"
                            + QUOTED,
                    PatternDetector::plausibleSecret, 2),
            new Rule(EntityType.SECRET,
                    "(?i)<([A-Za-z0-9_.:-]*(?:" + SECRET_KEYS + "))>[ \\t]*([^<\\s][^<\\r\\n]{0,255}?)[ \\t]*</\\1>",
                    PatternDetector::plausibleSecret, 2),
            new Rule(EntityType.SECRET,
                    "(?i)\\b(?:name|key)[ \\t]*=[ \\t]*\"[A-Za-z0-9_.:-]*(?:" + SECRET_KEYS + ")\"[ \\t]+value[ \\t]*=[ \\t]*\"([^\"\\r\\n]{3,256})\"",
                    PatternDetector::plausibleSecret, 1),
            new Rule(EntityType.SECRET, // setPassword("x"), .apiKey("x")
                    "(?i)\\b(?:set)?(?:password|passwd|pwd|secret|api_?key|access_?token|client_?secret)[ \\t]*\\([ \\t]*" + QUOTED + "[ \\t]*\\)",
                    PatternDetector::plausibleSecret, 1),
            new Rule(EntityType.SECRET, // put("password", "x"), Map.of("apiKey", "x")
                    "(?i)\"[A-Za-z0-9_.-]*(?:" + SECRET_KEYS + ")\"[ \\t]*,[ \\t]*" + QUOTED,
                    PatternDetector::plausibleSecret, 1),
            new Rule(EntityType.SECRET, // scheme://user:password@host; redis://:password@host has no user
                    "(?i)\\b[a-z][a-z0-9+.-]*://([^:/@\\s\"'<>]{0,64}):([^@/\\s\"'<>]{1,128})@",
                    PatternDetector::notPlaceholder, 1, 2),
            new Rule(EntityType.SECRET, // user:password@host at a token start, no scheme: only the password is masked
                    "(?<![^\\s\"'=,(\\[{])([A-Za-z0-9._-]{1,64}):([^@/:\\s\"'<>]{1,128})@(?=[A-Za-z0-9])",
                    (t, m, g) -> notPlaceholder(t, m, g)
                            && !NO_PASSWORD_SCHEMES.contains(m.group(1).toLowerCase(Locale.ROOT)), 2),
            new Rule(EntityType.SECRET, // jdbc:oracle:thin:user/password@host
                    "(?i)jdbc:oracle:thin:([^/@:\\s\"']{1,64})/([^@\\s\"']{1,128})@",
                    PatternDetector::notPlaceholder, 1, 2),
            new Rule(EntityType.SECRET, // CREATE USER x IDENTIFIED BY password
                    "(?i)\\bidentified[ \\t]+by[ \\t]+(?:\"([^\"\\r\\n]{1,128})\"|([^\\s\";]{1,128}))",
                    (t, m, g) -> notPlaceholder(t, m, g) && CREATE_USER.matcher(Texts.lineAt(t, m.start())).find(), 1, 2),
            new Rule(EntityType.SECRET, "\\b(?:AKIA|ASIA)([A-Z0-9]{16})\\b", PatternDetector::always, 1),
            new Rule(EntityType.SECRET, "\\bgh[pousr]_([A-Za-z0-9]{36,})\\b", PatternDetector::always, 1),
            new Rule(EntityType.SECRET, "\\bxox[abprs]-([A-Za-z0-9-]{10,})", PatternDetector::always, 1),
            new Rule(EntityType.SECRET, "\\b[sr]k_(?:live|test)_([A-Za-z0-9]{16,})", PatternDetector::always, 1),
            new Rule(EntityType.SECRET, "\\bAIza([0-9A-Za-z_-]{35})", PatternDetector::always, 1),
            new Rule(EntityType.SECRET, "\\beyJ[A-Za-z0-9_-]{5,}\\.eyJ[A-Za-z0-9_-]{5,}\\.[A-Za-z0-9_-]{10,}",
                    PatternDetector::always),
            new Rule(EntityType.SECRET, "(?i)\\bBearer[ \\t]+([A-Za-z0-9._~+/-]{16,}=*)", PatternDetector::always, 1),
            new Rule(EntityType.SECRET,
                    "(?i)authorization[\"']?[ \\t]*[:=,][ \\t]*[\"']?basic[ \\t]+([A-Za-z0-9+/]{8,}={0,2})",
                    PatternDetector::always, 1),

            // Category 2: PII
            // PAN: the fourth letter is an issued holder type (A B C F G H J L P T); lower case only with a keyword.
            new Rule(EntityType.PAN, "(?<![A-Za-z0-9])[A-Za-z]{3}[ABCFGHJLPTabcfghjlpt][A-Za-z][0-9]{4}[A-Za-z](?![A-Za-z0-9])",
                    PatternDetector::pan),
            new Rule(EntityType.AADHAAR, "(?<![0-9A-Za-z.])[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9A-Za-z])",
                    PatternDetector::aadhaar),
            new Rule(EntityType.ACCOUNT, "(?<![0-9A-Za-z.-])[0-9]{9,18}(?![0-9A-Za-z.])", PatternDetector::account),
            // Grouped by single spaces or hyphens: 1234 5678 9012, 1234-5678-9012, 12345 678901234
            new Rule(EntityType.ACCOUNT, "(?<![0-9A-Za-z.-]|[0-9][ -])[0-9]{3,8}(?:[ -][0-9]{3,18}){1,5}(?![0-9A-Za-z.])",
                    PatternDetector::account),

            // Employee IDs: BAN plus six digits in any case needs no keyword; eight digits need one nearby.
            new Rule(EntityType.EMPLOYEE_ID, "(?i)(?<![A-Za-z0-9])BAN[0-9]{6}(?![A-Za-z0-9])", PatternDetector::always),
            new Rule(EntityType.EMPLOYEE_ID, "(?<![0-9A-Za-z.-])[0-9]{8}(?![0-9A-Za-z.])", PatternDetector::employeeNumber),

            // Category 3: internal references. Hosts come from DictionaryDetector. Phileas finds IPs, but not one
            // inside an email-shaped span such as jdbc:oracle:thin:user/pass@10.1.2.3, hence this IPv4 rule.
            new Rule(EntityType.IP_ADDRESS, "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b",
                    (t, m, g) -> PhileasDetector.isIp(t, m.start(), m.end(), m.group())),
            // A bare CC code needs five or more digits, or a cost-centre word on its line: CC-2024 alone is a year.
            new Rule(EntityType.COST_CENTRE, "(?<![A-Za-z0-9])CC[-_]?[0-9]{4,8}(?![A-Za-z0-9])",
                    (t, m, g) -> Texts.digitsOf(m.group()).length() >= 5 || COST_CONTEXT.matcher(Texts.lineAt(t, m.start())).find()),
            new Rule(EntityType.COST_CENTRE,
                    "(?i)cost[ _.-]?cent(?:re|er)s?(?:[ _.-]?(?:code|id|no))?[\"']?[ \\t]*[:=][ \\t]*[\"']?([A-Za-z0-9][A-Za-z0-9-]{2,19})",
                    (t, m, g) -> m.group(g).chars().anyMatch(Character::isDigit), 1));

    /** employee.id.patterns from the config. */
    private final List<EmployeeIdPattern> employeeIdPatterns;

    PatternDetector() {
        this(List.of());
    }

    PatternDetector(List<EmployeeIdPattern> employeeIdPatterns) {
        this.employeeIdPatterns = List.copyOf(employeeIdPatterns);
    }

    @Override
    public List<Detection> detect(String text) {
        List<Detection> out = new ArrayList<>();
        for (Rule rule : RULES) {
            Matcher m = rule.pattern().matcher(text);
            while (m.find()) {
                for (int g : rule.groups()) {
                    if (m.start(g) >= 0 && m.end(g) > m.start(g) && rule.check().accept(text, m, g)) {
                        out.add(new Detection(m.start(g), m.end(g), rule.type(), m.group(g)));
                    }
                }
            }
        }
        for (EmployeeIdPattern p : employeeIdPatterns) {
            Matcher m = p.pattern().matcher(text);
            while (m.find()) {
                if (m.end() > m.start() && p.keywordNear(text, m.start())) {
                    out.add(new Detection(m.start(), m.end(), EntityType.EMPLOYEE_ID, m.group()));
                }
            }
        }
        return out;
    }

    private static boolean always(String text, Matcher m, int group) {
        return true;
    }

    private static boolean aadhaar(String text, Matcher m, int group) {
        if (!Checksums.verhoeffValid(Texts.digitsOf(m.group()))) {
            return false;
        }
        // Without both separators (space or hyphen, in any mix) a 12-digit number passes Verhoeff one time in ten, so
        // it also needs an Aadhaar keyword nearby.
        return m.group().length() == AADHAAR_SEPARATED_LENGTH
                || AADHAAR_CONTEXT.matcher(Texts.linesAround(text, m.start(), 3)).find();
    }

    /** 9 to 18 digits in all, with an account keyword in the line or the three before it. */
    private static boolean account(String text, Matcher m, int group) {
        int digits = Texts.digitsOf(m.group()).length();
        return digits >= 9 && digits <= 18 && ACCOUNT_CONTEXT.matcher(Texts.linesAround(text, m.start(), 3)).find();
    }

    /**
     * Eight digits with an employee ID keyword in the line or the three before it. A plausible yyyyMMdd date (year
     * 1990-2100, month 01-12, day 01-31) needs the keyword on its own line.
     */
    private static boolean employeeNumber(String text, Matcher m, int group) {
        if (!EMPLOYEE_ID_CONTEXT.matcher(Texts.linesAround(text, m.start(), 3)).find()) {
            return false;
        }
        return !plausibleDate(m.group()) || EMPLOYEE_ID_CONTEXT.matcher(Texts.lineAt(text, m.start())).find();
    }

    /** Eight digits read as yyyyMMdd with year 1990-2100, month 01-12 and day 01-31. */
    static boolean plausibleDate(String digits) {
        int year = Integer.parseInt(digits, 0, 4, 10);
        int month = Integer.parseInt(digits, 4, 6, 10);
        int day = Integer.parseInt(digits, 6, 8, 10);
        return year >= 1990 && year <= 2100 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
    }

    /** Upper case always; lower case only with a PAN keyword on the same or the previous line; mixed case never. */
    private static boolean pan(String text, Matcher m, int group) {
        String v = m.group();
        if (v.equals(v.toUpperCase(Locale.ROOT))) {
            return true;
        }
        return v.equals(v.toLowerCase(Locale.ROOT)) && PAN_CONTEXT.matcher(Texts.linesAround(text, m.start(), 1)).find();
    }

    private static boolean notPlaceholder(String text, Matcher m, int group) {
        return !isPlaceholder(m.group(group));
    }

    /** ${VAR}, {{ var }}, $VAR, %VAR%, &lt;your-password&gt;. */
    private static boolean isPlaceholder(String v) {
        return v.contains("${") || v.contains("{{") || v.startsWith("$") || v.startsWith("%") || v.startsWith("<");
    }

    /** A label rather than a value: "Password", "db.password", "pwd". {@code lower} is already lower case. */
    private static boolean isLabel(String lower) {
        return lower.matches("[a-z_.\\- ]+") && SECRET_KEYWORD.matcher(lower).find()
                && (SECRET_KEYWORD.matcher(lower).matches() || lower.matches(".*[ ._-].*"));
    }

    /**
     * An unquoted value that reads a value instead of stating one: followed by a call or index (getenv(...),
     * os.environ['X'], input()), a YAML tag (!secret x), or an accessor such as os., System., process.env, config.
     */
    static boolean isExpression(String value, String text, int after) {
        if (after < text.length() && (text.charAt(after) == '(' || text.charAt(after) == '[')) {
            return true;
        }
        if (value.contains("(") || value.contains("[") || value.startsWith("!")) {
            return true;
        }
        String lower = value.toLowerCase(Locale.ROOT);
        return ACCESSORS.stream().anyMatch(lower::startsWith);
    }

    /** Rejects placeholders, booleans, masks and labels such as "Password" or "db.password". */
    private static boolean plausibleSecret(String text, Matcher m, int group) {
        String v = m.group(group).strip();
        String lower = v.toLowerCase(Locale.ROOT);
        if (v.length() < 3 || !notPlaceholder(text, m, group) || v.contains("#{") || NOT_SECRETS.contains(lower)) {
            return false;
        }
        if (v.chars().distinct().count() == 1) { // ****, xxxx
            return false;
        }
        return !isLabel(lower);
    }

    /**
     * Quoted values are accepted anywhere. An unquoted value is accepted only when what precedes the key on its line is
     * not prose: nothing, statement words (ENV, ARG, export, set), list dashes and brackets, quotes, comment openers
     * (<!--, /*, *, //, #, --, ;), a Markdown backtick, RTF control words, markup tags, or a YAML "name:" chain (then
     * only with '='); or when a comment or code span opens later on the line and only such tokens follow it; or as a
     * connection-string parameter (after ?, & or ;). Never when the value is an expression ({@link #isExpression}),
     * and never when it is Java code such as {@code this.password = password;}: a value on a line ending in ';' counts
     * only when '=' has no space on either side and the ';' follows it directly ({@code DB_PASS=x;}), or when the
     * value ends a string literal.
     */
    private static boolean keyValueSecret(String text, Matcher m, int group) {
        if (!plausibleSecret(text, m, group)) {
            return false;
        }
        if (group != UNQUOTED_GROUP) {
            return true;
        }
        int after = m.end(group);
        if (isExpression(m.group(group), text, after)) {
            return false;
        }
        int keyStart = m.start(1);
        if (keyStart > 0 && "?&;".indexOf(text.charAt(keyStart - 1)) >= 0) {
            return true;
        }
        String before = text.substring(Texts.lineStart(text, keyStart), keyStart);
        String separator = text.substring(m.end(1), m.start(group));
        boolean tightEquals = separator.equals("=") || separator.equals("\"=") || separator.equals("'=");
        Prefix prefix = linePrefix(before);
        if (prefix == Prefix.PROSE || (prefix == Prefix.YAML && !separator.strip().endsWith("="))) {
            return false;
        }
        // A value that ends at a quote closes a string literal ("export DB_PASS=v");), so the ';' is the code's.
        boolean endsString = after < text.length() && (text.charAt(after) == '"' || text.charAt(after) == '\'');
        if (!endsString && Texts.lineAt(text, after).stripTrailing().endsWith(";")) {
            return prefix == Prefix.STATEMENT && tightEquals && after < text.length() && text.charAt(after) == ';';
        }
        return true;
    }

    /** {@link #prefixOf} of the text before a key, or of what follows the last comment opener in it. */
    static Prefix linePrefix(String before) {
        Prefix whole = prefixOf(before);
        if (whole != Prefix.PROSE) {
            return whole;
        }
        Matcher opener = INLINE_OPENER.matcher(before);
        int end = -1;
        while (opener.find()) {
            end = opener.end();
        }
        return end < 0 ? Prefix.PROSE : prefixOf(before.substring(end));
    }

    /** Splits {@code before} into {@link #PREFIX_TOKEN}s; prose if anything else is left. */
    static Prefix prefixOf(String before) {
        String b = before.strip();
        Matcher t = PREFIX_TOKEN.matcher(b);
        boolean yaml = false;
        int pos = 0;
        while (pos < b.length()) {
            t.region(pos, b.length());
            if (!t.lookingAt()) {
                return Prefix.PROSE;
            }
            yaml |= t.group(1) != null;
            pos = t.end();
            while (pos < b.length() && Character.isWhitespace(b.charAt(pos))) {
                pos++;
            }
        }
        return yaml ? Prefix.YAML : Prefix.STATEMENT;
    }

    // --- leftover credentials (output gate) ---

    /** A secret key name followed by =, : or => and a value, in any context; broader than detection on purpose. */
    private static final Pattern LEFTOVER = Pattern.compile(
            "(?i)(?<![A-Za-z0-9_.-])(" + KEY_NAME + ")[\"']?[ \\t]*(?::|=>|=(?!=))[ \\t]*"
                    + "(?:\"([^\"\\r\\n]*)\"|'([^'\\r\\n]*)'|([^\\s\"'`,;<>(){}\\[\\]]+))");
    private static final int LEFTOVER_MIN_LENGTH = 3;

    /**
     * Start positions of key=value credential values left in {@code text} that are not inside a replacement
     * ({@code replaced} tests a [start, end) span) and are not ignorable: ${...}, {{...}}, #{...}, $VAR, %VAR%,
     * &lt;...&gt;, null, true, false, none, nil, undefined, empty, one repeated character, a key name or label, and
     * unquoted code ({@link #isExpression}, or an identifier that continues a statement, such as
     * {@code for (String token : tokens)}). Positions only; never the value.
     */
    static List<Integer> leftoverCredentials(String text, BiPredicate<Integer, Integer> replaced) {
        List<Integer> out = new ArrayList<>();
        Matcher m = LEFTOVER.matcher(text);
        while (m.find()) {
            for (int g = 2; g <= UNQUOTED_GROUP; g++) {
                if (m.start(g) < 0) {
                    continue;
                }
                String value = m.group(g).strip();
                if (value.length() < LEFTOVER_MIN_LENGTH || replaced.test(m.start(g), m.end(g))) {
                    continue;
                }
                String separator = text.substring(m.end(1), m.start(g));
                if (!ignorableLeftover(m.group(1), value, g == UNQUOTED_GROUP, separator, text, m.end(g))) {
                    out.add(m.start(g));
                }
            }
        }
        return out;
    }

    private static boolean ignorableLeftover(String key, String value, boolean unquoted, String separator, String text,
                                             int after) {
        String lower = value.toLowerCase(Locale.ROOT);
        if (isPlaceholder(value) || value.contains("#{") || NOT_SECRETS.contains(lower)
                || value.chars().distinct().count() == 1) {
            return true;
        }
        String lastSegment = key.substring(Math.max(key.lastIndexOf('.'), key.lastIndexOf('_')) + 1);
        if (isLabel(lower) || value.equalsIgnoreCase(key) || value.equalsIgnoreCase(lastSegment)) {
            return true;
        }
        return unquoted && (isExpression(value, text, after) || codeReference(value, separator, text, after));
    }

    /**
     * An identifier with spaces around the separator that continues a statement (punctuation or an operator:
     * {@code ; ) , ? + & | } ] = ! < > * / % ^ -}) or is a keyword: {@code username = name;},
     * {@code fun f(pass: String)}, {@code secret = new HashMap<>()}, {@code boolean secret = type == X;}.
     */
    private static boolean codeReference(String value, String separator, String text, int after) {
        if (!CODE_IDENTIFIER.matcher(value).matches() || separator.strip().equals(separator)) {
            return false;
        }
        if (CODE_WORDS.contains(value)) {
            return true;
        }
        int i = after;
        while (i < text.length() && (text.charAt(i) == ' ' || text.charAt(i) == '\t')) {
            i++;
        }
        return i < text.length() && ";),?+&|}]=!<>*/%^-".indexOf(text.charAt(i)) >= 0;
    }

    /**
     * Whether the '@' at {@code at} ends the userinfo of a credential (scheme://user:password@,
     * jdbc:oracle:thin:user/password@, or user:password@ at a token start), so what precedes it is a password, not the
     * local part of an email address.
     */
    static boolean credentialAt(String text, int at) {
        int start = at;
        while (start > 0 && at - start < MAX_TOKEN && !tokenBreak(text.charAt(start - 1))) {
            start--;
        }
        String token = text.substring(start, at);
        if (token.indexOf(':') < 0 && token.indexOf('/') < 0) {
            return false;
        }
        if (URL_USERINFO_END.matcher(token).find() || JDBC_THIN_END.matcher(token).find()) {
            return true;
        }
        Matcher bare = BARE_USERINFO_END.matcher(token);
        return bare.find() && !NO_PASSWORD_SCHEMES.contains(bare.group(1).toLowerCase(Locale.ROOT));
    }

    private static boolean tokenBreak(char c) {
        return Character.isWhitespace(c) || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>';
    }
}
