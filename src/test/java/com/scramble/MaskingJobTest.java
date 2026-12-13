package com.scramble;

import com.google.gson.JsonParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/** Whole-job behaviour: cross-file consistency, nothing sensitive left, syntax preserved, keys made useless. */
class MaskingJobTest {

    private static final byte[] KEY = GlobalValueMapperTest.KEY;
    private static final ScrambleConfig CONFIG = DetectionEngineTest.CONFIG;

    private static KeyPair rsa;
    private static String pemBody;

    @BeforeAll
    static void generateKey() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        rsa = g.generateKeyPair();
        pemBody = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(rsa.getPrivate().getEncoded());
    }

    /** The same customer data in six formats, as it might be scattered across an application. */
    private static Map<String, String> repository() {
        StringBuilder javaKey = new StringBuilder("        \"-----BEGIN PRIVATE KEY-----\\n\" +\n");
        for (String line : pemBody.split("\n")) {
            javaKey.append("        \"").append(line).append("\\n\" +\n");
        }
        javaKey.append("        \"-----END PRIVATE KEY-----\";\n");

        Map<String, String> files = new LinkedHashMap<>();
        files.put("src/com/icici/fxtp/IciciCustomer.java", """
                package com.icici.fxtp;

                public class IciciCustomer {
                    static final String EMAIL = "john@gmail.com";
                    static final String PAN = "ABCPE1234F";
                    static final String ACCOUNT_NUMBER = "123456789012";
                    static final String HOST_IP = "10.20.30.40";
                    static final String COST_CENTRE = "CC10245";
                    static final String PASSWORD = "Sup3r$ecret";
                    static final String BASE_URL = "https://netbanking.icicibank.com/api";
                    private static final long serialVersionUID = 1234567890L;
                    static final String SIGNING_KEY =
                """ + javaKey + """
                    String describe() { return "FXTP owner: " + EMAIL; }
                }
                """);
        files.put("db/schema.sql", """
                CREATE TABLE customer (id INT, email VARCHAR(100), pan CHAR(10), account_no VARCHAR(18), ip VARCHAR(15));
                INSERT INTO customer VALUES (1, 'john@gmail.com', 'ABCPE1234F', '123456789012', '10.20.30.40');
                INSERT INTO customer VALUES (2, 'asha.k@yahoo.co.in', 'PQRPX9876K', '987654321098', '10.20.30.41');
                CREATE USER app IDENTIFIED BY "DbPass#2024";
                """);
        files.put("config/customer.json", """
                {"customer": {"email": "john@gmail.com", "pan": "ABCPE1234F", "accountNumber": "123456789012"},
                 "server": {"ip": "10.20.30.40", "url": "https://netbanking.icicibank.com/api"},
                 "api_key": "k-9f8e7d6c5b4a", "costCentre": "CC10245", "version": "2.17.1.0"}
                """);
        files.put("data/customers.csv", """
                email,pan,account,ip
                john@gmail.com,ABCPE1234F,123456789012,10.20.30.40
                """);
        files.put("config/beans.xml", """
                <?xml version="1.0" encoding="UTF-8"?>
                <beans>
                  <bean id="ds" class="com.icici.DataSource">
                    <property name="url" value="jdbc:oracle:thin:scott/tiger@10.20.30.40:1521/ORCL"/>
                    <property name="password" value="XmlPass#1"/>
                  </bean>
                  <contact>john@gmail.com</contact>
                </beans>
                """);
        files.put("config/application.properties", """
                icici.api.base-url=https://netbanking.icicibank.com/api
                spring.datasource.url=jdbc:mysql://app_user:Pr0pPass@10.20.30.40:3306/pay
                spring.datasource.password=Pr0pPass
                support.email=john@gmail.com
                fxtp.cost-centre=CC10245
                server.port=15210
                """);
        return files;
    }

    private static final List<String> SENSITIVE = List.of(
            "john@gmail.com", "asha.k@yahoo.co.in", "ABCPE1234F", "PQRPX9876K", "123456789012", "987654321098",
            "10.20.30.40", "10.20.30.41", "CC10245", "icici", "fxtp", "Sup3r$ecret", "DbPass#2024", "k-9f8e7d6c5b4a",
            "scott", "tiger", "XmlPass#1", "Pr0pPass", "app_user");

    @Test
    void sameValueGetsTheSameReplacementInEveryFileAndFormat() {
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        Map<String, String> in = repository();
        Map<String, String> out = job.mask(in);

        Map<String, EntityType> shared = Map.of(
                "john@gmail.com", EntityType.EMAIL, "ABCPE1234F", EntityType.PAN, "123456789012", EntityType.ACCOUNT,
                "10.20.30.40", EntityType.IP_ADDRESS, "CC10245", EntityType.COST_CENTRE);
        List<String> outputs = new ArrayList<>(out.values());
        List<String> inputs = new ArrayList<>(in.values());
        shared.forEach((original, type) -> {
            String replacement = job.mapper().replacementFor(type, original);
            int files = 0;
            for (int i = 0; i < inputs.size(); i++) {
                if (inputs.get(i).contains(original)) {
                    files++;
                    assertEquals(count(inputs.get(i), original), count(outputs.get(i), replacement),
                            type + " replacement count differs in file " + i);
                }
            }
            assertTrue(files >= 3, original + " should appear in several files");
        });
        // The password in the MySQL URL and in spring.datasource.password is one value, so one replacement.
        String props = outputs.get(5);
        Matcher url = Pattern.compile("jdbc:mysql://[^:]+:([^@]+)@").matcher(props);
        assertTrue(url.find(), props);
        assertTrue(props.contains("spring.datasource.password=" + url.group(1) + "\n"), props);
    }

    @Test
    void noSensitiveValueOrPlaceholderSurvives() {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(repository());
        for (Map.Entry<String, String> f : out.entrySet()) {
            String content = f.getValue().toLowerCase(Locale.ROOT);
            String path = f.getKey().toLowerCase(Locale.ROOT);
            for (String s : SENSITIVE) {
                assertFalse(content.contains(s.toLowerCase(Locale.ROOT)), s + " survived in " + f.getKey());
                assertFalse(path.contains(s.toLowerCase(Locale.ROOT)), s + " survived in path " + f.getKey());
            }
            for (String line : pemBody.split("\n")) {
                assertFalse(f.getValue().contains(line), "private key material survived");
            }
            assertFalse(content.contains("redacted"));
        }
    }

    @Test
    void valuesThatAreNotSensitiveAreLeftAlone() {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(repository());
        String all = String.join("\n", out.values());
        for (String keep : List.of("serialVersionUID = 1234567890L", "server.port=15210", "\"version\": \"2.17.1.0\"",
                "<?xml version=\"1.0\"", "spring.datasource.password=", "VARCHAR(100)", "/api")) {
            assertTrue(all.contains(keep), keep);
        }
    }

    @Test
    void jobOutputDoesNotDependOnFileOrder() {
        Map<String, String> files = repository();
        Map<String, String> reversed = new LinkedHashMap<>();
        new ArrayList<>(files.keySet()).reversed().forEach(k -> reversed.put(k, files.get(k)));
        Map<String, String> a = new MaskingJob(CONFIG, KEY).mask(files);
        Map<String, String> b = new MaskingJob(CONFIG, KEY).mask(reversed);
        assertEquals(a, b);
    }

    @Test
    void javaStillCompilesWithTheRenamedClassFile(@TempDir Path dir) throws Exception {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(repository());
        String path = out.keySet().stream().filter(p -> p.endsWith(".java")).findFirst().orElseThrow();
        Path source = dir.resolve(path);
        Files.createDirectories(source.getParent());
        Files.writeString(source, out.get(path));
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        ByteArrayOutputStream errors = new ByteArrayOutputStream();
        int status = javac.run(null, null, errors, "-d", dir.resolve("classes").toString(), source.toString());
        assertEquals(0, status, errors.toString());
    }

    @Test
    void jsonXmlAndSqlStayValid() throws Exception {
        Map<String, String> in = repository();
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(in);
        List<String> outputs = new ArrayList<>(out.values());

        JsonParser.parseString(outputs.get(2)); // throws on malformed JSON
        DocumentBuilderFactory.newInstance().newDocumentBuilder()
                .parse(new ByteArrayInputStream(outputs.get(4).getBytes(StandardCharsets.UTF_8)));

        // SQL: only the contents of string literals may change; keywords, identifiers and punctuation must not.
        String inSql = new ArrayList<>(in.values()).get(1);
        assertEquals(blankLiterals(inSql), blankLiterals(outputs.get(1)));
        assertNotEquals(inSql, outputs.get(1));
    }

    private static String blankLiterals(String sql) {
        return sql.replaceAll("'[^']*'", "''").replaceAll("\"[^\"]*\"", "\"\"");
    }

    @Test
    void privateKeyBecomesUnusableButKeepsItsLayout() throws Exception {
        Map<String, String> out = new MaskingJob(CONFIG, KEY).mask(repository());
        String java = out.values().iterator().next();
        String original = repository().values().iterator().next();
        assertEquals(keyBlock(original).length(), keyBlock(java).length(), "key block keeps its length");
        assertEquals(keyBlock(original).lines().count(), keyBlock(java).lines().count(), "and its line layout");

        String masked = extractKey(java);
        String control = extractKey(original);
        assertEquals(control.length(), masked.length());
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PrivateKey restored = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(control)));
        assertEquals(rsa.getPrivate(), restored, "control: the original key parses");

        int differing = 0;
        for (int i = 0; i < masked.length(); i++) {
            differing += masked.charAt(i) != control.charAt(i) ? 1 : 0;
        }
        assertTrue(differing > masked.length() * 0.8, "only " + differing + " of " + masked.length() + " characters changed");
        try {
            PrivateKey k = kf.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(masked)));
            assertNotEquals(rsa.getPrivate(), k);
        } catch (InvalidKeySpecException | IllegalArgumentException expected) {
            // the usual outcome: the scrambled bytes are not a valid key
        }
    }

    private static String keyBlock(String java) {
        return java.substring(java.indexOf("-----BEGIN"), java.indexOf("-----END PRIVATE KEY-----"));
    }

    private static String extractKey(String java) {
        int start = java.indexOf("-----BEGIN PRIVATE KEY-----") + "-----BEGIN PRIVATE KEY-----".length();
        int end = java.indexOf("-----END PRIVATE KEY-----");
        // Drop the Java string joins ( \n" +  newline  " ) but keep '+' characters that belong to the base64.
        return java.substring(start, end).replaceAll("\\\\n\"\\s*\\+\\s*\"", "");
    }

    @Test
    void credentialsChangeButKeepTheirLength() {
        MaskingJob job = new MaskingJob(CONFIG, KEY);
        job.mask(repository());
        for (String secret : List.of("Sup3r$ecret", "DbPass#2024", "XmlPass#1", "Pr0pPass", "tiger", "k-9f8e7d6c5b4a")) {
            String r = job.mapper().replacementFor(EntityType.SECRET, secret);
            assertEquals(secret.length(), r.length());
            assertNotEquals(secret, r);
        }
    }

    @Test
    void runMasksADirectoryTree(@TempDir Path tmp) throws Exception {
        Path in = tmp.resolve("in");
        Path out = tmp.resolve("out");
        write(in.resolve("src/com/icici/App.java"), "package com.icici;\nclass App { String ip = \"10.20.30.40\"; }\n");
        write(in.resolve("README.md"), "Contact john@gmail.com for ICICI access.\n");
        write(in.resolve(".git/config"), "password = \"gitPass123\"\n");
        Files.createDirectories(in.resolve("certs"));
        // A keystore now stops the job (see FailClosedTest), so the copied binary here is an explicitly allowed image.
        Files.write(in.resolve("certs/icici-logo.png"), new byte[]{(byte) 0x89, 'P', 'N', 'G', 0, 0, 1, 2});

        MaskingJob job = new MaskingJob(CONFIG, KEY, FixedMappings.empty(),
                new MaskingJob.Options(false, List.of("*.png"), false, true));
        MaskingJob.Summary summary = job.run(in, out);

        assertEquals(2, summary.textFiles());
        assertEquals(1, summary.binaryFiles().size());
        assertFalse(summary.binaryFiles().get(0).toLowerCase(Locale.ROOT).contains("icici"), "binary path renamed");
        assertFalse(Files.exists(out.resolve(".git")), "version-control history is not copied");
        String brand = job.mapper().replacementFor(EntityType.BRAND, "icici");
        String app = Files.readString(out.resolve("src/com/" + brand + "/App.java"));
        assertTrue(app.contains(job.mapper().replacementFor(EntityType.IP_ADDRESS, "10.20.30.40")));
        String readme = Files.readString(out.resolve("README.md"));
        assertFalse(readme.contains("john@gmail.com") || readme.contains("ICICI"), readme);
        assertTrue(summary.occurrences().get(EntityType.BRAND) >= 4);

        assertThrows(IllegalArgumentException.class, () -> new MaskingJob(CONFIG, KEY).run(in, in.resolve("nested")));
        assertThrows(IllegalArgumentException.class, () -> new MaskingJob(CONFIG, KEY).run(in, out), "non-empty output");
    }

    private static void write(Path file, String content) throws Exception {
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    private static int count(String text, String needle) {
        int n = 0;
        for (int i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + needle.length())) {
            n++;
        }
        return n;
    }
}
