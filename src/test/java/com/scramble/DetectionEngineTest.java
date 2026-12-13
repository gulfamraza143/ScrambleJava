package com.scramble;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Detection coverage for the four categories, false positives in source code, and overlap resolution. */
class DetectionEngineTest {

    static final ScrambleConfig CONFIG = new ScrambleConfig(
            List.of("ICICI", "ICICIBank"), List.of("FXTP"),
            List.of("icicibank.com", "icici.bank.in"), List.of("corp", "internal", "intranet", "local", "lan"));

    private static DetectionEngine engine;

    @BeforeAll
    static void setUp() {
        engine = new DetectionEngine(CONFIG);
    }

    static String validAadhaar(String elevenDigits) {
        return elevenDigits + Checksums.verhoeffCheckDigit(elevenDigits);
    }

    static Stream<Arguments> positives() {
        String aadhaar = validAadhaar("23456789012");
        String spaced = aadhaar.substring(0, 4) + " " + aadhaar.substring(4, 8) + " " + aadhaar.substring(8);
        return Stream.of(
                // Category 1: brand identifiers
                Arguments.of("Welcome to ICICI Bank", EntityType.BRAND, "ICICI"),
                Arguments.of("class IciciPaymentService {", EntityType.BRAND, "Icici"),
                Arguments.of("static final String ICICI_URL = x;", EntityType.BRAND, "ICICI"),
                Arguments.of("package com.icici.payments;", EntityType.BRAND, "icici"),
                Arguments.of("iciciBankClient.send();", EntityType.BRAND, "iciciBank"),
                Arguments.of("// FXTP migration", EntityType.PROJECT_CODE, "FXTP"),
                Arguments.of("class FxtpBatchJob {}", EntityType.PROJECT_CODE, "Fxtp"),
                Arguments.of("url = \"https://netbanking.icicibank.com/login\"", EntityType.BANK_DOMAIN, "netbanking.icicibank.com"),
                Arguments.of("See www.icici.bank.in for terms", EntityType.BANK_DOMAIN, "www.icici.bank.in"),
                // Category 2: PII
                Arguments.of("customer.email = \"john@gmail.com\";", EntityType.EMAIL, "john@gmail.com"),
                Arguments.of("String pan = \"ABCPE1234F\";", EntityType.PAN, "ABCPE1234F"),
                Arguments.of("aadhaar_no = " + aadhaar, EntityType.AADHAAR, aadhaar),
                Arguments.of("id: " + spaced, EntityType.AADHAAR, spaced),
                Arguments.of("String accountNumber = \"123456789012\";", EntityType.ACCOUNT, "123456789012"),
                Arguments.of("INSERT INTO accounts (id, acct_no) VALUES (1, '50100123456789');", EntityType.ACCOUNT, "50100123456789"),
                Arguments.of("card = \"4111 1111 1111 1111\"", EntityType.CARD, "4111 1111 1111 1111"),
                Arguments.of("Contact mobile: +91 98765 43210", EntityType.PHONE, "+91 98765 43210"),
                Arguments.of("phone=9876543210", EntityType.PHONE, "9876543210"),
                // Category 3: internal references
                Arguments.of("db.host=10.20.30.40", EntityType.IP_ADDRESS, "10.20.30.40"),
                Arguments.of("url: http://172.16.5.10:8080/api", EntityType.IP_ADDRESS, "172.16.5.10"),
                Arguments.of("<version>1.0</version><host>10.1.2.3</host>", EntityType.IP_ADDRESS, "10.1.2.3"),
                Arguments.of("endpoint = \"https://payments.prod.corp.local/api\"", EntityType.INTERNAL_HOST, "payments.prod.corp.local"),
                Arguments.of("host: app01.dc1.internal", EntityType.INTERNAL_HOST, "app01.dc1.internal"),
                Arguments.of("costCentre = \"CC10245\";", EntityType.COST_CENTRE, "CC10245"),
                Arguments.of("cost_center: FIN-4402", EntityType.COST_CENTRE, "FIN-4402"),
                // Category 4: credentials and secrets
                Arguments.of("String password = \"Sup3rS3cret!\";", EntityType.SECRET, "Sup3rS3cret!"),
                Arguments.of("spring.datasource.password=Pa55word", EntityType.SECRET, "Pa55word"),
                Arguments.of("  password: myYamlPass", EntityType.SECRET, "myYamlPass"),
                Arguments.of("export DB_PASSWORD=envPass99", EntityType.SECRET, "envPass99"),
                Arguments.of("{\"api_key\": \"k-12345-abcde\"}", EntityType.SECRET, "k-12345-abcde"),
                Arguments.of("<password>xmlPass1</password>", EntityType.SECRET, "xmlPass1"),
                Arguments.of("<property name=\"jdbc.password\" value=\"beanPass1\"/>", EntityType.SECRET, "beanPass1"),
                Arguments.of("ds.setPassword(\"setterPass\");", EntityType.SECRET, "setterPass"),
                Arguments.of("headers.put(\"X-Api-Key\", \"hdrKey123\");", EntityType.SECRET, "hdrKey123"),
                Arguments.of("Server=db;User Id=sa;Password=connPass1;", EntityType.SECRET, "connPass1"),
                Arguments.of("CREATE USER app IDENTIFIED BY sqlPass1;", EntityType.SECRET, "sqlPass1"),
                Arguments.of("aws = AKIAIOSFODNN7EXAMPLE", EntityType.SECRET, "IOSFODNN7EXAMPLE"),
                Arguments.of("token ghp_abcdefghijklmnopqrstuvwxyz0123456789", EntityType.SECRET, "abcdefghijklmnopqrstuvwxyz0123456789"),
                Arguments.of("Authorization: Bearer abc.def-ghi_jkl.mno123", EntityType.SECRET, "abc.def-ghi_jkl.mno123"));
    }

    @ParameterizedTest
    @MethodSource("positives")
    void detectsEachSupportedType(String text, EntityType type, String value) {
        List<Detection> found = engine.detect(text);
        assertTrue(found.stream().anyMatch(d -> d.type() == type && d.value().equals(value)),
                "expected " + type + " '" + value + "' in: " + text + " but got " + found);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "private static final long serialVersionUID = 1234567890L;",
            "int port = 15210; int max = 65536;",
            "<version>2.17.1.0</version>",
            "String version = \"1.2.3.4\";",
            "import com.bank.core.Service;",
            "xmlns=\"http://maven.apache.org/POM/4.0.0\"",
            "String password = request.getParameter(\"password\");",
            "this.password = password;",
            "    password = pwd;",
            "password: ${DB_PASSWORD}",
            "private static final String PASSWORD_PARAM = \"password\";",
            "label.text = \"Enter your password\";",
            "String key = \"spring.datasource.password\";",
            "secret: true",
            "\"token\": null",
            "masked = \"********\"",
            "long timestamp = 1734567890123L;",
            "Thread.sleep(300000000);",
            "int[] ids = {123456789, 987654321};",
            "String hash = \"5f4dcc3b5aa765d61d8327deb882cf99\";",
            "String uuid = \"123e4567-e89b-12d3-a456-426614174000\";",
            "String x = settings.local;",
            "load(\"config/app.local\");",
            "server.address=127.0.0.1",
            "bind 0.0.0.0",
            "mask = 255.255.255.0",
            "list.stream().map(String::valueOf).toList();",
            "String mail = \"someone@example.com\";",
            "boolean b = a ? token : other;",
            "BigDecimal amount = new BigDecimal(\"100000000.50\");",
            "public class Logic { void icicle() {} }",
            "int x = 5; // CCTV system",
    })
    void ignoresCommonSourceCodeValues(String code) {
        assertEquals(List.of(), engine.detect(code), code);
    }

    @Test
    void privateKeyIsOneDetectionCoveringTheWholeBlock() {
        String text = "key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn\n/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB\n-----END RSA PRIVATE KEY-----\nend";
        List<Detection> found = engine.detect(text);
        assertEquals(1, found.size(), found.toString());
        assertEquals(EntityType.PRIVATE_KEY, found.get(0).type());
        assertTrue(found.get(0).value().startsWith("-----BEGIN RSA PRIVATE KEY-----"));
        assertTrue(found.get(0).value().endsWith("-----END RSA PRIVATE KEY-----"));
    }

    @Test
    void connectionStringSplitsIntoCredentialsAndIp() {
        List<Detection> found = engine.detect("url=jdbc:oracle:thin:scott/tiger@10.20.30.40:1521/ORCL");
        assertEquals(List.of("scott", "tiger", "10.20.30.40"), found.stream().map(Detection::value).toList());
        assertEquals(List.of(EntityType.SECRET, EntityType.SECRET, EntityType.IP_ADDRESS),
                found.stream().map(Detection::type).toList());
    }

    @Test
    void urlCredentialsAndInternalHostAreSeparate() {
        List<Detection> found = engine.detect("jdbc:mysql://app_user:S3cr3t@db01.prod.corp.local:3306/pay");
        assertEquals(List.of("app_user", "S3cr3t", "db01.prod.corp.local"), found.stream().map(Detection::value).toList());
    }

    @Test
    void emailAtBankDomainIsOneDetection() {
        List<Detection> found = engine.detect("ops.team@icicibank.com");
        assertEquals(1, found.size(), found.toString());
        assertEquals(EntityType.EMAIL, found.get(0).type());
    }

    @Test
    void brandInsideASecretIsReplacedAsPartOfTheSecret() {
        List<Detection> found = engine.detect("password=\"Icici@2024\"");
        assertEquals(1, found.size(), found.toString());
        assertEquals(EntityType.SECRET, found.get(0).type());
    }

    @Test
    void detectionsNeverOverlap() {
        String text = "jdbc:oracle:thin:scott/tiger@10.20.30.40:1521 ICICI ops@icicibank.com 4111 1111 1111 1111 "
                + "account 123456789012 password=\"ICICI-123456789012\" https://www.icicibank.com/x";
        List<Detection> found = engine.detect(text);
        for (int i = 1; i < found.size(); i++) {
            assertTrue(found.get(i - 1).end() <= found.get(i).start(), found.toString());
        }
    }
}
