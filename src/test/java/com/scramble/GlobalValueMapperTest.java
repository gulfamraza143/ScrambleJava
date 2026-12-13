package com.scramble;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Consistency, uniqueness and type preservation of replacements. */
class GlobalValueMapperTest {

    static final byte[] KEY = "unit-test-key-0123456789abcdef!!".getBytes(StandardCharsets.UTF_8);

    private static GlobalValueMapper mapperWith(EntityType type, String... values) {
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        for (String v : values) {
            m.register(type, v);
        }
        m.allocate();
        return m;
    }

    private static String scramble(EntityType type, String value) {
        return mapperWith(type, value).replacementFor(type, value);
    }

    // --- consistency ---

    @Test
    void sameValueAlwaysGetsTheSameReplacement() {
        GlobalValueMapper m = mapperWith(EntityType.EMAIL, "john@gmail.com", "john@gmail.com");
        String first = m.replacementFor(EntityType.EMAIL, "john@gmail.com");
        for (int i = 0; i < 100; i++) {
            assertEquals(first, m.replacementFor(EntityType.EMAIL, "john@gmail.com"));
        }
    }

    @Test
    void sameKeyGivesSameReplacementInASeparateJob() {
        assertEquals(scramble(EntityType.PAN, "ABCDE1234F"), scramble(EntityType.PAN, "ABCDE1234F"));
    }

    @Test
    void differentKeyGivesDifferentReplacement() {
        GlobalValueMapper other = new GlobalValueMapper("another-key-0123456789abcdef!!!!".getBytes(StandardCharsets.UTF_8));
        other.register(EntityType.PAN, "ABCDE1234F");
        other.allocate();
        assertNotEquals(scramble(EntityType.PAN, "ABCDE1234F"), other.replacementFor(EntityType.PAN, "ABCDE1234F"));
    }

    @Test
    void caseVariantsShareOneReplacementAndKeepTheirCase() {
        GlobalValueMapper m = mapperWith(EntityType.BRAND, "ICICI", "Icici", "icici");
        String upper = m.replacementFor(EntityType.BRAND, "ICICI");
        assertTrue(upper.matches("[A-Z]{5}"), upper);
        assertEquals(upper.charAt(0) + upper.substring(1).toLowerCase(), m.replacementFor(EntityType.BRAND, "Icici"));
        assertEquals(upper.toLowerCase(), m.replacementFor(EntityType.BRAND, "icici"));
    }

    @Test
    void numbersWithAndWithoutSeparatorsShareOneReplacement() {
        GlobalValueMapper m = mapperWith(EntityType.CARD, "4111 1111 1111 1111", "4111111111111111");
        String spaced = m.replacementFor(EntityType.CARD, "4111 1111 1111 1111");
        assertEquals(spaced.replace(" ", ""), m.replacementFor(EntityType.CARD, "4111111111111111"));
    }

    @Test
    void allocationDoesNotDependOnRegistrationOrder() {
        List<String> values = new ArrayList<>();
        for (int i = 0; i < 2000; i++) {
            values.add(String.valueOf(100_000_000_000L + i * 7919L));
        }
        GlobalValueMapper a = mapperWith(EntityType.ACCOUNT, values.toArray(String[]::new));
        Collections.shuffle(values, new Random(42));
        GlobalValueMapper b = mapperWith(EntityType.ACCOUNT, values.toArray(String[]::new));
        for (String v : values) {
            assertEquals(a.replacementFor(EntityType.ACCOUNT, v), b.replacementFor(EntityType.ACCOUNT, v));
        }
    }

    // --- uniqueness ---

    @Test
    void manyDistinctValuesNeverShareAReplacement() {
        String[] accounts = new String[20_000];
        String[] ips = new String[20_000];
        for (int i = 0; i < 20_000; i++) {
            accounts[i] = String.valueOf(500_000_000_000L + i);
            ips[i] = "10." + (i / 65536) + "." + (i / 256 % 256) + "." + (i % 256);
        }
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        for (int i = 0; i < 20_000; i++) {
            m.register(EntityType.ACCOUNT, accounts[i]);
            m.register(EntityType.IP_ADDRESS, ips[i]);
        }
        m.allocate();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 20_000; i++) {
            assertTrue(seen.add(m.replacementFor(EntityType.ACCOUNT, accounts[i])));
            assertTrue(seen.add(m.replacementFor(EntityType.IP_ADDRESS, ips[i])));
        }
    }

    @Test
    void noReplacementEqualsAnyOriginalEvenUnderHeavyCollisionPressure() {
        // 300 of the 676 two-letter codes are originals and 300 more get issued, so late candidates mostly collide.
        List<String> originals = new ArrayList<>();
        for (char a = 'A'; a <= 'Z'; a++) {
            for (char b = 'A'; b <= 'Z'; b++) {
                originals.add("" + a + b);
            }
        }
        Collections.shuffle(originals, new Random(7));
        originals = originals.subList(0, 300);
        GlobalValueMapper m = mapperWith(EntityType.PROJECT_CODE, originals.toArray(String[]::new));
        Set<String> originalSet = new HashSet<>(originals);
        Set<String> issued = new HashSet<>();
        for (String o : originals) {
            String r = m.replacementFor(EntityType.PROJECT_CODE, o);
            assertFalse(originalSet.contains(r), "replacement equals an original");
            assertTrue(issued.add(r), "duplicate replacement");
        }
    }

    @Test
    void exhaustedValueSpaceFailsLoudlyWithoutRevealingTheValue() {
        List<String> all = new ArrayList<>();
        for (char a = 'A'; a <= 'Z'; a++) {
            for (char b = 'A'; b <= 'Z'; b++) {
                all.add("" + a + b);
            }
        }
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        all.forEach(v -> m.register(EntityType.PROJECT_CODE, v));
        IllegalStateException e = assertThrows(IllegalStateException.class, m::allocate);
        assertTrue(e.getMessage().contains("PROJECT_CODE"));
        all.forEach(v -> assertFalse(e.getMessage().contains(" " + v + " ")));
    }

    @Test
    void registeringAfterAllocationIsRejected() {
        GlobalValueMapper m = mapperWith(EntityType.PAN, "ABCDE1234F");
        assertThrows(IllegalStateException.class, () -> m.register(EntityType.PAN, "PQRSX9876K"));
        assertThrows(IllegalStateException.class, () -> m.replacementFor(EntityType.PAN, "PQRSX9876K"));
    }

    // --- reverse mapping ---

    @Test
    void reverseMappingRestoresTheExactOriginal() {
        Map<EntityType, String> samples = new HashMap<>(Map.of(
                EntityType.BRAND, "IciciBank",
                EntityType.EMAIL, "John.Doe@Gmail.com",
                EntityType.CARD, "4111-1111-1111-1111",
                EntityType.AADHAAR, "2345 6789 0124",
                EntityType.PAN, "ABCDE1234F",
                EntityType.IP_ADDRESS, "10.20.30.40",
                EntityType.SECRET, "S3cr3t!Pass",
                EntityType.COST_CENTRE, "CC10245"));
        GlobalValueMapper m = new GlobalValueMapper(KEY);
        samples.forEach(m::register);
        m.allocate();
        samples.forEach((type, original) -> {
            String replacement = m.replacementFor(type, original);
            String restored = m.restore(type, replacement);
            if (type == EntityType.EMAIL) { // DNS is case-insensitive, so domains are restored in lower case
                assertEquals("John.Doe@gmail.com", restored);
            } else {
                assertEquals(original, restored, type.name());
            }
        });
        assertNull(m.restore(EntityType.PAN, "ZZZZZ0000Z"));
    }

    // --- type and format preservation ---

    @Test
    void emailKeepsLocalPartShapeAndUsesReservedTld() {
        assertTrue(scramble(EntityType.EMAIL, "john@gmail.com").matches("[a-z]{4}@[a-z]{5}\\.invalid"));
        String complex = scramble(EntityType.EMAIL, "First.Last+tag@mail.hdfcbank.co.in");
        assertTrue(complex.matches("[A-Z][a-z]{4}\\.[A-Z][a-z]{3}\\+[a-z]{3}@[a-z]{4}\\.[a-z]{8}\\.[a-z]{2}\\.invalid"), complex);
    }

    @Test
    void panKeepsFormatWithUnissuedHolderType() {
        String pan = scramble(EntityType.PAN, "ABCDE1234F");
        assertTrue(pan.matches("[A-Z]{3}Z[A-Z][0-9]{4}[A-Z]"), pan);
    }

    @Test
    void accountKeepsLengthAndLeadingDigitRule() {
        String account = scramble(EntityType.ACCOUNT, "123456789012");
        assertTrue(account.matches("[1-9][0-9]{11}"), account);
        assertTrue(scramble(EntityType.ACCOUNT, "0012-3456-7890").matches("[0-9]{4}-[0-9]{4}-[0-9]{4}"));
    }

    @Test
    void ipv4IsValidAndInReservedRange() {
        for (int i = 1; i <= 500; i++) {
            String ip = scramble(EntityType.IP_ADDRESS, "10.20." + (i / 256) + "." + (i % 256));
            String[] o = ip.split("\\.");
            assertEquals(4, o.length, ip);
            assertEquals("198", o[0]);
            assertTrue(o[1].equals("18") || o[1].equals("19"), ip);
            assertTrue(Integer.parseInt(o[2]) <= 255 && Integer.parseInt(o[3]) >= 1 && Integer.parseInt(o[3]) <= 254, ip);
        }
        assertTrue(scramble(EntityType.IP_ADDRESS, "fe80::1ff:fe23:4567:890a").startsWith("2001:db8:"));
    }

    @Test
    void cardKeepsNetworkDigitAndLayoutAndFailsLuhn() {
        for (int i = 0; i < 1000; i++) {
            String original = "4111 1111 1111 " + String.format("%04d", i);
            String card = scramble(EntityType.CARD, original);
            assertTrue(card.matches("4[0-9]{3} [0-9]{4} [0-9]{4} [0-9]{4}"), card);
            assertFalse(Checksums.luhnValid(Texts.digitsOf(card)), card);
        }
    }

    @Test
    void aadhaarKeepsLayoutAndFailsVerhoeff() {
        for (int i = 0; i < 1000; i++) {
            String payload = String.valueOf(23456789000L + i);
            String digits = payload + Checksums.verhoeffCheckDigit(payload);
            String original = digits.substring(0, 4) + " " + digits.substring(4, 8) + " " + digits.substring(8);
            String aadhaar = scramble(EntityType.AADHAAR, original);
            assertTrue(aadhaar.matches("[2-9][0-9]{3} [0-9]{4} [0-9]{4}"), aadhaar);
            assertFalse(Checksums.verhoeffValid(Texts.digitsOf(aadhaar)), aadhaar);
        }
    }

    @Test
    void costCentreKeepsPrefix() {
        assertTrue(scramble(EntityType.COST_CENTRE, "CC10245").matches("CC[0-9]{5}"));
        assertTrue(scramble(EntityType.COST_CENTRE, "FIN-4402").matches("FIN-[0-9]{4}"));
    }

    @Test
    void phoneKeepsCountryCodeAndLayout() {
        assertTrue(scramble(EntityType.PHONE, "+91 98765 43210").matches("\\+91 [6-9][0-9]{4} [0-9]{5}"));
    }

    @Test
    void brandAndHostKeepShape() {
        assertTrue(scramble(EntityType.BRAND, "ICICIBank").matches("[A-Z]{6}[a-z]{3}"));
        assertTrue(scramble(EntityType.PROJECT_CODE, "FXTP").matches("[A-Z]{4}"));
        assertTrue(scramble(EntityType.BANK_DOMAIN, "netbanking.icicibank.com").matches("[a-z]{10}\\.[a-z]{9}\\.invalid"));
    }

    @Test
    void relatedHostsKeepTheirSharedLabels() {
        GlobalValueMapper m = mapperWith(EntityType.BANK_DOMAIN, "www.icicibank.com", "api.icicibank.com");
        String www = m.replacementFor(EntityType.BANK_DOMAIN, "www.icicibank.com");
        String api = m.replacementFor(EntityType.BANK_DOMAIN, "api.icicibank.com");
        assertEquals(www.substring(www.indexOf('.')), api.substring(api.indexOf('.')));
    }

    @Test
    void secretKeepsLengthQuotesAndEscapes() {
        String original = "ab\\\"cd\\n12\\u0041xyz";
        String secret = scramble(EntityType.SECRET, original);
        assertEquals(original.length(), secret.length());
        assertNotEquals(original, secret);
        assertEquals("\\\"", secret.substring(2, 4));
        assertEquals("\\n", secret.substring(6, 8));
        assertEquals("\\u0041", secret.substring(10, 16));
    }

    @Test
    void symbolOnlySecretStillChanges() {
        String secret = scramble(EntityType.SECRET, "!@#$%^");
        assertTrue(secret.matches("[A-Za-z0-9]{6}"), secret);
    }
}
