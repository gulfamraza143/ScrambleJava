package com.scramble;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

/**
 * A deterministic random stream derived from HMAC-SHA256(job key, seed parts, block counter).
 * The same key and seed always give the same stream; without the key the stream cannot be predicted
 * or traced back to the seed (the original value).
 */
final class KeyedRandom {

    private final Mac mac;
    private final byte[] seed;
    private int block;
    private ByteBuffer buffer = ByteBuffer.allocate(0);

    KeyedRandom(byte[] key, String... seedParts) {
        try {
            mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
        ByteBuffer b = ByteBuffer.allocate(totalLength(seedParts));
        for (String part : seedParts) {
            byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
            b.putInt(bytes.length).put(bytes); // length-prefixed, so ("ab","c") and ("a","bc") differ
        }
        seed = b.array();
    }

    private static int totalLength(String[] parts) {
        int n = 0;
        for (String p : parts) {
            n += 4 + p.getBytes(StandardCharsets.UTF_8).length;
        }
        return n;
    }

    /** A uniformly distributed int in [0, bound). */
    int nextInt(int bound) {
        long range = 1L << 32;
        long limit = range - range % bound; // reject the tail so every value is equally likely
        while (true) {
            long v = nextUnsignedInt();
            if (v < limit) {
                return (int) (v % bound);
            }
        }
    }

    char pick(String alphabet) {
        return alphabet.charAt(nextInt(alphabet.length()));
    }

    private long nextUnsignedInt() {
        if (buffer.remaining() < 4) {
            mac.update(seed);
            mac.update(ByteBuffer.allocate(4).putInt(block++).array());
            buffer = ByteBuffer.wrap(mac.doFinal());
        }
        return Integer.toUnsignedLong(buffer.getInt());
    }
}
