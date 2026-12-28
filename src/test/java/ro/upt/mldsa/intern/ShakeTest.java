package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ShakeTest {

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    /** Valori cunoscute pentru mesajul vid, confirmate și cu OpenSSL. */
    @Test
    void valoriCunoscutePentruMesajulVid() {
        assertEquals("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
                HexFormat.of().formatHex(Shake.shake128().squeeze(32)));
        assertEquals("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                HexFormat.of().formatHex(Shake.hash256(32)));
    }

    @Test
    void intrarileSeConcateneaza() {
        assertArrayEquals(Shake.hash256(64, ascii("abc")), Shake.hash256(64, ascii("a"), ascii("bc")));
    }

    /** Ieșirea cerută pe bucăți este aceeași cu cea cerută dintr-o dată. */
    @Test
    void squeezeContinuaDeUndeARamas() {
        byte[] complet = Shake.shake128(ascii("abc")).squeeze(500);
        Shake xof = Shake.shake128(ascii("abc"));
        int pozitie = 0;
        for (int lungime : new int[]{1, 3, 164, 200, 132}) {
            assertArrayEquals(Arrays.copyOfRange(complet, pozitie, pozitie + lungime), xof.squeeze(lungime));
            pozitie += lungime;
        }
        assertEquals(500, pozitie);
    }
}
