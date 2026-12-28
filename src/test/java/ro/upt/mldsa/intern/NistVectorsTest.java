package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Vectorii oficiali NIST (ACVP, github.com/usnistgov/ACVP-Server), convertiți în text.
 * Fișierul conține o selecție; fiecare linie are câmpurile separate prin spațiu.
 */
class NistVectorsTest {

    @Test
    void vectoriiNist() throws IOException {
        int count = 0;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                openVectors(), StandardCharsets.US_ASCII))) {
            for (String line; (line = in.readLine()) != null; ) {
                if (line.startsWith("#")) {
                    continue;
                }
                String[] f = line.split(" ");
                MlDsa mlDsa = new MlDsa(Params.valueOf(f[1]));
                String id = f[0] + " " + f[1] + " tcId " + f[2];
                switch (f[0]) {
                    case "KEYGEN" -> {  // seed pk sk
                        MlDsa.KeyPair keys = mlDsa.keyGenInternal(hex(f[3]));
                        assertArrayEquals(hex(f[4]), keys.publicKey(), id);
                        assertArrayEquals(hex(f[5]), keys.secretKey(), id);
                    }
                    case "SIGN" ->  // sk mesaj context rnd semnătură
                        assertArrayEquals(hex(f[7]), mlDsa.signInternal(
                                hex(f[3]), format(f[4], f[5]), hex(f[6])), id);
                    case "VERIFY" ->  // pk mesaj context semnătură rezultat
                        assertEquals(Boolean.parseBoolean(f[7]), mlDsa.verifyInternal(
                                hex(f[3]), format(f[4], f[5]), hex(f[6])), id);
                    default -> throw new IOException("Linie necunoscută: " + f[0]);
                }
                count++;
            }
        }
        assertTrue(count > 0);
        System.out.println("Vectori NIST verificati: " + count);
    }

    private static InputStream openVectors() {
        InputStream in = NistVectorsTest.class.getResourceAsStream("/nist-mldsa-vectors.txt");
        assertNotNull(in, "lipsește fișierul cu vectori");
        return in;
    }

    /** Contextul „internal” înseamnă că mesajul se dă direct funcției interne. */
    private static byte[] format(String message, String context) {
        return context.equals("internal") ? hex(message) : MlDsa.withContext(hex(message), hex(context));
    }

    private static byte[] hex(String s) {
        return s.equals("-") ? new byte[0] : HexFormat.of().parseHex(s);
    }
}
