package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MlDsaTest {

    private static final byte[] MESSAGE = "Mesaj de test".getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @EnumSource(Params.class)
    void semnaturaCorectaEsteAcceptata(Params p) {
        MlDsa mlDsa = new MlDsa(p);
        for (int i = 0; i < 20; i++) {
            MlDsa.KeyPair keys = mlDsa.generateKeyPair();
            byte[] signature = mlDsa.sign(keys.secretKey(), MESSAGE);
            assertEquals(p.publicKeyBytes(), keys.publicKey().length);
            assertEquals(p.secretKeyBytes(), keys.secretKey().length);
            assertEquals(p.signatureBytes(), signature.length);
            assertTrue(mlDsa.verify(keys.publicKey(), MESSAGE, signature));
        }
    }

    @ParameterizedTest
    @EnumSource(Params.class)
    void oriceModificareEsteRespinsa(Params p) {
        MlDsa mlDsa = new MlDsa(p);
        MlDsa.KeyPair keys = mlDsa.generateKeyPair();
        byte[] signature = mlDsa.sign(keys.secretKey(), MESSAGE);

        byte[] changedMessage = MESSAGE.clone();
        changedMessage[0] ^= 1;
        assertFalse(mlDsa.verify(keys.publicKey(), changedMessage, signature));
        assertFalse(mlDsa.verify(mlDsa.generateKeyPair().publicKey(), MESSAGE, signature));
        assertFalse(mlDsa.verify(keys.publicKey(), MESSAGE, new byte[0]));
        assertFalse(mlDsa.verify(keys.publicKey(), MESSAGE, Arrays.copyOf(signature, signature.length + 1)));

        Random rnd = new Random(204);
        for (int i = 0; i < 200; i++) {  // un singur bit schimbat, oriunde în semnătură
            byte[] changed = signature.clone();
            changed[rnd.nextInt(changed.length)] ^= (byte) (1 << rnd.nextInt(8));
            assertFalse(mlDsa.verify(keys.publicKey(), MESSAGE, changed));
        }
    }

    @Test
    void contextulTrebuieSaCoincida() {
        MlDsa mlDsa = new MlDsa(Params.ML_DSA_65);
        MlDsa.KeyPair keys = mlDsa.generateKeyPair();
        byte[] context = {1, 2, 3};
        byte[] signature = mlDsa.sign(keys.secretKey(), MESSAGE, context);
        assertTrue(mlDsa.verify(keys.publicKey(), MESSAGE, signature, context));
        assertFalse(mlDsa.verify(keys.publicKey(), MESSAGE, signature));
        assertThrows(IllegalArgumentException.class,
                () -> mlDsa.sign(keys.secretKey(), MESSAGE, new byte[256]));
    }

    @Test
    void semnareaEsteAleatorizataDarPoateFiSiDeterminista() {
        MlDsa mlDsa = new MlDsa(Params.ML_DSA_65);
        byte[] sk = mlDsa.generateKeyPair().secretKey();
        assertFalse(Arrays.equals(mlDsa.sign(sk, MESSAGE), mlDsa.sign(sk, MESSAGE)));
        assertArrayEquals(mlDsa.signInternal(sk, MESSAGE, new byte[32]),
                mlDsa.signInternal(sk, MESSAGE, new byte[32]));
    }

    @Test
    void cheileCuLungimeGresitaSuntRefuzate() {
        MlDsa mlDsa = new MlDsa(Params.ML_DSA_65);
        assertThrows(IllegalArgumentException.class, () -> mlDsa.sign(new byte[10], MESSAGE));
        assertThrows(IllegalArgumentException.class, () -> mlDsa.verify(new byte[10], MESSAGE, new byte[3309]));
    }
}
