package ro.upt.mldsa;

import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DilithiumSignerTest {

    private static final byte[] MESSAGE = "Mesaj de test".getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @EnumSource(SecurityLevel.class)
    void semnaturaCorectaEsteAcceptata(SecurityLevel level) throws Exception {
        DilithiumSigner signer = new DilithiumSigner(level);
        KeyPair keys = signer.generateKeyPair();
        for (byte[] message : new byte[][]{MESSAGE, new byte[0], new byte[1_000_000]}) {
            assertTrue(signer.verify(message, signer.sign(message, keys.getPrivate()), keys.getPublic()));
        }
    }

    @ParameterizedTest
    @EnumSource(SecurityLevel.class)
    void oriceModificareEsteRespinsa(SecurityLevel level) throws Exception {
        DilithiumSigner signer = new DilithiumSigner(level);
        KeyPair keys = signer.generateKeyPair();
        byte[] signature = signer.sign(MESSAGE, keys.getPrivate());

        byte[] changedMessage = MESSAGE.clone();
        changedMessage[0] ^= 1;
        assertFalse(signer.verify(changedMessage, signature, keys.getPublic()));

        // un bit schimbat la început (c~), la mijloc (z) și la sfârșit (h)
        for (int position : new int[]{0, signature.length / 2, signature.length - 1}) {
            byte[] changed = signature.clone();
            changed[position] ^= 1;
            assertFalse(signer.verify(MESSAGE, changed, keys.getPublic()));
        }

        assertFalse(signer.verify(MESSAGE, signature, signer.generateKeyPair().getPublic()));
        assertFalse(signer.verify(MESSAGE, new byte[0], keys.getPublic()));
        assertFalse(signer.verify(MESSAGE, Arrays.copyOf(signature, signature.length - 1), keys.getPublic()));
        assertFalse(signer.verify(MESSAGE, Arrays.copyOf(signature, signature.length + 1), keys.getPublic()));
    }

    /** Dimensiunile din FIPS 204, tabelul 2. */
    @ParameterizedTest
    @CsvSource({
            "ML_DSA_44, 1312, 2560, 2420",
            "ML_DSA_65, 1952, 4032, 3309",
            "ML_DSA_87, 2592, 4896, 4627"
    })
    void dimensiunileCorespundStandardului(SecurityLevel level, int pk, int sk, int sig) throws Exception {
        DilithiumSigner signer = new DilithiumSigner(level);
        KeyPair keys = signer.generateKeyPair();
        assertEquals(pk, ((MLDSAPublicKey) keys.getPublic()).getPublicData().length);
        assertEquals(sk, ((MLDSAPrivateKey) keys.getPrivate()).getPrivateData().length);
        assertEquals(sig, signer.sign(MESSAGE, keys.getPrivate()).length);
    }

    /** Semnarea folosește octeți aleatori, deci două semnături diferă, dar ambele sunt valide. */
    @Test
    void semnareaEsteAleatorizata() throws Exception {
        DilithiumSigner signer = new DilithiumSigner(SecurityLevel.ML_DSA_65);
        KeyPair keys = signer.generateKeyPair();
        byte[] first = signer.sign(MESSAGE, keys.getPrivate());
        byte[] second = signer.sign(MESSAGE, keys.getPrivate());
        assertFalse(Arrays.equals(first, second));
        assertTrue(signer.verify(MESSAGE, first, keys.getPublic()));
        assertTrue(signer.verify(MESSAGE, second, keys.getPublic()));
    }

    @Test
    void cheiaDeLaAltNivelEsteRefuzata() throws Exception {
        KeyPair keys44 = new DilithiumSigner(SecurityLevel.ML_DSA_44).generateKeyPair();
        DilithiumSigner signer65 = new DilithiumSigner(SecurityLevel.ML_DSA_65);
        assertThrows(InvalidKeyException.class, () -> signer65.sign(MESSAGE, keys44.getPrivate()));
    }
}
