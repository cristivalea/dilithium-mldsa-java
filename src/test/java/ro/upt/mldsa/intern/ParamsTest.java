package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ParamsTest {

    @Test
    void qEstePrimSiPermiteNtt() {
        assertEquals((1 << 23) - (1 << 13) + 1, Params.Q);
        assertTrue(BigInteger.valueOf(Params.Q).isProbablePrime(100));
        assertEquals(1, Params.Q % (2 * Params.N));
    }

    /** Valorile beta, gamma2 și dimensiunile (octeți) din tabelele 1 și 2, FIPS 204. */
    @ParameterizedTest
    @CsvSource({
            "ML_DSA_44,  78,  95232, 1312, 2560, 2420",
            "ML_DSA_65, 196, 261888, 1952, 4032, 3309",
            "ML_DSA_87, 120, 261888, 2592, 4896, 4627"
    })
    void valorileCorespundStandardului(Params p, int beta, int gamma2, int pk, int sk, int sig) {
        assertEquals(beta, p.beta);
        assertEquals(gamma2, p.gamma2);
        assertEquals(pk, p.publicKeyBytes());
        assertEquals(sk, p.secretKeyBytes());
        assertEquals(sig, p.signatureBytes());
    }

    @ParameterizedTest
    @EnumSource(Params.class)
    void cutiileImpartExactQMinus1(Params p) {
        assertEquals(0, (Params.Q - 1) % (2 * p.gamma2));
    }
}
