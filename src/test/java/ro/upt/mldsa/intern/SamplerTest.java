package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Random;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ro.upt.mldsa.intern.Params.N;

class SamplerTest {

    private static byte[] seed(int length, long value) {
        byte[] b = new byte[length];
        new Random(value).nextBytes(b);
        return b;
    }

    @ParameterizedTest
    @EnumSource(Params.class)
    void expandAEsteDeterministSiAreDimensiunileCorecte(Params p) {
        Poly[][] a = Sampler.expandA(p, seed(32, 1));
        assertEquals(p.k, a.length);
        assertEquals(p.l, a[0].length);
        assertArrayEquals(a, Sampler.expandA(p, seed(32, 1)));
        assertNotEquals(a[0][0], Sampler.expandA(p, seed(32, 2))[0][0]);
        assertNotEquals(a[0][1], a[1][0]);
    }

    /** Apar toate valorile din [-eta, eta] și niciuna în afară. */
    @ParameterizedTest
    @EnumSource(Params.class)
    void expandSAcoperaExactIntervalul(Params p) {
        Sampler.Secrets s = Sampler.expandS(p, seed(64, 1));
        assertEquals(p.l, s.s1().length);
        assertEquals(p.k, s.s2().length);
        TreeSet<Integer> valori = new TreeSet<>();
        for (Poly[] vector : new Poly[][]{s.s1(), s.s2()}) {
            for (Poly poly : vector) {
                for (int c : poly.toArray()) {
                    valori.add(ModQ.centered(c));
                }
            }
        }
        assertEquals(-p.eta, valori.first());
        assertEquals(p.eta, valori.last());
        assertEquals(2 * p.eta + 1, valori.size());
    }

    @ParameterizedTest
    @EnumSource(Params.class)
    void expandMaskRamaneInIntervalSiDepindeDeContor(Params p) {
        byte[] rho = seed(64, 1);
        Poly[] y = Sampler.expandMask(p, rho, 0);
        assertEquals(p.l, y.length);
        int max = 0;
        for (Poly poly : y) {
            for (int c : poly.toArray()) {
                int v = ModQ.centered(c);
                assertTrue(v > -p.gamma1 && v <= p.gamma1);
                max = Math.max(max, Math.abs(v));
            }
        }
        assertTrue(max > p.gamma1 / 2);  // folosește tot intervalul, nu doar valori mici
        assertNotEquals(y[0], Sampler.expandMask(p, rho, p.l)[0]);
        assertEquals(y[1], Sampler.expandMask(p, rho, 1)[0]);
    }

    @ParameterizedTest
    @EnumSource(Params.class)
    void sampleInBallAreExactTauCoeficientiNenuli(Params p) {
        boolean plus = false;
        boolean minus = false;
        for (int i = 0; i < 200; i++) {
            Poly c = Sampler.sampleInBall(p, seed(p.lambda / 4, i));
            int nenule = 0;
            for (int j = 0; j < N; j++) {
                int v = ModQ.centered(c.get(j));
                assertTrue(v >= -1 && v <= 1);
                nenule += Math.abs(v);
                plus |= v == 1;
                minus |= v == -1;
            }
            assertEquals(p.tau, nenule);
        }
        assertTrue(plus && minus);
    }

    @Test
    void respingeSeedCuLungimeGresita() {
        Params p = Params.ML_DSA_65;
        assertThrows(IllegalArgumentException.class, () -> Sampler.expandA(p, new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> Sampler.expandS(p, new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> Sampler.expandMask(p, new byte[32], 0));
        assertThrows(IllegalArgumentException.class, () -> Sampler.sampleInBall(p, new byte[32]));
    }
}
