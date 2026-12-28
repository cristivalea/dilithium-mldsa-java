package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static ro.upt.mldsa.intern.Params.N;

class NttTest {

    private static Poly nttMultiply(Poly a, Poly b) {
        return Ntt.inverse(Ntt.multiply(Ntt.forward(a), Ntt.forward(b)));
    }

    /** Primele valori din tabelul zetas, FIPS 204, anexa B. */
    @Test
    void zetasCorespundStandardului() {
        int[] asteptat = {4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734};
        for (int i = 0; i < asteptat.length; i++) {
            assertEquals(asteptat[i], Ntt.zeta(i + 1));
        }
    }

    @Test
    void inversaAnuleazaTransformarea() {
        Random rnd = new Random(204);
        for (int i = 0; i < 1_000; i++) {
            Poly a = PolyTestUtil.random(rnd);
            assertEquals(a, Ntt.inverse(Ntt.forward(a)));
            assertEquals(a, Ntt.forward(Ntt.inverse(a)));
        }
    }

    @Test
    void inmultireaCoincideCuMetodaScolareasca() {
        Random rnd = new Random(204);
        for (int i = 0; i < 200; i++) {
            Poly a = PolyTestUtil.random(rnd);
            Poly b = PolyTestUtil.random(rnd);
            assertEquals(PolyTestUtil.schoolbook(a, b), nttMultiply(a, b));
        }
    }

    @Test
    void inmultireaCuToateValorileMaxime() {
        int[] c = new int[N];
        java.util.Arrays.fill(c, Params.Q - 1);
        Poly a = new Poly(c);
        assertEquals(PolyTestUtil.schoolbook(a, a), nttMultiply(a, a));
    }

    /** Regula inelului: X^255 * X = X^256 = -1. */
    @Test
    void xLaPuterea256EsteMinusUnu() {
        Poly rezultat = nttMultiply(PolyTestUtil.monomial(1, 255), PolyTestUtil.monomial(1, 1));
        assertEquals(PolyTestUtil.constant(-1), rezultat);
    }
}
