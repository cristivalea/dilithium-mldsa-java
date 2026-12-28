package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static ro.upt.mldsa.intern.Params.N;
import static ro.upt.mldsa.intern.Params.Q;

class PolyTest {

    @Test
    void constructorulReduceSiCopiaza() {
        int[] c = new int[N];
        c[0] = -1;
        c[1] = Q;
        c[2] = Q + 7;
        Poly p = new Poly(c);
        c[2] = 0;  // modificarea tabloului inițial nu afectează polinomul
        assertEquals(Q - 1, p.get(0));
        assertEquals(0, p.get(1));
        assertEquals(7, p.get(2));
    }

    @Test
    void respingeNumarGresitDeCoeficienti() {
        assertThrows(IllegalArgumentException.class, () -> new Poly(new int[N - 1]));
        assertThrows(IllegalArgumentException.class, () -> new Poly(new int[N + 1]));
    }

    @Test
    void adunareaSiScaderea() {
        assertEquals(PolyTestUtil.constant(1),
                PolyTestUtil.constant(Q - 1).add(PolyTestUtil.constant(2)));
        assertEquals(PolyTestUtil.constant(Q - 1),
                PolyTestUtil.constant(1).sub(PolyTestUtil.constant(2)));

        Random rnd = new Random(204);
        Poly a = PolyTestUtil.random(rnd);
        Poly b = PolyTestUtil.random(rnd);
        assertEquals(a, a.add(b).sub(b));
    }

    @Test
    void normaInfinitFolosesteReducereaCentrata() {
        int[] c = new int[N];
        assertEquals(0, new Poly(c).infinityNorm());
        c[0] = 2;
        c[1] = -5;
        c[255] = 1;
        assertEquals(5, new Poly(c).infinityNorm());
        assertEquals(1, PolyTestUtil.constant(Q - 1).infinityNorm());
        assertEquals((Q - 1) / 2, PolyTestUtil.constant((Q + 1) / 2).infinityNorm());
    }
}
