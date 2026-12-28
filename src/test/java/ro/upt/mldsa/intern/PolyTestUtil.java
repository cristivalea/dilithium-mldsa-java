package ro.upt.mldsa.intern;

import java.util.Random;

import static ro.upt.mldsa.intern.Params.N;
import static ro.upt.mldsa.intern.Params.Q;

/** Funcții ajutătoare pentru testele cu polinoame. */
final class PolyTestUtil {

    private PolyTestUtil() {
    }

    static Poly random(Random rnd) {
        return new Poly(rnd.ints(N, 0, Q).toArray());
    }

    static Poly constant(int value) {
        return monomial(value, 0);
    }

    /** Polinomul coef * X^putere. */
    static Poly monomial(int coef, int putere) {
        int[] c = new int[N];
        c[putere] = coef;
        return new Poly(c);
    }

    /** Înmulțirea școlărească în Z_q[X]/(X^256 + 1): 256 * 256 de înmulțiri. */
    static Poly schoolbook(Poly a, Poly b) {
        int[] r = new int[N];
        for (int i = 0; i < N; i++) {
            for (int j = 0; j < N; j++) {
                int produs = ModQ.mul(a.get(i), b.get(j));
                if (i + j < N) {
                    r[i + j] = ModQ.add(r[i + j], produs);
                } else {  // X^256 = -1: termenul revine la început cu semn schimbat
                    r[i + j - N] = ModQ.sub(r[i + j - N], produs);
                }
            }
        }
        return new Poly(r);
    }
}
