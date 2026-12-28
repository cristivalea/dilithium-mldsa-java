package ro.upt.mldsa.intern;

import java.util.Arrays;

import static ro.upt.mldsa.intern.Params.N;

/**
 * Polinom din inelul R_q = Z_q[X]/(X^256 + 1): a0 + a1*X + ... + a255*X^255.
 *
 * <p>Obiectele sunt imuabile, iar coeficienții sunt păstrați mereu reduși, în [0, q-1].
 * Aceeași clasă reține și forma NTT a unui polinom (vezi {@link Ntt}). Adunarea și
 * scăderea sunt valabile în ambele forme, dar operanzii trebuie să fie în aceeași formă.
 */
public final class Poly {

    private final int[] c;

    /** Construiește polinomul din 256 de coeficienți, pe care îi copiază și îi reduce modulo q. */
    public Poly(int[] coefficients) {
        if (coefficients.length != N) {
            throw new IllegalArgumentException(
                    "Un polinom are " + N + " coeficienți, nu " + coefficients.length);
        }
        c = new int[N];
        for (int i = 0; i < N; i++) {
            c[i] = ModQ.reduce(coefficients[i]);
        }
    }

    /** Coeficientul lui X^i, în [0, q-1]. */
    public int get(int i) {
        return c[i];
    }

    /** O copie a coeficienților, în [0, q-1]. */
    public int[] toArray() {
        return c.clone();
    }

    /** this + other, coeficient cu coeficient. */
    public Poly add(Poly other) {
        int[] r = new int[N];
        for (int i = 0; i < N; i++) {
            r[i] = ModQ.add(c[i], other.c[i]);
        }
        return new Poly(r);
    }

    /** this - other, coeficient cu coeficient. */
    public Poly sub(Poly other) {
        int[] r = new int[N];
        for (int i = 0; i < N; i++) {
            r[i] = ModQ.sub(c[i], other.c[i]);
        }
        return new Poly(r);
    }

    /**
     * Norma infinit: cel mai mare coeficient în valoare absolută, după reducerea centrată.
     * De exemplu, coeficientul q-1 înseamnă -1, deci contribuie cu 1.
     * Are sens doar în forma obișnuită, nu în forma NTT.
     */
    public int infinityNorm() {
        int max = 0;
        for (int x : c) {
            max = Math.max(max, Math.abs(ModQ.centered(x)));
        }
        return max;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Poly p && Arrays.equals(c, p.c);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(c);
    }
}
