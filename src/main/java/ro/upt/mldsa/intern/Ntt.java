package ro.upt.mldsa.intern;

import static ro.upt.mldsa.intern.Params.N;

/**
 * NTT (Number Theoretic Transform): varianta FFT-ului care lucrează modulo q.
 *
 * <p>În forma NTT, înmulțirea polinoamelor se face coeficient cu coeficient:
 * {@code a * b = inverse(multiply(forward(a), forward(b)))}.
 */
public final class Ntt {

    /** ZETAS[i] = zeta^bitrev8(i) mod q. ZETAS[0] nu este folosit de transformări. */
    private static final int[] ZETAS = new int[N];

    /** 256^(-1) mod q, calculat cu mica teoremă a lui Fermat: a^(q-2) = a^(-1). */
    private static final int N_INVERSE = ModQ.pow(N, Params.Q - 2);

    static {
        for (int i = 0; i < N; i++) {
            // inversează ordinea celor 8 biți ai lui i, de ex. 00000001 -> 10000000
            int bitrev8 = Integer.reverse(i) >>> 24;
            ZETAS[i] = ModQ.pow(Params.ZETA, bitrev8);
        }
    }

    private Ntt() {
    }

    /** Valoarea zeta^bitrev8(i) mod q. */
    static int zeta(int i) {
        return ZETAS[i];
    }

    /** Transformarea directă (FIPS 204, algoritmul 41). */
    public static Poly forward(Poly a) {
        int[] w = a.toArray();
        int m = 0;
        // 8 niveluri: len = 128, 64, ..., 1; fiecare are 128 de operații „fluture”
        for (int len = N / 2; len >= 1; len /= 2) {
            for (int start = 0; start < N; start += 2 * len) {
                int z = ZETAS[++m];
                for (int j = start; j < start + len; j++) {
                    int t = ModQ.mul(z, w[j + len]);
                    w[j + len] = ModQ.sub(w[j], t);
                    w[j] = ModQ.add(w[j], t);
                }
            }
        }
        return new Poly(w);
    }

    /** Transformarea inversă (FIPS 204, algoritmul 42): parcurge nivelurile în ordine inversă. */
    public static Poly inverse(Poly aHat) {
        int[] w = aHat.toArray();
        int m = N;
        for (int len = 1; len < N; len *= 2) {
            for (int start = 0; start < N; start += 2 * len) {
                int z = -ZETAS[--m];
                for (int j = start; j < start + len; j++) {
                    int t = w[j];
                    w[j] = ModQ.add(t, w[j + len]);
                    w[j + len] = ModQ.mul(z, ModQ.sub(t, w[j + len]));
                }
            }
        }
        // fiecare nivel a dublat valorile, deci rezultatul se împarte la 2^8 = 256
        for (int j = 0; j < N; j++) {
            w[j] = ModQ.mul(N_INVERSE, w[j]);
        }
        return new Poly(w);
    }

    /** Înmulțirea coeficient cu coeficient a două polinoame aflate în forma NTT. */
    public static Poly multiply(Poly aHat, Poly bHat) {
        int[] r = new int[N];
        for (int i = 0; i < N; i++) {
            r[i] = ModQ.mul(aHat.get(i), bHat.get(i));
        }
        return new Poly(r);
    }
}
