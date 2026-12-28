package ro.upt.mldsa.intern;

import static ro.upt.mldsa.intern.Params.Q;

/**
 * Aritmetică modulo q = 8380417.
 *
 * <p>q are 23 de biți, deci valorile reduse încap în {@code int}. Produsul a două
 * astfel de valori are până la 46 de biți, de aceea calculele intermediare se fac în
 * {@code long}. Nu este nevoie de {@code BigInteger}.
 */
public final class ModQ {

    private ModQ() {
    }

    /** Reduce a la reprezentantul din [0, q-1], inclusiv pentru a negativ. */
    public static int reduce(long a) {
        int r = (int) (a % Q);       // în Java, restul are semnul lui a: r în (-q, q)
        return r + ((r >> 31) & Q);  // r >> 31 este -1 dacă r < 0, altfel 0: adună q fără if
    }

    /** (a + b) mod q. */
    public static int add(int a, int b) {
        return reduce((long) a + b);
    }

    /** (a - b) mod q. */
    public static int sub(int a, int b) {
        return reduce((long) a - b);
    }

    /** (a * b) mod q. Conversia la long se face înainte de înmulțire, ca să nu depășească int. */
    public static int mul(int a, int b) {
        return reduce((long) a * b);
    }

    /**
     * Reducerea centrată (mod±): reprezentantul lui a din [-(q-1)/2, (q-1)/2].
     * De exemplu, q-1 devine -1. Se folosește la calculul normei infinit.
     */
    public static int centered(long a) {
        int r = reduce(a);
        int mask = ((Q - 1) / 2 - r) >> 31;  // -1 dacă r > (q-1)/2, altfel 0
        return r - (mask & Q);
    }

    /**
     * base^exp mod q, prin ridicare repetată la pătrat.
     * Timpul depinde de exponent, deci se folosește doar cu exponenți publici.
     */
    public static int pow(int base, int exp) {
        if (exp < 0) {
            throw new IllegalArgumentException("Exponentul trebuie să fie >= 0: " + exp);
        }
        int result = 1;
        int b = reduce(base);
        while (exp > 0) {
            if ((exp & 1) == 1) {
                result = mul(result, b);
            }
            b = mul(b, b);
            exp >>= 1;
        }
        return result;
    }
}
