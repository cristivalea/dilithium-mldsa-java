package ro.upt.mldsa.intern;

import static ro.upt.mldsa.intern.Params.N;
import static ro.upt.mldsa.intern.Params.Q;

/**
 * Eșantionarea: transformă seed-uri scurte în polinoame (FIPS 204, secțiunea 7.3).
 * Aceleași intrări dau mereu aceleași polinoame.
 */
public final class Sampler {

    private Sampler() {
    }

    /** Vectorii secreți: s1 are l polinoame, s2 are k polinoame. */
    public record Secrets(Poly[] s1, Poly[] s2) {
    }

    /**
     * Matricea A, cu k linii și l coloane, direct în forma NTT (algoritmul 32, ExpandA).
     *
     * @param rho seed public de 32 de octeți
     */
    public static Poly[][] expandA(Params p, byte[] rho) {
        checkLength("rho", rho, 32);
        Poly[][] aHat = new Poly[p.k][p.l];
        for (int r = 0; r < p.k; r++) {
            for (int s = 0; s < p.l; s++) {
                // ordinea din standard: întâi coloana, apoi linia
                byte[] index = {(byte) s, (byte) r};
                aHat[r][s] = uniformPoly(Shake.shake128(rho, index));
            }
        }
        return aHat;
    }

    /** Coeficienți uniformi în [0, q-1] (algoritmii 30 și 14: RejNTTPoly, CoeffFromThreeBytes). */
    private static Poly uniformPoly(Shake xof) {
        int[] c = new int[N];
        byte[] b = new byte[3];
        int n = 0;
        while (n < N) {
            xof.squeeze(b);
            // 3 octeți = 24 de biți; bitul cel mai de sus se ignoră și rămân 23
            int z = (b[0] & 0xFF) | (b[1] & 0xFF) << 8 | (b[2] & 0x7F) << 16;
            if (z < Q) {  // altfel se respinge, ca distribuția să rămână uniformă
                c[n++] = z;
            }
        }
        return new Poly(c);
    }

    /**
     * Secretele s1 și s2, cu coeficienți în [-eta, eta] (algoritmul 33, ExpandS).
     *
     * @param rhoPrime seed secret de 64 de octeți
     */
    public static Secrets expandS(Params p, byte[] rhoPrime) {
        checkLength("rhoPrime", rhoPrime, 64);
        Poly[] s1 = new Poly[p.l];
        Poly[] s2 = new Poly[p.k];
        for (int r = 0; r < p.l; r++) {
            s1[r] = boundedPoly(p.eta, Shake.shake256(rhoPrime, twoBytes(r)));
        }
        for (int r = 0; r < p.k; r++) {
            s2[r] = boundedPoly(p.eta, Shake.shake256(rhoPrime, twoBytes(p.l + r)));
        }
        return new Secrets(s1, s2);
    }

    /** Coeficienți uniformi în [-eta, eta]; fiecare octet dă doi candidați (algoritmul 31). */
    private static Poly boundedPoly(int eta, Shake xof) {
        int[] c = new int[N];
        byte[] b = new byte[1];
        int n = 0;
        while (n < N) {
            xof.squeeze(b);
            int low = b[0] & 0x0F;
            int high = (b[0] >> 4) & 0x0F;
            if (acceptHalfByte(eta, low)) {
                c[n++] = halfByteToCoeff(eta, low);
            }
            if (n < N && acceptHalfByte(eta, high)) {
                c[n++] = halfByteToCoeff(eta, high);
            }
        }
        return new Poly(c);
    }

    /** eta = 2: se acceptă 0..14 (de trei ori câte 5 valori); eta = 4: se acceptă 0..8. */
    private static boolean acceptHalfByte(int eta, int b) {
        return eta == 2 ? b < 15 : b < 9;
    }

    /** Algoritmul 15, CoeffFromHalfByte, pentru un b deja acceptat. */
    private static int halfByteToCoeff(int eta, int b) {
        return eta == 2 ? 2 - b % 5 : 4 - b;
    }

    /**
     * Masca y: l polinoame cu coeficienți în [-gamma1 + 1, gamma1] (algoritmul 34, ExpandMask).
     *
     * @param rhoSecond seed secret de 64 de octeți (rho'' în standard)
     * @param kappa     contor care crește cu l la fiecare reîncercare, ca masca să fie mereu nouă
     */
    public static Poly[] expandMask(Params p, byte[] rhoSecond, int kappa) {
        checkLength("rhoSecond", rhoSecond, 64);
        // 18 biți pentru gamma1 = 2^17 și 20 pentru gamma1 = 2^19
        int bits = 1 + Integer.numberOfTrailingZeros(p.gamma1);
        Poly[] y = new Poly[p.l];
        for (int r = 0; r < p.l; r++) {
            byte[] v = Shake.hash256(N * bits / 8, rhoSecond, twoBytes(kappa + r));
            int[] c = new int[N];
            for (int i = 0; i < N; i++) {
                // 2*gamma1 este putere a lui 2, deci toate valorile sunt bune, fără respingere
                c[i] = p.gamma1 - readBits(v, i * bits, bits);
            }
            y[r] = new Poly(c);
        }
        return y;
    }

    /**
     * Provocarea c: exact tau coeficienți +1 sau -1, restul 0 (algoritmul 29, SampleInBall).
     *
     * @param cTilde hash-ul provocării, de lambda/4 octeți
     */
    public static Poly sampleInBall(Params p, byte[] cTilde) {
        checkLength("cTilde", cTilde, p.lambda / 4);
        Shake xof = Shake.shake256(cTilde);
        byte[] signs = xof.squeeze(8);  // 64 de biți de semn, din care se folosesc tau
        int[] c = new int[N];
        byte[] b = new byte[1];
        // amestecare Fisher-Yates, doar pentru ultimele tau poziții
        for (int i = N - p.tau; i < N; i++) {
            int j;
            do {  // o poziție uniformă în [0, i]
                xof.squeeze(b);
                j = b[0] & 0xFF;
            } while (j > i);
            c[i] = c[j];
            c[j] = 1 - 2 * readBits(signs, i - (N - p.tau), 1);  // bit 0 -> +1, bit 1 -> -1
        }
        return new Poly(c);
    }

    /** Citește count biți începând cu bitul start; primul bit citit este cel mai puțin semnificativ. */
    private static int readBits(byte[] v, int start, int count) {
        int value = 0;
        for (int i = 0; i < count; i++) {
            int pos = start + i;
            value |= ((v[pos / 8] >> (pos % 8)) & 1) << i;
        }
        return value;
    }

    /** Scrie x pe doi octeți, cu octetul mai puțin semnificativ primul (little-endian). */
    private static byte[] twoBytes(int x) {
        return new byte[]{(byte) x, (byte) (x >> 8)};
    }

    private static void checkLength(String name, byte[] value, int expected) {
        if (value.length != expected) {
            throw new IllegalArgumentException(
                    name + " trebuie să aibă " + expected + " octeți, nu " + value.length);
        }
    }
}
