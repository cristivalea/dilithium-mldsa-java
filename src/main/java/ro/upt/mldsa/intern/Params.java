package ro.upt.mldsa.intern;

/**
 * Seturile de parametri ML-DSA (FIPS 204, secțiunea 4, tabelele 1 și 2).
 */
public enum Params {

    //         k  l  eta tau  gamma1   gamma2            omega lambda
    ML_DSA_44(4, 4, 2, 39, 1 << 17, (Params.Q - 1) / 88, 80, 128),
    ML_DSA_65(6, 5, 4, 49, 1 << 19, (Params.Q - 1) / 32, 55, 192),
    ML_DSA_87(8, 7, 2, 60, 1 << 19, (Params.Q - 1) / 32, 75, 256);

    // Constante comune tuturor seturilor

    /** Modulul q = 2^23 - 2^13 + 1, număr prim. */
    public static final int Q = 8_380_417;
    /** Numărul de coeficienți ai unui polinom din Z_q[X]/(X^256 + 1). */
    public static final int N = 256;
    /** Numărul de biți de jos eliminați din t (partea t0). */
    public static final int D = 13;
    /** Rădăcină primitivă de ordin 512 a unității modulo q, folosită la NTT. */
    public static final int ZETA = 1753;

    /** Numărul de linii ale matricei A. */
    public final int k;
    /** Numărul de coloane ale matricei A. */
    public final int l;
    /** Coeficienții secretelor s1, s2 sunt în [-eta, eta]. */
    public final int eta;
    /** Numărul de coeficienți +1/-1 din provocarea c. */
    public final int tau;
    /** beta = tau * eta: limita coeficienților lui c*s1 și c*s2. */
    public final int beta;
    /** Coeficienții măștii y sunt în (-gamma1, gamma1]. */
    public final int gamma1;
    /** Jumătate din lățimea unei „cutii” la HighBits/LowBits. */
    public final int gamma2;
    /** Numărul maxim de biți 1 din vectorul de hint-uri h. */
    public final int omega;
    /** Rezistența la coliziuni a hash-ului provocării (biți); c~ are lambda/4 octeți. */
    public final int lambda;

    Params(int k, int l, int eta, int tau, int gamma1, int gamma2, int omega, int lambda) {
        this.k = k;
        this.l = l;
        this.eta = eta;
        this.tau = tau;
        this.beta = tau * eta;
        this.gamma1 = gamma1;
        this.gamma2 = gamma2;
        this.omega = omega;
        this.lambda = lambda;
    }

    /** Dimensiunea cheii publice în octeți: rho (32) și t1 (10 biți pe coeficient). */
    public int publicKeyBytes() {
        return 32 + k * polyBytes(bitLength(Q - 1) - D);
    }

    /** Dimensiunea cheii secrete în octeți: rho, K, tr (32 + 32 + 64), s1, s2 și t0. */
    public int secretKeyBytes() {
        return 128 + (k + l) * polyBytes(bitLength(2 * eta)) + k * polyBytes(D);
    }

    /** Dimensiunea semnăturii în octeți: c~, z și hint-urile h. */
    public int signatureBytes() {
        return lambda / 4 + l * polyBytes(1 + bitLength(gamma1 - 1)) + omega + k;
    }

    /** Octeții ocupați de un polinom cu bits biți pe coeficient. */
    private static int polyBytes(int bits) {
        return N * bits / 8;
    }

    /** Numărul de biți necesari pentru a scrie x > 0. */
    private static int bitLength(int x) {
        return Integer.SIZE - Integer.numberOfLeadingZeros(x);
    }
}
