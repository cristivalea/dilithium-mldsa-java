package ro.upt.mldsa.intern;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.IntUnaryOperator;

import static ro.upt.mldsa.intern.Params.D;
import static ro.upt.mldsa.intern.Params.N;

/**
 * Semnătura digitală ML-DSA (Dilithium), scrisă de la zero după FIPS 204.
 * Din Bouncy Castle se folosește doar funcția SHAKE.
 *
 * <p>Implementare didactică: nu garantează timp constant.
 */
public final class MlDsa {

    private final Params p;
    private final SecureRandom random = new SecureRandom();

    public MlDsa(Params params) {
        this.p = params;
    }

    /** Cheile în formatul de octeți din standard. */
    public record KeyPair(byte[] publicKey, byte[] secretKey) {
    }

    // ---------------------------------------------------------------- interfața publică

    /** Generează o pereche de chei dintr-un seed aleator (algoritmul 1). */
    public KeyPair generateKeyPair() {
        return keyGenInternal(randomBytes());
    }

    /** Semnează mesajul, cu șirul de context gol. */
    public byte[] sign(byte[] secretKey, byte[] message) {
        return sign(secretKey, message, new byte[0]);
    }

    /**
     * Semnează mesajul în varianta „hedged” (algoritmul 2).
     *
     * @param context cel mult 255 de octeți care leagă semnătura de o anumită aplicație
     */
    public byte[] sign(byte[] secretKey, byte[] message, byte[] context) {
        return signInternal(secretKey, withContext(message, context), randomBytes());
    }

    /** Verifică semnătura, cu șirul de context gol. */
    public boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        return verify(publicKey, message, signature, new byte[0]);
    }

    /** Verifică semnătura (algoritmul 3). Contextul trebuie să fie cel de la semnare. */
    public boolean verify(byte[] publicKey, byte[] message, byte[] signature, byte[] context) {
        return verifyInternal(publicKey, withContext(message, context), signature);
    }

    // ---------------------------------------------------------------- algoritmii propriu-ziși

    /** Algoritmul 6, KeyGen_internal: același seed xi (32 de octeți) dă mereu aceleași chei. */
    KeyPair keyGenInternal(byte[] xi) {
        // din xi se obțin trei seed-uri: rho (public), rho' (pentru s1, s2) și K (pentru mască)
        byte[] seeds = Shake.hash256(128, xi, new byte[]{(byte) p.k, (byte) p.l});
        byte[] rho = Arrays.copyOfRange(seeds, 0, 32);
        byte[] rhoPrime = Arrays.copyOfRange(seeds, 32, 96);
        byte[] k = Arrays.copyOfRange(seeds, 96, 128);

        Poly[][] aHat = Sampler.expandA(p, rho);
        Sampler.Secrets s = Sampler.expandS(p, rhoPrime);

        // t = A*s1 + s2, apoi t se împarte în t1 (public) și t0 (secret)
        Poly[] t = add(inverse(multiply(aHat, forward(s.s1()))), s.s2());
        Poly[] t1 = map(t, x -> Rounding.power2Round(x).high());
        Poly[] t0 = map(t, x -> Rounding.power2Round(x).low());

        byte[] publicKey = Encoding.encodePublicKey(new Encoding.PublicKey(rho, t1));
        byte[] tr = Shake.hash256(64, publicKey);
        byte[] secretKey = Encoding.encodeSecretKey(p,
                new Encoding.SecretKey(rho, k, tr, s.s1(), s.s2(), t0));
        return new KeyPair(publicKey, secretKey);
    }

    /**
     * Algoritmul 7, Sign_internal.
     *
     * @param formatted mesajul cu prefixul de context
     * @param rnd       32 de octeți aleatori, sau zero pentru semnarea deterministă
     */
    byte[] signInternal(byte[] secretKey, byte[] formatted, byte[] rnd) {
        Encoding.SecretKey sk = Encoding.decodeSecretKey(p, secretKey);
        Poly[] s1Hat = forward(sk.s1());
        Poly[] s2Hat = forward(sk.s2());
        Poly[] t0Hat = forward(sk.t0());
        Poly[][] aHat = Sampler.expandA(p, sk.rho());

        byte[] mu = Shake.hash256(64, sk.tr(), formatted);       // rezumatul mesajului
        byte[] rhoSecond = Shake.hash256(64, sk.k(), rnd, mu);   // seed-ul măștii

        // se reia cu altă mască până când răspunsul nu mai poate trăda cheia
        for (int kappa = 0; ; kappa += p.l) {
            // 1. angajamentul: w = A*y, din care se păstrează biții de sus
            Poly[] y = Sampler.expandMask(p, rhoSecond, kappa);
            Poly[] w = inverse(multiply(aHat, forward(y)));
            Poly[] w1 = map(w, x -> Rounding.highBits(p, x));

            // 2. provocarea: c = H(mu || w1)
            byte[] cTilde = Shake.hash256(p.lambda / 4, mu, Encoding.encodeW1(p, w1));
            Poly cHat = Ntt.forward(Sampler.sampleInBall(p, cTilde));

            // 3. răspunsul: z = y + c*s1
            Poly[] z = add(y, inverse(scale(cHat, s1Hat)));
            Poly[] r = subtract(w, inverse(scale(cHat, s2Hat)));  // w - c*s2
            Poly[] r0 = map(r, x -> Rounding.lowBits(p, x));

            // 4. respingerea: z ar trăda s1, respectiv w e prea aproape de marginea cutiei
            if (norm(z) >= p.gamma1 - p.beta || norm(r0) >= p.gamma2 - p.beta) {
                continue;
            }

            // 5. hint-urile: corectează lipsa lui t0 din cheia publică
            Poly[] ct0 = inverse(scale(cHat, t0Hat));
            int[][] hints = new int[p.k][N];
            int ones = 0;
            for (int i = 0; i < p.k; i++) {
                for (int j = 0; j < N; j++) {
                    int c = ct0[i].get(j);
                    hints[i][j] = Rounding.makeHint(p, -c, ModQ.add(r[i].get(j), c));
                    ones += hints[i][j];
                }
            }
            if (norm(ct0) >= p.gamma2 || ones > p.omega) {
                continue;
            }
            return Encoding.encodeSignature(p, new Encoding.SignatureParts(cTilde, z, hints));
        }
    }

    /** Algoritmul 8, Verify_internal. */
    boolean verifyInternal(byte[] publicKey, byte[] formatted, byte[] signature) {
        Encoding.PublicKey pk = Encoding.decodePublicKey(p, publicKey);
        Encoding.SignatureParts sig = Encoding.decodeSignature(p, signature);
        if (sig == null || norm(sig.z()) >= p.gamma1 - p.beta) {
            return false;
        }
        byte[] mu = Shake.hash256(64, Shake.hash256(64, publicKey), formatted);
        Poly cHat = Ntt.forward(Sampler.sampleInBall(p, sig.cTilde()));

        // A*z - c*t1*2^13, adică aproximativ w
        Poly[][] aHat = Sampler.expandA(p, pk.rho());
        Poly[] t1Shifted = map(pk.t1(), x -> x << D);
        Poly[] approx = inverse(subtract(
                multiply(aHat, forward(sig.z())), scale(cHat, forward(t1Shifted))));

        // hint-urile refac exact biții de sus ai lui w
        Poly[] w1 = new Poly[p.k];
        for (int i = 0; i < p.k; i++) {
            int[] c = new int[N];
            for (int j = 0; j < N; j++) {
                c[j] = Rounding.useHint(p, sig.hints()[i][j], approx[i].get(j));
            }
            w1[i] = new Poly(c);
        }
        byte[] expected = Shake.hash256(p.lambda / 4, mu, Encoding.encodeW1(p, w1));
        return MessageDigest.isEqual(expected, sig.cTilde());
    }

    /** Formatul semnat pentru varianta „pură”: 0 || lungimea contextului || context || mesaj. */
    static byte[] withContext(byte[] message, byte[] context) {
        if (context.length > 255) {
            throw new IllegalArgumentException("Contextul are cel mult 255 de octeți");
        }
        byte[] out = new byte[2 + context.length + message.length];
        out[1] = (byte) context.length;
        System.arraycopy(context, 0, out, 2, context.length);
        System.arraycopy(message, 0, out, 2 + context.length, message.length);
        return out;
    }

    private byte[] randomBytes() {
        byte[] b = new byte[32];
        random.nextBytes(b);
        return b;
    }

    // ---------------------------------------------------------------- operații cu vectori de polinoame

    private static Poly[] forward(Poly[] v) {
        return Arrays.stream(v).map(Ntt::forward).toArray(Poly[]::new);
    }

    private static Poly[] inverse(Poly[] vHat) {
        return Arrays.stream(vHat).map(Ntt::inverse).toArray(Poly[]::new);
    }

    /** Matrice ori vector, în forma NTT. */
    private static Poly[] multiply(Poly[][] aHat, Poly[] vHat) {
        Poly[] out = new Poly[aHat.length];
        for (int r = 0; r < aHat.length; r++) {
            Poly sum = Ntt.multiply(aHat[r][0], vHat[0]);
            for (int s = 1; s < vHat.length; s++) {
                sum = sum.add(Ntt.multiply(aHat[r][s], vHat[s]));
            }
            out[r] = sum;
        }
        return out;
    }

    /** Un polinom ori fiecare element al vectorului, în forma NTT. */
    private static Poly[] scale(Poly cHat, Poly[] vHat) {
        return Arrays.stream(vHat).map(x -> Ntt.multiply(cHat, x)).toArray(Poly[]::new);
    }

    private static Poly[] add(Poly[] a, Poly[] b) {
        Poly[] out = new Poly[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = a[i].add(b[i]);
        }
        return out;
    }

    private static Poly[] subtract(Poly[] a, Poly[] b) {
        Poly[] out = new Poly[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = a[i].sub(b[i]);
        }
        return out;
    }

    /** Aplică f fiecărui coeficient. */
    private static Poly[] map(Poly[] v, IntUnaryOperator f) {
        return Arrays.stream(v)
                .map(x -> new Poly(Arrays.stream(x.toArray()).map(f).toArray()))
                .toArray(Poly[]::new);
    }

    /** Norma infinit a unui vector: maximul normelor polinoamelor. */
    private static int norm(Poly[] v) {
        return Arrays.stream(v).mapToInt(Poly::infinityNorm).max().orElse(0);
    }
}
