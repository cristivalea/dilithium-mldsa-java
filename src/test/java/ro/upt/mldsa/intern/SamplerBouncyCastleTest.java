package ro.upt.mldsa.intern;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ro.upt.mldsa.intern.Params.D;
import static ro.upt.mldsa.intern.Params.N;

/** Compară eșantionarea cu valorile din cheile și semnăturile produse de Bouncy Castle. */
class SamplerBouncyCastleTest {

    /**
     * Din același seed, s1 și s2 trebuie să coincidă, iar A*s1 + s2 trebuie să fie
     * t = t1 * 2^13 + t0. Verifică expandA, expandS, NTT și power2Round.
     */
    @ParameterizedTest
    @EnumSource(Params.class)
    void cheileCoincid(Params p) {
        Random rnd = new Random(204);
        for (int i = 0; i < 10; i++) {
            byte[] xi = randomBytes(rnd, 32);
            MLDSAPrivateKeyParameters key = new MLDSAPrivateKeyParameters(bcParams(p), xi);
            // FIPS 204, algoritmul 6: (rho, rho', K) = H(xi || k || l, 128)
            byte[] seeds = Shake.hash256(128, xi, new byte[]{(byte) p.k, (byte) p.l});
            byte[] rho = Arrays.copyOfRange(seeds, 0, 32);
            assertArrayEquals(key.getRho(), rho);

            Sampler.Secrets s = Sampler.expandS(p, Arrays.copyOfRange(seeds, 32, 96));
            int etaBits = p.eta == 2 ? 3 : 4;
            assertArrayEquals(unpack(key.getS1(), p.l, etaBits, p.eta), s.s1());
            assertArrayEquals(unpack(key.getS2(), p.k, etaBits, p.eta), s.s2());

            Poly[] t0 = unpack(key.getT0(), p.k, D, 1 << (D - 1));
            Poly[] minusT1 = unpack(key.getT1(), p.k, 10, 0);  // unpack dă 0 - valoare
            Poly[][] aHat = Sampler.expandA(p, rho);
            for (int r = 0; r < p.k; r++) {
                Poly sum = new Poly(new int[N]);
                for (int c = 0; c < p.l; c++) {
                    sum = sum.add(Ntt.multiply(aHat[r][c], Ntt.forward(s.s1()[c])));
                }
                Poly t = Ntt.inverse(sum).add(s.s2()[r]);
                int[] expected = new int[N];
                for (int j = 0; j < N; j++) {
                    expected[j] = ModQ.sub(t0[r].get(j), ModQ.mul(minusT1[r].get(j), 1 << D));
                }
                assertEquals(new Poly(expected), t);
                for (int j = 0; j < N; j++) {  // împărțirea t -> (t1, t0) dă aceleași valori
                    Rounding.Parts parts = Rounding.power2Round(t.get(j));
                    assertEquals(ModQ.centered(-minusT1[r].get(j)), parts.high());
                    assertEquals(ModQ.centered(t0[r].get(j)), parts.low());
                }
            }
        }
    }

    /**
     * Din c~ și z ale unei semnături deterministe: pentru una dintre încercări trebuie
     * să fie adevărat z = y + c*s1. Verifică expandMask și sampleInBall.
     */
    @ParameterizedTest
    @EnumSource(Params.class)
    void semnaturileCoincid(Params p) throws Exception {
        Random rnd = new Random(204);
        int zBits = p.gamma1 == 1 << 17 ? 18 : 20;
        for (int i = 0; i < 10; i++) {
            MLDSAPrivateKeyParameters key =
                    new MLDSAPrivateKeyParameters(bcParams(p), randomBytes(rnd, 32));
            byte[] message = randomBytes(rnd, 50);
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, key);  // fără generator aleator: semnare deterministă
            signer.update(message, 0, message.length);
            byte[] signature = signer.generateSignature();

            byte[] cTilde = Arrays.copyOf(signature, p.lambda / 4);
            Poly[] z = unpack(Arrays.copyOfRange(signature, cTilde.length, signature.length),
                    p.l, zBits, p.gamma1);
            Poly[] s1 = unpack(key.getS1(), p.l, p.eta == 2 ? 3 : 4, p.eta);

            // mu = H(tr || 0 || lungimea contextului || M), rho'' = H(K || rnd || mu)
            byte[] mu = Shake.hash256(64, key.getTr(), new byte[2], message);
            byte[] rhoSecond = Shake.hash256(64, key.getK(), new byte[32], mu);

            Poly cHat = Ntt.forward(Sampler.sampleInBall(p, cTilde));
            Poly[] expectedY = new Poly[p.l];
            for (int r = 0; r < p.l; r++) {
                expectedY[r] = z[r].sub(Ntt.inverse(Ntt.multiply(cHat, Ntt.forward(s1[r]))));
            }
            boolean found = false;
            for (int attempt = 0; attempt < 200 && !found; attempt++) {
                found = Arrays.equals(expectedY, Sampler.expandMask(p, rhoSecond, attempt * p.l));
            }
            assertTrue(found, "nicio încercare nu dă masca din semnătură");
        }
    }

    static MLDSAParameters bcParams(Params p) {
        return switch (p) {
            case ML_DSA_44 -> MLDSAParameters.ml_dsa_44;
            case ML_DSA_65 -> MLDSAParameters.ml_dsa_65;
            case ML_DSA_87 -> MLDSAParameters.ml_dsa_87;
        };
    }

    static byte[] randomBytes(Random rnd, int length) {
        byte[] b = new byte[length];
        rnd.nextBytes(b);
        return b;
    }

    /** Despachetează count polinoame, fiecare coeficient fiind offset - (bits biți little-endian). */
    private static Poly[] unpack(byte[] in, int count, int bits, int offset) {
        Poly[] out = new Poly[count];
        int pos = 0;
        for (int r = 0; r < count; r++) {
            int[] c = new int[N];
            for (int i = 0; i < N; i++) {
                int value = 0;
                for (int b = 0; b < bits; b++, pos++) {
                    value |= ((in[pos / 8] >> (pos % 8)) & 1) << b;
                }
                c[i] = offset - value;
            }
            out[r] = new Poly(c);
        }
        return out;
    }
}
