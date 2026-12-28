package ro.upt.mldsa.intern;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import static ro.upt.mldsa.intern.Params.D;
import static ro.upt.mldsa.intern.Params.N;
import static ro.upt.mldsa.intern.Params.Q;

/**
 * Împachetarea cheilor și a semnăturii în octeți (FIPS 204, secțiunile 7.1 și 7.2).
 *
 * <p>Coeficienții se scriu unul după altul, fiecare pe numărul minim de biți, începând cu
 * bitul cel mai puțin semnificativ. Valorile cu semn se scriu ca {@code offset - coeficient},
 * ca să devină pozitive.
 */
final class Encoding {

    /** Numărul de biți pe coeficient pentru t1: 23 - 13. */
    private static final int T1_BITS = 10;

    private Encoding() {
    }

    /** Conținutul cheii publice. */
    record PublicKey(byte[] rho, Poly[] t1) {
    }

    /** Conținutul cheii secrete. */
    record SecretKey(byte[] rho, byte[] k, byte[] tr, Poly[] s1, Poly[] s2, Poly[] t0) {
    }

    /** Conținutul semnăturii; hints[i][j] este 1 dacă acel coeficient trebuie corectat. */
    record SignatureParts(byte[] cTilde, Poly[] z, int[][] hints) {
    }

    // ---------------------------------------------------------------- cheia publică

    /** Algoritmul 22, pkEncode: rho || t1. */
    static byte[] encodePublicKey(PublicKey pk) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(pk.rho());
        writeUnsigned(out, pk.t1(), T1_BITS);
        return out.toByteArray();
    }

    /** Algoritmul 23, pkDecode. */
    static PublicKey decodePublicKey(Params p, byte[] in) {
        checkLength("Cheia publică", in, p.publicKeyBytes());
        Reader reader = new Reader(in);
        return new PublicKey(reader.bytes(32), reader.unsignedPolys(p.k, T1_BITS));
    }

    // ---------------------------------------------------------------- cheia secretă

    /** Algoritmul 24, skEncode: rho || K || tr || s1 || s2 || t0. */
    static byte[] encodeSecretKey(Params p, SecretKey sk) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(sk.rho());
        out.writeBytes(sk.k());
        out.writeBytes(sk.tr());
        writeSigned(out, sk.s1(), etaBits(p), p.eta);
        writeSigned(out, sk.s2(), etaBits(p), p.eta);
        writeSigned(out, sk.t0(), D, 1 << (D - 1));
        return out.toByteArray();
    }

    /** Algoritmul 25, skDecode. Respinge cheile cu s1 sau s2 în afara intervalului [-eta, eta]. */
    static SecretKey decodeSecretKey(Params p, byte[] in) {
        checkLength("Cheia secretă", in, p.secretKeyBytes());
        Reader reader = new Reader(in);
        SecretKey sk = new SecretKey(reader.bytes(32), reader.bytes(32), reader.bytes(64),
                reader.signedPolys(p.l, etaBits(p), p.eta),
                reader.signedPolys(p.k, etaBits(p), p.eta),
                reader.signedPolys(p.k, D, 1 << (D - 1)));
        for (Poly[] secret : new Poly[][]{sk.s1(), sk.s2()}) {
            for (Poly poly : secret) {
                if (poly.infinityNorm() > p.eta) {
                    throw new IllegalArgumentException("Cheie secretă invalidă");
                }
            }
        }
        return sk;
    }

    // ---------------------------------------------------------------- semnătura

    /** Algoritmul 26, sigEncode: c~ || z || h. */
    static byte[] encodeSignature(Params p, SignatureParts sig) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(sig.cTilde());
        writeSigned(out, sig.z(), zBits(p), p.gamma1);
        out.writeBytes(encodeHints(p, sig.hints()));
        return out.toByteArray();
    }

    /** Algoritmul 27, sigDecode. Întoarce null dacă semnătura nu are formatul corect. */
    static SignatureParts decodeSignature(Params p, byte[] in) {
        if (in.length != p.signatureBytes()) {
            return null;
        }
        Reader reader = new Reader(in);
        byte[] cTilde = reader.bytes(p.lambda / 4);
        Poly[] z = reader.signedPolys(p.l, zBits(p), p.gamma1);
        int[][] hints = decodeHints(p, reader.bytes(p.omega + p.k));
        return hints == null ? null : new SignatureParts(cTilde, z, hints);
    }

    /**
     * Algoritmul 20, HintBitPack. Primii omega octeți conțin pozițiile valorilor 1, iar
     * ultimii k octeți spun unde se termină pozițiile fiecărui polinom.
     */
    private static byte[] encodeHints(Params p, int[][] hints) {
        byte[] out = new byte[p.omega + p.k];
        int index = 0;
        for (int i = 0; i < p.k; i++) {
            for (int j = 0; j < N; j++) {
                if (hints[i][j] != 0) {
                    out[index++] = (byte) j;
                }
            }
            out[p.omega + i] = (byte) index;
        }
        return out;
    }

    /**
     * Algoritmul 21, HintBitUnpack. Verificările garantează că fiecare vector de hint-uri are o
     * singură scriere posibilă; altfel, dintr-o semnătură validă s-ar putea obține o a doua.
     */
    private static int[][] decodeHints(Params p, byte[] in) {
        int[][] hints = new int[p.k][N];
        int index = 0;
        for (int i = 0; i < p.k; i++) {
            int end = in[p.omega + i] & 0xFF;
            if (end < index || end > p.omega) {
                return null;
            }
            int first = index;
            for (; index < end; index++) {
                // pozițiile trebuie să fie strict crescătoare
                if (index > first && (in[index - 1] & 0xFF) >= (in[index] & 0xFF)) {
                    return null;
                }
                hints[i][in[index] & 0xFF] = 1;
            }
        }
        for (; index < p.omega; index++) {  // locurile nefolosite trebuie să fie 0
            if (in[index] != 0) {
                return null;
            }
        }
        return hints;
    }

    /** Algoritmul 28, w1Encode: biții de sus ai lui w, în forma care intră în hash. */
    static byte[] encodeW1(Params p, Poly[] w1) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeUnsigned(out, w1, bitLength((Q - 1) / (2 * p.gamma2) - 1));
        return out.toByteArray();
    }

    // ---------------------------------------------------------------- scrierea și citirea biților

    private static int etaBits(Params p) {
        return bitLength(2 * p.eta);
    }

    private static int zBits(Params p) {
        return 1 + bitLength(p.gamma1 - 1);
    }

    private static int bitLength(int x) {
        return Integer.SIZE - Integer.numberOfLeadingZeros(x);
    }

    /** Scrie polinoame cu coeficienți în [0, 2^bits - 1] (algoritmul 16, SimpleBitPack). */
    private static void writeUnsigned(ByteArrayOutputStream out, Poly[] polys, int bits) {
        for (Poly poly : polys) {
            writeBits(out, poly.toArray(), bits);
        }
    }

    /** Scrie offset - coeficient, pentru coeficienți cu semn (algoritmul 17, BitPack). */
    private static void writeSigned(ByteArrayOutputStream out, Poly[] polys, int bits, int offset) {
        for (Poly poly : polys) {
            int[] c = poly.toArray();
            for (int i = 0; i < N; i++) {
                c[i] = offset - ModQ.centered(c[i]);
            }
            writeBits(out, c, bits);
        }
    }

    private static void writeBits(ByteArrayOutputStream out, int[] values, int bits) {
        long buffer = 0;  // biții care nu formează încă un octet întreg
        int count = 0;
        for (int v : values) {
            buffer |= (long) v << count;
            count += bits;
            while (count >= 8) {
                out.write((int) buffer);  // scrie doar cei 8 biți de jos
                buffer >>>= 8;
                count -= 8;
            }
        }
        // 256 * bits se divide cu 8, deci nu rămân biți nescriși
    }

    /** Citește pe rând părțile unui tablou de octeți (algoritmii 18 și 19 pentru polinoame). */
    private static final class Reader {
        private final byte[] in;
        private int position;

        Reader(byte[] in) {
            this.in = in;
        }

        byte[] bytes(int length) {
            byte[] part = Arrays.copyOfRange(in, position, position + length);
            position += length;
            return part;
        }

        Poly[] unsignedPolys(int count, int bits) {
            Poly[] polys = new Poly[count];
            for (int i = 0; i < count; i++) {
                polys[i] = new Poly(values(bits));
            }
            return polys;
        }

        Poly[] signedPolys(int count, int bits, int offset) {
            Poly[] polys = new Poly[count];
            for (int i = 0; i < count; i++) {
                int[] c = values(bits);
                for (int j = 0; j < N; j++) {
                    c[j] = offset - c[j];
                }
                polys[i] = new Poly(c);
            }
            return polys;
        }

        private int[] values(int bits) {
            int[] c = new int[N];
            long buffer = 0;
            int count = 0;
            for (int i = 0; i < N; i++) {
                while (count < bits) {
                    buffer |= (long) (in[position++] & 0xFF) << count;
                    count += 8;
                }
                c[i] = (int) (buffer & ((1 << bits) - 1));
                buffer >>>= bits;
                count -= bits;
            }
            return c;
        }
    }

    private static void checkLength(String name, byte[] in, int expected) {
        if (in.length != expected) {
            throw new IllegalArgumentException(
                    name + " trebuie să aibă " + expected + " octeți, nu " + in.length);
        }
    }
}
