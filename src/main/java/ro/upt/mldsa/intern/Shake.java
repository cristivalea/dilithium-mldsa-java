package ro.upt.mldsa.intern;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * SHAKE128 și SHAKE256 (FIPS 202): funcții hash cu ieșire oricât de lungă.
 *
 * <p>Permutarea Keccak vine din Bouncy Castle. Clasa oferă doar forma de care are nevoie
 * ML-DSA: intrarea se dă la creare, apoi octeții de ieșire se cer pe rând. Fiecare apel
 * {@code squeeze} continuă de unde s-a oprit cel anterior.
 */
public final class Shake {

    private final SHAKEDigest digest;

    private Shake(int bits, byte[]... inputs) {
        digest = new SHAKEDigest(bits);
        for (byte[] in : inputs) {
            digest.update(in, 0, in.length);
        }
    }

    /** SHAKE128 peste concatenarea intrărilor (funcția G din FIPS 204). */
    public static Shake shake128(byte[]... inputs) {
        return new Shake(128, inputs);
    }

    /** SHAKE256 peste concatenarea intrărilor (funcția H din FIPS 204). */
    public static Shake shake256(byte[]... inputs) {
        return new Shake(256, inputs);
    }

    /** H(inputs, length): primii length octeți din SHAKE256. */
    public static byte[] hash256(int length, byte[]... inputs) {
        return shake256(inputs).squeeze(length);
    }

    /** Următorii length octeți de ieșire. */
    public byte[] squeeze(int length) {
        byte[] out = new byte[length];
        squeeze(out);
        return out;
    }

    /** Umple tabloul cu următorii octeți de ieșire. */
    public void squeeze(byte[] out) {
        digest.doOutput(out, 0, out.length);
    }
}
