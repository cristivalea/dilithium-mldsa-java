package ro.upt.mldsa.intern;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.nio.charset.StandardCharsets;

/** Demonstrație: implementarea proprie semnează, iar Bouncy Castle confirmă semnătura. */
public final class InternDemo {

    private InternDemo() {
    }

    public static void main(String[] args) {
        String text = args.length > 0 ? String.join(" ", args) : "Transfer 100 lei catre Ana";
        byte[] message = text.getBytes(StandardCharsets.UTF_8);
        byte[] changed = (text + "!").getBytes(StandardCharsets.UTF_8);

        MlDsa mlDsa = new MlDsa(Params.ML_DSA_65);
        MlDsa.KeyPair keys = mlDsa.generateKeyPair();
        byte[] signature = mlDsa.sign(keys.secretKey(), message);

        System.out.println("Implementare proprie ML-DSA-65, mesaj: " + text);
        System.out.println("Cheie publica " + keys.publicKey().length + ", cheie secreta "
                + keys.secretKey().length + ", semnatura " + signature.length + " octeti");
        print("Implementarea proprie, mesaj original",
                mlDsa.verify(keys.publicKey(), message, signature));
        print("Implementarea proprie, mesaj modificat",
                mlDsa.verify(keys.publicKey(), changed, signature));
        print("Bouncy Castle, mesaj original",
                verifyWithBouncyCastle(keys.publicKey(), message, signature));
        print("Bouncy Castle, mesaj modificat",
                verifyWithBouncyCastle(keys.publicKey(), changed, signature));
    }

    private static boolean verifyWithBouncyCastle(byte[] publicKey, byte[] message, byte[] signature) {
        MLDSASigner verifier = new MLDSASigner();
        verifier.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
        verifier.update(message, 0, message.length);
        return verifier.verifySignature(signature);
    }

    private static void print(String test, boolean valid) {
        System.out.printf("%-40s %s%n", test + ":", valid ? "ACCEPTAT" : "RESPINS");
    }
}
