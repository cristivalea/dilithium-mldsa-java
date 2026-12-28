package ro.upt.mldsa;

import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.HexFormat;

/** Demonstrație: generează chei, semnează un mesaj, îl verifică și încearcă trei falsuri. */
public final class Main {

    private Main() {
    }

    /** Mesajul se poate da ca argument; altfel se folosește unul implicit. */
    public static void main(String[] args) throws GeneralSecurityException {
        String text = args.length > 0 ? String.join(" ", args) : "Transfer 100 lei catre Ana";
        System.out.println("Mesaj: " + text);
        for (SecurityLevel level : SecurityLevel.values()) {
            run(level, text.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void run(SecurityLevel level, byte[] message) throws GeneralSecurityException {
        DilithiumSigner signer = new DilithiumSigner(level);

        // 1. Generarea cheilor
        KeyPair keys = signer.generateKeyPair();
        // 2. Semnarea, cu cheia secretă
        byte[] signature = signer.sign(message, keys.getPrivate());

        System.out.println();
        System.out.println("=== " + level.algorithm() + " ===");
        System.out.println("Cheie publica:  "
                + ((MLDSAPublicKey) keys.getPublic()).getPublicData().length + " octeti");
        System.out.println("Cheie secreta:  "
                + ((MLDSAPrivateKey) keys.getPrivate()).getPrivateData().length + " octeti");
        System.out.println("Semnatura:      " + signature.length + " octeti, incepe cu "
                + HexFormat.of().formatHex(signature, 0, 16) + "...");

        // 3. Verificarea, cu cheia publică
        print("Mesaj original", signer.verify(message, signature, keys.getPublic()));

        // 4. Trei cazuri care trebuie respinse
        byte[] changedMessage = (new String(message, StandardCharsets.UTF_8) + "!")
                .getBytes(StandardCharsets.UTF_8);
        print("Mesaj modificat", signer.verify(changedMessage, signature, keys.getPublic()));

        byte[] changedSignature = signature.clone();
        changedSignature[0] ^= 1;  // schimbă un singur bit
        print("Semnatura modificata", signer.verify(message, changedSignature, keys.getPublic()));

        KeyPair otherKeys = signer.generateKeyPair();
        print("Alta cheie publica", signer.verify(message, signature, otherKeys.getPublic()));
    }

    private static void print(String test, boolean valid) {
        System.out.printf("%-22s %s%n", test + ":", valid ? "ACCEPTAT" : "RESPINS");
    }
}
