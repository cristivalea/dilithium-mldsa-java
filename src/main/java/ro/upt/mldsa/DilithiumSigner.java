package ro.upt.mldsa;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;

/**
 * Semnătura digitală Dilithium (ML-DSA), cu implementarea din Bouncy Castle.
 *
 * <p>Biblioteca este apelată prin interfața standard Java (JCA), aceeași folosită și
 * pentru RSA sau ECDSA.
 */
public final class DilithiumSigner {

    /**
     * Furnizorul este indicat explicit: din versiunea 24, și JDK-ul are propria
     * implementare ML-DSA, care altfel ar putea fi aleasă în locul Bouncy Castle.
     */
    private static final Provider BC = new BouncyCastleProvider();

    private final SecurityLevel level;
    private final SecureRandom random = new SecureRandom();

    public DilithiumSigner(SecurityLevel level) {
        this.level = level;
    }

    /** Generează o pereche nouă: cheia secretă semnează, cheia publică verifică. */
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(level.algorithm(), BC).generateKeyPair();
    }

    /**
     * Semnează mesajul cu cheia secretă, în varianta „hedged” recomandată de FIPS 204.
     * Generatorul aleator trebuie dat explicit: fără el, Bouncy Castle semnează determinist.
     */
    public byte[] sign(byte[] message, PrivateKey privateKey) throws GeneralSecurityException {
        Signature signature = Signature.getInstance(level.algorithm(), BC);
        signature.initSign(privateKey, random);
        signature.update(message);
        return signature.sign();
    }

    /**
     * Verifică semnătura cu cheia publică.
     *
     * @return true doar dacă semnătura este validă pentru acest mesaj și această cheie
     */
    public boolean verify(byte[] message, byte[] signatureBytes, PublicKey publicKey)
            throws GeneralSecurityException {
        Signature signature = Signature.getInstance(level.algorithm(), BC);
        signature.initVerify(publicKey);
        signature.update(message);
        try {
            return signature.verify(signatureBytes);
        } catch (SignatureException e) {
            return false;  // format greșit, de exemplu o semnătură trunchiată
        }
    }
}
