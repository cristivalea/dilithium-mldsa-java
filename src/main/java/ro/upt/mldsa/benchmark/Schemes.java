package ro.upt.mldsa.benchmark;

import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import ro.upt.mldsa.DilithiumSigner;
import ro.upt.mldsa.SecurityLevel;
import ro.upt.mldsa.intern.MlDsa;
import ro.upt.mldsa.intern.Params;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;

/** Algoritmii comparați. Toți, în afară de implementarea proprie, vin din Bouncy Castle. */
final class Schemes {

    private static final Provider BC = new BouncyCastleProvider();

    private Schemes() {
    }

    static List<Scheme> all() {
        List<Scheme> schemes = new ArrayList<>();
        for (SecurityLevel level : SecurityLevel.values()) {
            schemes.add(new LibraryMlDsa(level));
        }
        for (Params params : Params.values()) {
            schemes.add(new OwnMlDsa(params));
        }
        schemes.add(new Classic("RSA-2048", "RSA", 2048, null, "SHA256withRSA"));
        schemes.add(new Classic("RSA-3072", "RSA", 3072, null, "SHA256withRSA"));
        schemes.add(new Classic("ECDSA P-256", "EC", 0, "P-256", "SHA256withECDSA"));
        schemes.add(new Classic("ECDSA P-384", "EC", 0, "P-384", "SHA384withECDSA"));
        schemes.add(new Classic("DSA-2048", "DSA", 2048, null, "SHA256withDSA"));
        return schemes;
    }

    /** ML-DSA din Bouncy Castle, prin clasa aplicației principale. */
    private static final class LibraryMlDsa implements Scheme {
        private final SecurityLevel level;
        private final DilithiumSigner signer;
        private KeyPair keys;

        LibraryMlDsa(SecurityLevel level) {
            this.level = level;
            this.signer = new DilithiumSigner(level);
        }

        @Override
        public String name() {
            return level.algorithm();
        }

        @Override
        public String implementation() {
            return "Bouncy Castle";
        }

        @Override
        public void generateKeys() throws GeneralSecurityException {
            keys = signer.generateKeyPair();
        }

        @Override
        public byte[] sign(byte[] message) throws GeneralSecurityException {
            return signer.sign(message, keys.getPrivate());
        }

        @Override
        public boolean verify(byte[] message, byte[] signature) throws GeneralSecurityException {
            return signer.verify(message, signature, keys.getPublic());
        }

        @Override
        public Sizes sizes() {
            return new Sizes(((MLDSAPublicKey) keys.getPublic()).getPublicData().length,
                    ((MLDSAPrivateKey) keys.getPrivate()).getPrivateData().length,
                    Params.values()[level.ordinal()].signatureBytes());
        }
    }

    /** ML-DSA scris în pachetul {@code intern}. */
    private static final class OwnMlDsa implements Scheme {
        private final Params params;
        private final MlDsa mlDsa;
        private MlDsa.KeyPair keys;

        OwnMlDsa(Params params) {
            this.params = params;
            this.mlDsa = new MlDsa(params);
        }

        @Override
        public String name() {
            return SecurityLevel.values()[params.ordinal()].algorithm();
        }

        @Override
        public String implementation() {
            return "proprie";
        }

        @Override
        public void generateKeys() {
            keys = mlDsa.generateKeyPair();
        }

        @Override
        public byte[] sign(byte[] message) {
            return mlDsa.sign(keys.secretKey(), message);
        }

        @Override
        public boolean verify(byte[] message, byte[] signature) {
            return mlDsa.verify(keys.publicKey(), message, signature);
        }

        @Override
        public Sizes sizes() {
            return new Sizes(keys.publicKey().length, keys.secretKey().length,
                    params.signatureBytes());
        }
    }

    /** RSA, ECDSA și DSA, prin aceeași interfață JCA. */
    private static final class Classic implements Scheme {
        private final String name;
        private final String keyAlgorithm;
        private final int keyBits;
        private final String curve;
        private final String signatureAlgorithm;
        private final SecureRandom random = new SecureRandom();
        private KeyPair keys;

        /** @param curve numele curbei pentru ECDSA; null pentru RSA și DSA */
        Classic(String name, String keyAlgorithm, int keyBits, String curve,
                String signatureAlgorithm) {
            this.name = name;
            this.keyAlgorithm = keyAlgorithm;
            this.keyBits = keyBits;
            this.curve = curve;
            this.signatureAlgorithm = signatureAlgorithm;
        }

        @Override
        public String name() {
            return name;
        }

        @Override
        public String implementation() {
            return "Bouncy Castle";
        }

        @Override
        public void generateKeys() throws GeneralSecurityException {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(keyAlgorithm, BC);
            if (curve != null) {
                generator.initialize(new ECGenParameterSpec(curve), random);
            } else {
                generator.initialize(keyBits, random);
            }
            keys = generator.generateKeyPair();
        }

        @Override
        public byte[] sign(byte[] message) throws GeneralSecurityException {
            Signature signature = Signature.getInstance(signatureAlgorithm, BC);
            signature.initSign(keys.getPrivate(), random);
            signature.update(message);
            return signature.sign();
        }

        @Override
        public boolean verify(byte[] message, byte[] signatureBytes)
                throws GeneralSecurityException {
            Signature signature = Signature.getInstance(signatureAlgorithm, BC);
            signature.initVerify(keys.getPublic());
            signature.update(message);
            return signature.verify(signatureBytes);
        }

        @Override
        public Sizes sizes() {
            return switch (keys.getPublic()) {
                case RSAPublicKey rsa -> {
                    int n = bytes(rsa.getModulus().bitLength());
                    // public: n și e; privat: n și d; semnătura: un număr modulo n
                    yield new Sizes(n + bytes(rsa.getPublicExponent().bitLength()), 2 * n, n);
                }
                case ECPublicKey ec -> {
                    int n = bytes(ec.getParams().getOrder().bitLength());
                    // public: punctul (x, y); privat: un scalar; semnătura: (r, s)
                    yield new Sizes(2 * n, n, 2 * n);
                }
                case DSAPublicKey dsa -> {
                    int q = bytes(dsa.getParams().getQ().bitLength());
                    // public: y, fără parametrii comuni p, q, g; privat: x; semnătura: (r, s)
                    yield new Sizes(bytes(dsa.getParams().getP().bitLength()), q, 2 * q);
                }
                default -> throw new IllegalStateException("Cheie necunoscută: " + name);
            };
        }

        private static int bytes(int bits) {
            return (bits + 7) / 8;
        }
    }
}
