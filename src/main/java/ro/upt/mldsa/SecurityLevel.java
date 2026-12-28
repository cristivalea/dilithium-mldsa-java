package ro.upt.mldsa;

/** Seturile de parametri ML-DSA din FIPS 204. */
public enum SecurityLevel {

    /** Nivelul NIST 2 (Dilithium2). */
    ML_DSA_44("ML-DSA-44"),
    /** Nivelul NIST 3 (Dilithium3), setul recomandat de autori. */
    ML_DSA_65("ML-DSA-65"),
    /** Nivelul NIST 5 (Dilithium5). */
    ML_DSA_87("ML-DSA-87");

    private final String algorithm;

    SecurityLevel(String algorithm) {
        this.algorithm = algorithm;
    }

    /** Numele sub care Bouncy Castle cunoaște algoritmul. */
    public String algorithm() {
        return algorithm;
    }
}
