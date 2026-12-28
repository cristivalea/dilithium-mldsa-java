package ro.upt.mldsa.benchmark;

import java.security.GeneralSecurityException;

/** O schemă de semnătură, văzută la fel de {@link Benchmark} indiferent de algoritm. */
interface Scheme {

    /** Numele algoritmului, de exemplu „RSA-2048”. */
    String name();

    /** Cine face calculele: „Bouncy Castle” sau „proprie”. */
    String implementation();

    /** Generează o pereche nouă, folosită apoi de {@link #sign} și {@link #verify}. */
    void generateKeys() throws GeneralSecurityException;

    byte[] sign(byte[] message) throws GeneralSecurityException;

    boolean verify(byte[] message, byte[] signature) throws GeneralSecurityException;

    /** Dimensiunile pentru cheile curente; se apelează după {@link #generateKeys}. */
    Sizes sizes();

    /**
     * Dimensiuni în octeți, fără ambalajul ASN.1 (X.509, PKCS#8, DER), ca să fie
     * comparabile între algoritmi.
     */
    record Sizes(int publicKey, int privateKey, int signature) {
    }
}
