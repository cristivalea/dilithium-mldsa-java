package ro.upt.mldsa.intern;

import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static ro.upt.mldsa.intern.SamplerBouncyCastleTest.bcParams;
import static ro.upt.mldsa.intern.SamplerBouncyCastleTest.randomBytes;

/** Implementarea proprie și Bouncy Castle trebuie să dea exact aceleași rezultate. */
class MlDsaBouncyCastleTest {

    @ParameterizedTest
    @EnumSource(Params.class)
    void cheileSiSemnaturileSuntIdentice(Params p) throws Exception {
        Random rnd = new Random(204);
        MlDsa mlDsa = new MlDsa(p);
        for (int i = 0; i < 30; i++) {
            byte[] seed = randomBytes(rnd, 32);
            byte[] message = randomBytes(rnd, rnd.nextInt(500));

            MlDsa.KeyPair keys = mlDsa.keyGenInternal(seed);
            MLDSAPrivateKeyParameters bcKey = new MLDSAPrivateKeyParameters(bcParams(p), seed);
            assertArrayEquals(bcKey.getPublicKey(), keys.publicKey());
            assertArrayEquals(bcKey.getPrivateKey(), keys.secretKey());

            // semnarea deterministă: aceiași octeți
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, bcKey);
            signer.update(message, 0, message.length);
            byte[] bcSignature = signer.generateSignature();
            assertArrayEquals(bcSignature, mlDsa.signInternal(
                    keys.secretKey(), MlDsa.withContext(message, new byte[0]), new byte[32]));
            assertTrue(mlDsa.verify(keys.publicKey(), message, bcSignature));

            // semnarea aleatorizată proprie, verificată de Bouncy Castle
            byte[] signature = mlDsa.sign(keys.secretKey(), message);
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new MLDSAPublicKeyParameters(bcParams(p), keys.publicKey()));
            verifier.update(message, 0, message.length);
            assertTrue(verifier.verifySignature(signature));
        }
    }
}
