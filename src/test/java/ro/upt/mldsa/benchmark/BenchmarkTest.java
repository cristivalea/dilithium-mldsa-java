package ro.upt.mldsa.benchmark;

import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BenchmarkTest {

    @Test
    void everySchemeSignsAndVerifies() throws GeneralSecurityException {
        byte[] message = {1, 2, 3};
        for (Scheme scheme : Schemes.all()) {
            scheme.generateKeys();
            byte[] signature = scheme.sign(message);
            assertTrue(scheme.verify(message, signature), scheme.name());
            assertFalse(scheme.verify(new byte[]{1, 2, 4}, signature), scheme.name());
            if (scheme.name().startsWith("ML-DSA") || scheme.name().startsWith("RSA")) {
                // ECDSA și DSA sunt ambalate DER, deci au câțiva octeți în plus
                assertEquals(signature.length, scheme.sizes().signature(), scheme.name());
            }
        }
    }

    @Test
    void reportsKnownSizes() throws GeneralSecurityException {
        Map<String, Scheme.Sizes> expected = Map.of(
                "ML-DSA-44", new Scheme.Sizes(1312, 2560, 2420),
                "ML-DSA-65", new Scheme.Sizes(1952, 4032, 3309),
                "ML-DSA-87", new Scheme.Sizes(2592, 4896, 4627),
                "RSA-2048", new Scheme.Sizes(259, 512, 256),
                "RSA-3072", new Scheme.Sizes(387, 768, 384),
                "ECDSA P-256", new Scheme.Sizes(64, 32, 64),
                "ECDSA P-384", new Scheme.Sizes(96, 48, 96),
                "DSA-2048", new Scheme.Sizes(256, 32, 64));
        List<Scheme> schemes = Schemes.all();
        assertEquals(expected.keySet(),
                schemes.stream().map(Scheme::name).collect(Collectors.toSet()));
        for (Scheme scheme : schemes) {
            scheme.generateKeys();
            assertEquals(expected.get(scheme.name()), scheme.sizes(), scheme.name());
        }
    }

    @Test
    void computesStatistics() {
        Benchmark.Stats odd = Benchmark.Stats.of(List.of(9000L, 1000L, 2000L));
        assertEquals(new Benchmark.Stats(3, 2.0, 4.0, 9.0), odd);
        assertEquals(2.5, Benchmark.Stats.of(List.of(4000L, 1000L, 3000L, 2000L)).median());
    }

    @Test
    void repeatsAtLeastTheMinimum() throws GeneralSecurityException {
        List<Long> times = new ArrayList<>();
        Benchmark.repeat(() -> { }, 0, 7, times);
        assertEquals(7, times.size());
    }
}
