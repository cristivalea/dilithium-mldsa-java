package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;
import static ro.upt.mldsa.intern.Params.Q;

class RoundingTest {

    /** Verifică definiția pentru toate cele q valori posibile. */
    @Test
    void power2RoundPentruToateValorile() {
        for (int r = 0; r < Q; r++) {
            Rounding.Parts x = Rounding.power2Round(r);
            boolean corect = x.high() * 8192 + x.low() == r
                    && x.low() > -4096 && x.low() <= 4096
                    && x.high() >= 0 && x.high() < 1024;  // t1 încape pe 10 biți
            if (!corect) {
                fail("r = " + r + ": " + x);
            }
        }
    }

    /** Verifică definiția pentru toate cele q valori posibile, inclusiv ultima cutie. */
    @ParameterizedTest
    @EnumSource(Params.class)
    void decomposePentruToateValorile(Params p) {
        int width = 2 * p.gamma2;
        int boxes = (Q - 1) / width;
        for (int r = 0; r < Q; r++) {
            Rounding.Parts x = Rounding.decompose(p, r);
            boolean corect;
            if (r > Q - 1 - p.gamma2) {  // ultima cutie
                corect = x.high() == 0 && x.low() == r - Q;
            } else {
                corect = x.high() * width + x.low() == r
                        && x.low() > -p.gamma2 && x.low() <= p.gamma2
                        && x.high() >= 0 && x.high() < boxes;
            }
            if (!corect) {
                fail("r = " + r + ": " + x);
            }
        }
    }

    @Test
    void valoriCalculateDeMana() {
        Params p = Params.ML_DSA_65;
        assertEquals(new Rounding.Parts(122, 576), Rounding.power2Round(1_000_000));
        assertEquals(new Rounding.Parts(2, -47_552), Rounding.decompose(p, 1_000_000));
        assertEquals(new Rounding.Parts(0, -1), Rounding.decompose(p, Q - 1));
        assertEquals(new Rounding.Parts(0, -1), Rounding.decompose(p, -1));
        assertEquals(1, Rounding.makeHint(p, 100, 785_600));
        assertEquals(2, Rounding.useHint(p, 1, 785_600));
        assertEquals(0, Rounding.makeHint(p, 10, 785_600));
        assertEquals(1, Rounding.useHint(p, 0, 785_600));
    }

    /** useHint(makeHint(z, r), r) = highBits(r + z) pentru orice |z| <= gamma2. */
    @ParameterizedTest
    @EnumSource(Params.class)
    void hintulReconstituieCutia(Params p) {
        Random rnd = new Random(204);
        for (int i = 0; i < 1_000_000; i++) {
            verificaHint(p, rnd.nextInt(2 * p.gamma2 + 1) - p.gamma2, rnd.nextInt(Q));
        }
        // lângă fiecare margine de cutie, inclusiv în jurul lui 0 și q-1
        int[] abateri = {-p.gamma2, -p.gamma2 + 1, -2, -1, 0, 1, 2, p.gamma2 - 1, p.gamma2};
        for (int margine = 0; margine <= Q; margine += p.gamma2) {
            for (int d = -3; d <= 3; d++) {
                for (int z : abateri) {
                    verificaHint(p, z, ModQ.reduce(margine + d));
                }
            }
        }
    }

    private static void verificaHint(Params p, int z, int r) {
        int hint = Rounding.makeHint(p, z, r);
        if (Rounding.useHint(p, hint, r) != Rounding.highBits(p, ModQ.add(r, z))) {
            fail("z = " + z + ", r = " + r);
        }
    }

    /** Lema 2 din articol: dacă |lowBits(r)| < gamma2 - beta, o abatere <= beta nu schimbă cutia. */
    @ParameterizedTest
    @EnumSource(Params.class)
    void abaterileMiciNuSchimbaCutia(Params p) {
        Random rnd = new Random(204);
        for (int i = 0; i < 1_000_000; i++) {
            int r = rnd.nextInt(Q);
            int s = rnd.nextInt(2 * p.beta + 1) - p.beta;
            if (Math.abs(Rounding.lowBits(p, r)) < p.gamma2 - p.beta
                    && Rounding.highBits(p, r) != Rounding.highBits(p, ModQ.add(r, s))) {
                fail("r = " + r + ", s = " + s);
            }
        }
    }
}
