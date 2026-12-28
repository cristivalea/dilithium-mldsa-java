package ro.upt.mldsa.intern;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static ro.upt.mldsa.intern.Params.Q;

class ModQTest {

    private static final BigInteger BIG_Q = BigInteger.valueOf(Q);
    private static final int[] LIMITE = {
            0, 1, -1, (Q - 1) / 2, (Q + 1) / 2, Q - 1, Q, Q + 1, -Q, -Q - 1,
            Integer.MAX_VALUE, Integer.MIN_VALUE
    };

    @Test
    void reduceLaCazuriLimita() {
        assertEquals(0, ModQ.reduce(0));
        assertEquals(Q - 1, ModQ.reduce(Q - 1));
        assertEquals(0, ModQ.reduce(Q));
        assertEquals(Q - 1, ModQ.reduce(-1));
        assertEquals(0, ModQ.reduce(-Q));
        for (long a : new long[]{Long.MAX_VALUE, Long.MIN_VALUE}) {
            assertEquals(BigInteger.valueOf(a).mod(BIG_Q).intValue(), ModQ.reduce(a));
        }
    }

    @Test
    void centeredLaCazuriLimita() {
        assertEquals(0, ModQ.centered(0));
        assertEquals(-1, ModQ.centered(Q - 1));
        assertEquals((Q - 1) / 2, ModQ.centered((Q - 1) / 2));
        assertEquals(-(Q - 1) / 2, ModQ.centered((Q + 1) / 2));
        assertEquals(-5, ModQ.centered(-5));
    }

    @Test
    void operatiileCoincidCuBigIntegerLaLimite() {
        for (int a : LIMITE) {
            for (int b : LIMITE) {
                comparaCuBigInteger(a, b);
            }
        }
    }

    @Test
    void operatiileCoincidCuBigIntegerPeValoriAleatoare() {
        Random rnd = new Random(204);  // sămânță fixă: testul e reproductibil
        for (int i = 0; i < 100_000; i++) {
            comparaCuBigInteger(rnd.nextInt(Q), rnd.nextInt(Q));
            comparaCuBigInteger(rnd.nextInt(), rnd.nextInt());
        }
    }

    private static void comparaCuBigInteger(int a, int b) {
        BigInteger x = BigInteger.valueOf(a);
        BigInteger y = BigInteger.valueOf(b);
        assertEquals(x.add(y).mod(BIG_Q).intValue(), ModQ.add(a, b));
        assertEquals(x.subtract(y).mod(BIG_Q).intValue(), ModQ.sub(a, b));
        assertEquals(x.multiply(y).mod(BIG_Q).intValue(), ModQ.mul(a, b));
    }

    @Test
    void powCoincideCuBigInteger() {
        Random rnd = new Random(204);
        for (int i = 0; i < 2_000; i++) {
            int base = rnd.nextInt();
            int exp = rnd.nextInt(Integer.MAX_VALUE);
            int asteptat = BigInteger.valueOf(base).modPow(BigInteger.valueOf(exp), BIG_Q).intValue();
            assertEquals(asteptat, ModQ.pow(base, exp));
        }
        assertEquals(1, ModQ.pow(5, 0));
        assertThrows(IllegalArgumentException.class, () -> ModQ.pow(2, -1));
    }

    /** zeta^256 = -1, deci zeta are ordinul exact 512: proprietatea pe care se bazează NTT. */
    @Test
    void zetaEsteRadacinaPrimitivaDeOrdin512() {
        assertEquals(Q - 1, ModQ.pow(Params.ZETA, 256));
        assertEquals(1, ModQ.pow(Params.ZETA, 512));
        for (int i = 1; i < 512; i++) {
            assertNotEquals(1, ModQ.pow(Params.ZETA, i));
        }
    }
}
