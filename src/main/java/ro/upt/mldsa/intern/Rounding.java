package ro.upt.mldsa.intern;

import static ro.upt.mldsa.intern.Params.D;
import static ro.upt.mldsa.intern.Params.Q;

/**
 * Rotunjirea coeficienților și hint-urile (FIPS 204, secțiunea 7.4).
 *
 * <p>Numerele de la 0 la q-1 se împart în „cutii” de lățime 2*gamma2. Biții de sus sunt
 * numărul cutiei, iar biții de jos sunt poziția față de centrul ei. Toate metodele lucrează
 * pe un singur coeficient.
 */
public final class Rounding {

    private Rounding() {
    }

    /** Un coeficient împărțit în partea de sus și partea de jos (cea de jos are semn). */
    public record Parts(int high, int low) {
    }

    /**
     * Împarte r în r1*2^13 + r0, cu r0 în (-2^12, 2^12] (algoritmul 35, Power2Round).
     * Se aplică lui t: r1 merge în cheia publică, r0 rămâne în cheia secretă.
     */
    public static Parts power2Round(int r) {
        int a = ModQ.reduce(r);
        int high = (a + (1 << (D - 1)) - 1) >> D;  // împărțire la 2^13, rotunjită la cel mai apropiat
        return new Parts(high, a - (high << D));
    }

    /**
     * Împarte r în r1*(2*gamma2) + r0, cu r0 în (-gamma2, gamma2] (algoritmul 36, Decompose).
     * Excepție: valorile din ultima cutie, lipită de q-1 = -1, trec în cutia 0, cu r0 = r - q.
     */
    public static Parts decompose(Params p, int r) {
        int a = ModQ.reduce(r);
        int width = 2 * p.gamma2;
        int boxes = (Q - 1) / width;
        int high = (a + p.gamma2 - 1) / width;
        int low = a - high * width;
        int last = (boxes - 1 - high) >> 31;  // -1 dacă high == boxes (ultima cutie), altfel 0
        return new Parts(high & ~last, low + last);
    }

    /** Numărul cutiei în care se află r (algoritmul 37, HighBits). */
    public static int highBits(Params p, int r) {
        return decompose(p, r).high();
    }

    /** Poziția lui r față de centrul cutiei (algoritmul 38, LowBits). */
    public static int lowBits(Params p, int r) {
        return decompose(p, r).low();
    }

    /** 1 dacă adunarea lui z schimbă cutia lui r, altfel 0 (algoritmul 39, MakeHint). */
    public static int makeHint(Params p, int z, int r) {
        return highBits(p, r) == highBits(p, ModQ.add(r, z)) ? 0 : 1;
    }

    /**
     * Cutia corectată cu ajutorul hint-ului (algoritmul 40, UseHint).
     * Dacă |z| <= gamma2, atunci useHint(makeHint(z, r), r) = highBits(r + z), fără a cunoaște z.
     */
    public static int useHint(Params p, int hint, int r) {
        Parts parts = decompose(p, r);
        if (hint == 0) {
            return parts.high();
        }
        int boxes = (Q - 1) / (2 * p.gamma2);
        // r în jumătatea de sus a cutiei: s-a trecut în cutia următoare; altfel în cea anterioară
        int step = parts.low() > 0 ? 1 : -1;
        return Math.floorMod(parts.high() + step, boxes);
    }
}
