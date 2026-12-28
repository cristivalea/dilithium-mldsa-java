package ro.upt.mldsa.benchmark;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Măsoară generarea cheilor, semnarea și verificarea pentru toți algoritmii din
 * {@link Schemes}, afișează tabelele și le salvează în format CSV.
 *
 * <p>Metoda: întâi încălzire (Java compilează codul des folosit în timpul rulării), apoi
 * mai multe runde prin toți algoritmii. Astfel, o încetinire trecătoare a calculatorului
 * nu afectează un singur algoritm. Se raportează mediana tuturor măsurătorilor.
 */
public final class Benchmark {

    private static final int MESSAGE_BYTES = 1024;
    private static final int ROUNDS = 5;
    private static final long WARMUP_NANOS = 700_000_000L;
    /** Timpul pentru o operație, într-o rundă. */
    private static final long ROUND_NANOS = 150_000_000L;
    /** Minimul pe rundă, important la generarea lentă și foarte variabilă a cheilor RSA. */
    private static final int MIN_SAMPLES = 6;

    private static final String[] OPERATIONS = {"KeyGen", "Sign", "Verify"};

    private Benchmark() {
    }

    /** O operație de cronometrat. */
    @FunctionalInterface
    interface Operation {
        void run() throws GeneralSecurityException;
    }

    /** Timpii unei operații, în microsecunde. */
    record Stats(int samples, double median, double mean, double p95) {

        static Stats of(List<Long> nanos) {
            long[] sorted = nanos.stream().mapToLong(Long::longValue).sorted().toArray();
            int n = sorted.length;
            double median = (sorted[(n - 1) / 2] + sorted[n / 2]) / 2.0;
            double mean = Arrays.stream(sorted).average().orElseThrow();
            long p95 = sorted[(int) Math.ceil(0.95 * n) - 1];
            return new Stats(n, median / 1000, mean / 1000, p95 / 1000.0);
        }
    }

    /** Primul argument, opțional, este fișierul CSV în care se scriu rezultatele. */
    public static void main(String[] args) throws GeneralSecurityException, IOException {
        Path csv = Path.of(args.length > 0 ? args[0] : "rezultate/benchmark.csv");
        byte[] message = new byte[MESSAGE_BYTES];
        Arrays.fill(message, (byte) 'a');

        System.out.println("Java " + System.getProperty("java.version")
                + ", " + System.getProperty("os.name")
                + ", " + System.getenv().getOrDefault("PROCESSOR_IDENTIFIER", "procesor necunoscut"));
        System.out.println("Mesaj: " + MESSAGE_BYTES + " octeti. Dureaza cam un minut.");

        List<Scheme> schemes = Schemes.all();
        List<List<List<Long>>> times = new ArrayList<>();  // [schema][operatie] -> timpi
        for (Scheme scheme : schemes) {
            times.add(List.of(new ArrayList<>(), new ArrayList<>(), new ArrayList<>()));
            measure(scheme, message, WARMUP_NANOS, 1, null);
        }
        for (int round = 0; round < ROUNDS; round++) {
            for (int i = 0; i < schemes.size(); i++) {
                measure(schemes.get(i), message, ROUND_NANOS, MIN_SAMPLES, times.get(i));
            }
        }

        List<Stats[]> results = times.stream()
                .map(t -> t.stream().map(Stats::of).toArray(Stats[]::new)).toList();
        printTables(schemes, results);
        writeCsv(csv, schemes, results);
        System.out.println();
        System.out.println("Rezultate salvate in " + csv.toAbsolutePath());
    }

    /** Rulează cele trei operații ale unei scheme; {@code times} este null la încălzire. */
    private static void measure(Scheme scheme, byte[] message, long nanos, int minSamples,
                                List<List<Long>> times) throws GeneralSecurityException {
        List<Long> discarded = new ArrayList<>();
        repeat(scheme::generateKeys, nanos, minSamples, times == null ? discarded : times.get(0));

        byte[][] signature = new byte[1][];
        repeat(() -> signature[0] = scheme.sign(message), nanos, minSamples,
                times == null ? discarded : times.get(1));

        repeat(() -> {
            // Rezultatul este folosit, deci compilatorul nu poate elimina verificarea.
            if (!scheme.verify(message, signature[0])) {
                throw new IllegalStateException("Semnatura respinsa: " + scheme.name());
            }
        }, nanos, minSamples, times == null ? discarded : times.get(2));
    }

    /** Repetă operația până trec {@code nanos} și s-au strâns {@code minSamples} timpi. */
    static void repeat(Operation operation, long nanos, int minSamples, List<Long> times)
            throws GeneralSecurityException {
        long begin = System.nanoTime();
        for (int i = 0; i < minSamples || System.nanoTime() - begin < nanos; i++) {
            long start = System.nanoTime();
            operation.run();
            times.add(System.nanoTime() - start);
        }
    }

    private static void printTables(List<Scheme> schemes, List<Stats[]> results) {
        System.out.println();
        System.out.println("Timp median, in microsecunde");
        System.out.printf("%-12s %-14s %12s %12s %12s%n",
                "Algoritm", "Implementare", "KeyGen", "Sign", "Verify");
        for (int i = 0; i < schemes.size(); i++) {
            Stats[] s = results.get(i);
            System.out.printf(Locale.ROOT, "%-12s %-14s %12.1f %12.1f %12.1f%n",
                    schemes.get(i).name(), schemes.get(i).implementation(),
                    s[0].median(), s[1].median(), s[2].median());
        }
        System.out.println();
        System.out.println("Dimensiuni, in octeti");
        System.out.printf("%-12s %-14s %12s %12s %12s%n",
                "Algoritm", "Implementare", "Ch. publica", "Ch. secreta", "Semnatura");
        for (Scheme scheme : schemes) {
            Scheme.Sizes z = scheme.sizes();
            System.out.printf("%-12s %-14s %12d %12d %12d%n", scheme.name(),
                    scheme.implementation(), z.publicKey(), z.privateKey(), z.signature());
        }
    }

    private static void writeCsv(Path file, List<Scheme> schemes, List<Stats[]> results)
            throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("algoritm,implementare,operatie,masuratori,mediana_us,medie_us,p95_us,"
                + "cheie_publica_B,cheie_secreta_B,semnatura_B");
        for (int i = 0; i < schemes.size(); i++) {
            Scheme scheme = schemes.get(i);
            Scheme.Sizes z = scheme.sizes();
            for (int op = 0; op < OPERATIONS.length; op++) {
                Stats s = results.get(i)[op];
                lines.add(String.format(Locale.ROOT, "%s,%s,%s,%d,%.1f,%.1f,%.1f,%d,%d,%d",
                        scheme.name(), scheme.implementation(), OPERATIONS[op], s.samples(),
                        s.median(), s.mean(), s.p95(),
                        z.publicKey(), z.privateKey(), z.signature()));
            }
        }
        if (file.toAbsolutePath().getParent() != null) {
            Files.createDirectories(file.toAbsolutePath().getParent());
        }
        Files.write(file, lines, StandardCharsets.UTF_8);
    }
}
