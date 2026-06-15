import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

public class PoC {
    public static void main(String[] args) {
        System.out.println("--- Trust Wallet Entropy Loss PoC ---");

        // Replicating TrustPasswordStore.generatePassword() logic
        byte[] originalBytes = new byte[256];
        SecureRandom random = new SecureRandom();
        random.nextBytes(originalBytes);

        String password = new String(originalBytes);
        byte[] roundTripBytes = password.getBytes();

        System.out.println("Original bytes length: " + originalBytes.length);
        System.out.println("Round-trip bytes length: " + roundTripBytes.length);

        boolean equal = Arrays.equals(originalBytes, roundTripBytes);
        System.out.println("Are original bytes equal to round-trip bytes? " + equal);

        if (!equal) {
            int mismatches = 0;
            for (int i = 0; i < Math.min(originalBytes.length, roundTripBytes.length); i++) {
                if (originalBytes[i] != roundTripBytes[i]) {
                    mismatches++;
                }
            }
            System.out.println("Number of mismatched bytes: " + mismatches + " out of 256");
        }

        // Measure entropy loss for a single byte
        System.out.println("\nTesting entropy loss for a single byte position:");
        Set<String> uniqueStrings = new HashSet<>();
        for (int i = 0; i < 256; i++) {
            byte[] b = new byte[]{(byte) i};
            uniqueStrings.add(new String(b));
        }
        System.out.println("Number of unique Strings produced from all 256 possible byte values: " + uniqueStrings.size());

        // Measure entropy loss for the whole 256-byte password by simulation
        System.out.println("\nSimulating multiple password generations:");
        Set<String> uniquePasswords = new HashSet<>();
        int iterations = 10000;
        for (int i = 0; i < iterations; i++) {
            byte[] b = new byte[256];
            random.nextBytes(b);
            uniquePasswords.add(new String(b));
        }
        System.out.println("In " + iterations + " iterations, " + uniquePasswords.size() + " unique passwords were generated.");
        if (uniquePasswords.size() < iterations) {
            System.out.println("COLLISION DETECTED! Entropy is significantly reduced.");
        }

        System.out.println("\nConclusion:");
        System.out.println("The use of 'new String(byte[])' and 'String.getBytes()' with default charset (likely UTF-8)");
        System.out.println("causes significant entropy loss because invalid byte sequences are mapped to the same");
        System.out.println("replacement character. This makes the 'master password' much easier to brute-force");
        System.out.println("or might even lead to predictable passwords.");
    }
}
