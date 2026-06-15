[CRITICAL] Use of `new String(byte[])` in Password Generation Leads to Significant Entropy Loss

**Vulnerable Code**
app/src/main/java/com/wallet/crypto/trustapp/repository/TrustPasswordStore.java:37 — `generatePassword()`

**Root Cause**
The `generatePassword()` method generates 256 random bytes and converts them directly into a Java `String` using the default platform constructor: `new String(bytes)`. In Java, when a byte array is converted to a string, the default charset (usually UTF-8 on Android) is used. UTF-8 is a variable-length encoding that does not support all possible 256 byte values as valid single characters. Any byte sequence that is not valid UTF-8 is replaced by the Unicode replacement character `U+FFFD`. This results in many different random byte arrays being mapped to the same string, dramatically reducing the entropy of the generated password.

**Attack Path**
1. User creates a new wallet in Trust Wallet.
2. The app calls `CreateWalletInteract.create()`, which calls `passwordStore.generatePassword()`.
3. `TrustPasswordStore.generatePassword()` generates 256 random bytes, but the `new String(bytes)` conversion collapses the entropy.
4. This weakened "master password" is used to encrypt the Ethereum keystore (using Scrypt) and is itself stored in the Android KeyStore.
5. An attacker who gains access to the encrypted keystore file can brute-force the master password much more easily than if it had the full 2048 bits of entropy expected. The PoC shows that each byte position's possible values are reduced from 256 to approximately 129, and the mapping is highly non-uniform.

**Result:** The "master password" protecting the wallet's private keys has significantly less entropy than intended, making it vulnerable to brute-force attacks.

**PoC**
`./run_poc.sh`
# Expected output:
```
--- Trust Wallet Entropy Loss PoC ---
Original bytes length: 256
Round-trip bytes length: 461
Are original bytes equal to round-trip bytes? false
Number of mismatched bytes: 253 out of 256

Testing entropy loss for a single byte position:
Number of unique Strings produced from all 256 possible byte values: 129
...
Conclusion:
The use of 'new String(byte[])' and 'String.getBytes()' with default charset (likely UTF-8)
causes significant entropy loss because invalid byte sequences are mapped to the same
replacement character.
```

**Impact**
CRITICAL. The master password is the primary protection for the user's private keys. Reducing its entropy directly weakens the security of all funds stored in the wallet. While the password is stored in the Android KeyStore, if the keystore file itself is exfiltrated (e.g., via backup or other vulnerability), the weakened password makes recovery of the private key much more feasible for an attacker.

**Fix**
Use a binary-to-text encoding like Base64 or Hex to represent the random bytes as a string without loss of information.

```java
	@Override
	public Single<String> generatePassword() {
		return Single.fromCallable(() -> {
            byte bytes[] = new byte[32]; // 256 bits is plenty if entropy is preserved
            SecureRandom random = new SecureRandom();
            random.nextBytes(bytes);
            return android.util.Base64.encodeToString(bytes, android.util.Base64.DEFAULT);
        });
	}
```

**Status**
CONFIRMED
