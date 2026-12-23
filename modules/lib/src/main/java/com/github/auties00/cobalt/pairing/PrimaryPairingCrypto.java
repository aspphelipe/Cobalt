package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.meta.annotation.WhatsAppMobileClass;
import com.github.auties00.cobalt.meta.model.WhatsAppMobilePlatform;
import com.github.auties00.cobalt.wire.core.util.DataUtils;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;

/**
 * Cryptographic helpers for the primary side of the pairing-code companion link flow.
 *
 * <p>Covers pairing-code normalization, the PBKDF2-derived key that wraps ephemeral public keys,
 * unwrapping of the companion ephemeral key and key bundle, and ADV secret derivation.
 */
@WhatsAppMobileClass(className = "CompanionRegWithLinkCodeUtil", platform = WhatsAppMobilePlatform.ANDROID)
final class PrimaryPairingCrypto {
    /**
     * Number of PBKDF2 iterations used to derive the pairing key.
     */
    static final int PBKDF2_ITERATIONS = 131072;

    /**
     * Size in bits of the PBKDF2-derived pairing key.
     */
    static final int PBKDF2_KEY_BITS = 256;

    /**
     * Length in bytes of the PBKDF2 salt.
     */
    static final int SALT_LENGTH = 32;

    /**
     * Length in bytes of the AES-CTR initialization vector.
     */
    static final int CTR_IV_LENGTH = 16;

    /**
     * Length in bytes of the AES-GCM nonce.
     */
    static final int GCM_NONCE_LENGTH = 12;

    /**
     * Length in bytes of keys, public keys and derived secrets.
     */
    static final int KEY_LENGTH = 32;

    /**
     * Length in bytes of the decrypted key bundle (two identity keys plus the random value).
     */
    static final int KEY_BUNDLE_PLAINTEXT_LENGTH = 96;

    /**
     * Alphabet of valid pairing code characters.
     */
    static final String CROCKFORD_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTVWXYZ";

    /**
     * HKDF info string for the key bundle encryption key.
     */
    static final String BUNDLE_ENCRYPTION_INFO = "link_code_pairing_key_bundle_encryption_key";

    /**
     * HKDF info string for the ADV secret.
     */
    static final String ADV_SECRET_INFO = "adv_secret";

    /**
     * Length in characters of a normalized pairing code.
     */
    private static final int CODE_LENGTH = 8;

    /**
     * Length in bits of the AES-GCM authentication tag.
     */
    private static final int GCM_TAG_BITS = 128;

    /**
     * Length in bytes of the AES-GCM authentication tag.
     */
    private static final int GCM_TAG_LENGTH = GCM_TAG_BITS / 8;

    /**
     * Prevents instantiation.
     */
    private PrimaryPairingCrypto() {
    }

    /**
     * Normalizes a user supplied pairing code.
     *
     * <p>Whitespace and hyphens are removed as separators and the remainder is uppercased. Any other
     * character, including non-ASCII letters, is rejected rather than dropped, so the stripped text must
     * be exactly eight ASCII alphanumerics, all of them in {@link #CROCKFORD_ALPHABET} after uppercasing.
     *
     * @param code the raw pairing code, possibly containing separators or lowercase letters
     * @return the normalized eight character code
     * @throws WhatsAppCompanionLinkException.InvalidPairingCode if {@code code} is {@code null},
     *         has the wrong length, contains non-ASCII or non-alphanumeric characters, or contains
     *         characters outside the alphabet
     */
    static String normalizePairingCode(String code) {
        if (code == null) {
            throw new WhatsAppCompanionLinkException.InvalidPairingCode("Pairing code is null");
        }
        var stripped = code.replaceAll("[\\s-]", "");
        if (stripped.length() != CODE_LENGTH) {
            throw new WhatsAppCompanionLinkException.InvalidPairingCode("Pairing code must have " + CODE_LENGTH + " characters");
        }
        if (!stripped.matches("[A-Za-z0-9]+")) {
            throw new WhatsAppCompanionLinkException.InvalidPairingCode("Pairing code contains an invalid character");
        }
        var normalized = stripped.toUpperCase(Locale.ROOT);
        for (var i = 0; i < normalized.length(); i++) {
            if (CROCKFORD_ALPHABET.indexOf(normalized.charAt(i)) < 0) {
                throw new WhatsAppCompanionLinkException.InvalidPairingCode("Pairing code contains an invalid character");
            }
        }
        return normalized;
    }

    /**
     * Derives the AES key that wraps ephemeral public keys from a pairing code.
     *
     * @param normalizedCode the code returned by {@link #normalizePairingCode(String)}
     * @param salt           the PBKDF2 salt
     * @return the derived AES key
     * @throws GeneralSecurityException if PBKDF2 is unavailable or the key derivation fails
     */
    static SecretKey derivePairingKey(String normalizedCode, byte[] salt) throws GeneralSecurityException {
        var spec = new PBEKeySpec(normalizedCode.toCharArray(), salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
        try {
            var raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return new SecretKeySpec(raw, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Decrypts the companion ephemeral public key wrapped under the pairing code.
     *
     * <p>The wrapped layout is {@code salt(32) || iv(16) || ciphertext(32)}.
     *
     * @param normalizedCode the code returned by {@link #normalizePairingCode(String)}
     * @param wrapped        the wrapped companion ephemeral public key
     * @return the 32 byte companion ephemeral public key
     * @throws GeneralSecurityException if the input is too short, decryption fails or the plaintext
     *         length is not {@link #KEY_LENGTH}
     */
    static byte[] unwrapCompanionEphemeralPub(String normalizedCode, byte[] wrapped) throws GeneralSecurityException {
        if (wrapped == null || wrapped.length < SALT_LENGTH + CTR_IV_LENGTH + KEY_LENGTH) {
            throw new GeneralSecurityException("Wrapped companion ephemeral key is too short");
        }
        var salt = Arrays.copyOfRange(wrapped, 0, SALT_LENGTH);
        var iv = Arrays.copyOfRange(wrapped, SALT_LENGTH, SALT_LENGTH + CTR_IV_LENGTH);
        var ciphertext = Arrays.copyOfRange(wrapped, SALT_LENGTH + CTR_IV_LENGTH, wrapped.length);
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, derivePairingKey(normalizedCode, salt), new IvParameterSpec(iv));
        var plaintext = cipher.doFinal(ciphertext);
        if (plaintext.length != KEY_LENGTH) {
            throw new GeneralSecurityException("Unexpected companion ephemeral key length: " + plaintext.length);
        }
        return plaintext;
    }

    /**
     * Encrypts the primary ephemeral public key under the pairing code.
     *
     * @param normalizedCode      the code returned by {@link #normalizePairingCode(String)}
     * @param primaryEphemeralPub the primary ephemeral public key, {@link #KEY_LENGTH} bytes
     * @param salt                the PBKDF2 salt, {@link #SALT_LENGTH} bytes
     * @param iv                  the AES-CTR initialization vector, {@link #CTR_IV_LENGTH} bytes
     * @return {@code salt || iv || ciphertext}
     * @throws GeneralSecurityException if any input has the wrong length, key derivation fails or
     *         encryption fails
     */
    static byte[] wrapPrimaryEphemeralPub(String normalizedCode, byte[] primaryEphemeralPub, byte[] salt, byte[] iv) throws GeneralSecurityException {
        if (primaryEphemeralPub == null || primaryEphemeralPub.length != KEY_LENGTH) {
            throw new GeneralSecurityException("Primary ephemeral public key must be " + KEY_LENGTH + " bytes");
        }
        if (salt == null || salt.length != SALT_LENGTH) {
            throw new GeneralSecurityException("Salt must be " + SALT_LENGTH + " bytes");
        }
        if (iv == null || iv.length != CTR_IV_LENGTH) {
            throw new GeneralSecurityException("IV must be " + CTR_IV_LENGTH + " bytes");
        }
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, derivePairingKey(normalizedCode, salt), new IvParameterSpec(iv));
        var ciphertext = cipher.doFinal(primaryEphemeralPub);
        return DataUtils.concatByteArrays(salt, iv, ciphertext);
    }

    /**
     * Decrypts the companion key bundle.
     *
     * <p>The wrapped layout is {@code hkdfSalt(32) || nonce(12) || ciphertext || tag(16)}; the
     * plaintext is {@code companionIdentity(32) || primaryIdentity(32) || random(32)}.
     *
     * @param ephemeralShared the ephemeral Diffie-Hellman shared secret
     * @param wrappedBundle   the wrapped key bundle
     * @return the 96 byte plaintext bundle
     * @throws GeneralSecurityException if the input is too short, authentication fails or the
     *         plaintext length is not {@link #KEY_BUNDLE_PLAINTEXT_LENGTH}
     */
    static byte[] unwrapKeyBundle(byte[] ephemeralShared, byte[] wrappedBundle) throws GeneralSecurityException {
        if (wrappedBundle == null || wrappedBundle.length < SALT_LENGTH + GCM_NONCE_LENGTH + GCM_TAG_LENGTH) {
            throw new GeneralSecurityException("Wrapped key bundle is too short");
        }
        var salt = Arrays.copyOfRange(wrappedBundle, 0, SALT_LENGTH);
        var nonce = Arrays.copyOfRange(wrappedBundle, SALT_LENGTH, SALT_LENGTH + GCM_NONCE_LENGTH);
        var ciphertext = Arrays.copyOfRange(wrappedBundle, SALT_LENGTH + GCM_NONCE_LENGTH, wrappedBundle.length);
        var params = HKDFParameterSpec.ofExtract()
                .addIKM(ephemeralShared)
                .addSalt(salt)
                .thenExpand(BUNDLE_ENCRYPTION_INFO.getBytes(StandardCharsets.US_ASCII), KEY_LENGTH);
        var key = KDF.getInstance("HKDF-SHA256").deriveData(params);
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
        var plaintext = cipher.doFinal(ciphertext);
        if (plaintext.length != KEY_BUNDLE_PLAINTEXT_LENGTH) {
            throw new GeneralSecurityException("Unexpected key bundle length: " + plaintext.length);
        }
        return plaintext;
    }

    /**
     * Derives the ADV secret from the pairing shared secrets and the bundle random value.
     *
     * @param ephemeralShared the ephemeral Diffie-Hellman shared secret
     * @param identityShared  the identity Diffie-Hellman shared secret
     * @param random          the random value from the key bundle
     * @return the 32 byte ADV secret
     * @throws GeneralSecurityException if HKDF is unavailable or derivation fails
     */
    static byte[] deriveAdvSecret(byte[] ephemeralShared, byte[] identityShared, byte[] random) throws GeneralSecurityException {
        var params = HKDFParameterSpec.ofExtract()
                .addIKM(ephemeralShared)
                .addIKM(identityShared)
                .addIKM(random)
                .thenExpand(ADV_SECRET_INFO.getBytes(StandardCharsets.US_ASCII), KEY_LENGTH);
        return KDF.getInstance("HKDF-SHA256").deriveData(params);
    }

    /**
     * Computes an HMAC-SHA256 tag.
     *
     * @param key  the HMAC key
     * @param data the data to authenticate
     * @return the 32 byte tag
     * @throws GeneralSecurityException if HMAC-SHA256 is unavailable or the key is invalid
     */
    static byte[] hmacSha256(byte[] key, byte[] data) throws GeneralSecurityException {
        var mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }
}
