package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.wire.core.util.DataUtils;
import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("PrimaryPairingCrypto")
class PrimaryPairingCryptoTest {
    @Test
    @DisplayName("normalizes valid codes and rejects invalid ones")
    void normalizesCode() {
        assertEquals("12345678", PrimaryPairingCrypto.normalizePairingCode("1234-5678"));
        assertEquals("ABCDEFGH", PrimaryPairingCrypto.normalizePairingCode(" abcd efgh "));
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode("00000000"));
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode("1234"));
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode(null));
    }

    @Test
    @DisplayName("rejects codes containing non-ASCII characters")
    void rejectsNonAsciiCode() {
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode("ABCDEFG" + (char) 0x00E9 + "H"));
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode("ABCDEFG" + (char) 0x00DF + "H"));
        assertThrows(WhatsAppCompanionLinkException.InvalidPairingCode.class,
                () -> PrimaryPairingCrypto.normalizePairingCode("ABCDEF" + (char) 0x0131 + "G"));
    }

    @Test
    @DisplayName("wraps the primary ephemeral public key with salt and IV prefix")
    void wrapsPrimaryEphemeral() throws Exception {
        var code = "ABCDEFGH";
        var pub = DataUtils.randomByteArray(32);
        var salt = DataUtils.randomByteArray(32);
        var iv = DataUtils.randomByteArray(16);
        var wrapped = PrimaryPairingCrypto.wrapPrimaryEphemeralPub(code, pub, salt, iv);
        assertEquals(32 + 16 + 32, wrapped.length);
        assertArrayEquals(salt, Arrays.copyOfRange(wrapped, 0, 32));
        assertArrayEquals(iv, Arrays.copyOfRange(wrapped, 32, 48));
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, PrimaryPairingCrypto.derivePairingKey(code, salt), new IvParameterSpec(iv));
        assertArrayEquals(pub, cipher.doFinal(Arrays.copyOfRange(wrapped, 48, wrapped.length)));
    }

    @Test
    @DisplayName("rejects wrap inputs with the wrong length")
    void rejectsInvalidWrapInputs() {
        var code = "ABCDEFGH";
        var pub = DataUtils.randomByteArray(32);
        var salt = DataUtils.randomByteArray(32);
        var iv = DataUtils.randomByteArray(16);
        assertThrows(GeneralSecurityException.class,
                () -> PrimaryPairingCrypto.wrapPrimaryEphemeralPub(code, pub, DataUtils.randomByteArray(31), iv));
        assertThrows(GeneralSecurityException.class,
                () -> PrimaryPairingCrypto.wrapPrimaryEphemeralPub(code, pub, salt, DataUtils.randomByteArray(15)));
        assertThrows(GeneralSecurityException.class,
                () -> PrimaryPairingCrypto.wrapPrimaryEphemeralPub(code, DataUtils.randomByteArray(31), salt, iv));
    }

    @Test
    @DisplayName("primary side recovers the companion finish bundle and ADV secret")
    void interoperatesWithCompanionFinish() throws Exception {
        var code = "12345678";
        var primaryEphemeral = SignalIdentityKeyPair.random();
        var companionEphemeral = SignalIdentityKeyPair.random();
        var companionIdentity = SignalIdentityKeyPair.random();
        var primaryIdentity = SignalIdentityKeyPair.random();
        var wrappedPrimary = PrimaryPairingCrypto.wrapPrimaryEphemeralPub(code,
                primaryEphemeral.publicKey().toEncodedPoint(),
                DataUtils.randomByteArray(32), DataUtils.randomByteArray(16));

        var companionFinish = LiveCompanionPairingService.class.getDeclaredMethod("companionFinish",
                String.class, byte[].class, byte[].class, SignalIdentityKeyPair.class, SignalIdentityKeyPair.class);
        companionFinish.setAccessible(true);
        var finish = (CompanionPairingCompanionFinish) companionFinish.invoke(null, code, wrappedPrimary,
                primaryIdentity.publicKey().toEncodedPoint(), companionEphemeral, companionIdentity);

        var ephShared = Curve25519.sharedKey(primaryEphemeral.privateKey().toEncodedPoint(),
                companionEphemeral.publicKey().toEncodedPoint());
        var plaintext = PrimaryPairingCrypto.unwrapKeyBundle(ephShared, finish.linkCodePairingWrappedKeyBundle());
        var companionIdentityPart = Arrays.copyOfRange(plaintext, 0, 32);
        var primaryIdentityPart = Arrays.copyOfRange(plaintext, 32, 64);
        var random = Arrays.copyOfRange(plaintext, 64, 96);
        assertArrayEquals(companionIdentity.publicKey().toEncodedPoint(), companionIdentityPart);
        assertArrayEquals(primaryIdentity.publicKey().toEncodedPoint(), primaryIdentityPart);
        assertArrayEquals(finish.companionIdentityPublic(), companionIdentityPart);

        var identityShared = Curve25519.sharedKey(primaryIdentity.privateKey().toEncodedPoint(),
                companionIdentity.publicKey().toEncodedPoint());
        var derived = PrimaryPairingCrypto.deriveAdvSecret(ephShared, identityShared, random);
        assertArrayEquals(finish.advSecret(), derived);
    }

    @Test
    @DisplayName("rejects truncated companion ephemeral input")
    void rejectsTruncatedCompanionEphemeral() {
        assertThrows(GeneralSecurityException.class,
                () -> PrimaryPairingCrypto.unwrapCompanionEphemeralPub("ABCDEFGH", DataUtils.randomByteArray(79)));
    }

    @Test
    @DisplayName("rejects truncated key bundle input")
    void rejectsTruncatedKeyBundle() {
        assertThrows(GeneralSecurityException.class,
                () -> PrimaryPairingCrypto.unwrapKeyBundle(DataUtils.randomByteArray(32), DataUtils.randomByteArray(59)));
    }

    @Test
    @DisplayName("rejects a key bundle with a tampered GCM tag")
    void rejectsTamperedKeyBundle() throws Exception {
        var ephShared = DataUtils.randomByteArray(32);
        var bundle = DataUtils.randomByteArray(96);
        var bundleSalt = DataUtils.randomByteArray(32);
        var nonce = DataUtils.randomByteArray(12);
        var key = KDF.getInstance("HKDF-SHA256").deriveData(HKDFParameterSpec.ofExtract()
                .addIKM(ephShared)
                .addSalt(bundleSalt)
                .thenExpand("link_code_pairing_key_bundle_encryption_key".getBytes(StandardCharsets.US_ASCII), 32));
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        var wrapped = DataUtils.concatByteArrays(bundleSalt, nonce, cipher.doFinal(bundle));
        wrapped[wrapped.length - 1] ^= 0x01;
        assertThrows(GeneralSecurityException.class, () -> PrimaryPairingCrypto.unwrapKeyBundle(ephShared, wrapped));
    }

    @Test
    @DisplayName("unwraps the companion ephemeral public key")
    void unwrapsCompanionEphemeral() throws Exception {
        var code = "ABCDEFGH";
        var ephemeralPub = DataUtils.randomByteArray(32);
        var salt = DataUtils.randomByteArray(32);
        var iv = DataUtils.randomByteArray(16);
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, PrimaryPairingCrypto.derivePairingKey(code, salt), new IvParameterSpec(iv));
        var wrapped = DataUtils.concatByteArrays(salt, iv, cipher.doFinal(ephemeralPub));
        assertArrayEquals(ephemeralPub, PrimaryPairingCrypto.unwrapCompanionEphemeralPub(code, wrapped));
    }

    @Test
    @DisplayName("unwraps the key bundle and derives the ADV secret")
    void unwrapsKeyBundleAndDerivesAdvSecret() throws Exception {
        var ephShared = DataUtils.randomByteArray(32);
        var identityShared = DataUtils.randomByteArray(32);
        var random = DataUtils.randomByteArray(32);
        var bundle = DataUtils.concatByteArrays(DataUtils.randomByteArray(32), DataUtils.randomByteArray(32), random);
        var bundleSalt = DataUtils.randomByteArray(32);
        var nonce = DataUtils.randomByteArray(12);
        var key = KDF.getInstance("HKDF-SHA256").deriveData(HKDFParameterSpec.ofExtract()
                .addIKM(ephShared)
                .addSalt(bundleSalt)
                .thenExpand("link_code_pairing_key_bundle_encryption_key".getBytes(StandardCharsets.US_ASCII), 32));
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        var wrapped = DataUtils.concatByteArrays(bundleSalt, nonce, cipher.doFinal(bundle));
        assertArrayEquals(bundle, PrimaryPairingCrypto.unwrapKeyBundle(ephShared, wrapped));

        var expected = KDF.getInstance("HKDF-SHA256").deriveData(HKDFParameterSpec.ofExtract()
                .addIKM(ephShared)
                .addIKM(identityShared)
                .addIKM(random)
                .thenExpand("adv_secret".getBytes(StandardCharsets.US_ASCII), 32));
        assertArrayEquals(expected, PrimaryPairingCrypto.deriveAdvSecret(ephShared, identityShared, random));
    }
}
