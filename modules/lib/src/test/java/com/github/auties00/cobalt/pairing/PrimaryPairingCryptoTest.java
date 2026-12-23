package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.wire.core.util.DataUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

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
