package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientType;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.stanza.model.Stanza;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStore;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStoreFactory;
import com.github.auties00.cobalt.wire.core.jid.Jid;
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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class LivePrimaryPairingServiceTest {
    private static final Jid COMPANION_JID = Jid.of("5511999999999:2@s.whatsapp.net");
    private static final String CODE = "12345678";
    private static final String BUNDLE_INFO = "link_code_pairing_key_bundle_encryption_key";

    @Test
    @DisplayName("links a companion from a QR payload and records it")
    void linksByQr() throws Exception {
        var store = mobileStore();
        var linked = new ArrayList<LinkedCompanion>();
        var calls = new ArrayList<String>();
        PrimaryPairingExchange exchange = (builder, timeout) -> {
            calls.add("pair-device");
            assertTrue(builder.build().getChild("pair-device").isPresent());
            return successDevice();
        };
        var service = new LivePrimaryPairingService(store, exchange, linked::add, request -> {});
        var qr = String.join(",", "2@REF", b64(new byte[32]), b64(DataUtils.randomByteArray(32)),
                b64(DataUtils.randomByteArray(32)), "e");

        var result = service.linkByQr(qr);

        assertEquals(new LinkedCompanionLinkResult(COMPANION_JID, 2, 1), result);
        assertEquals(List.of("pair-device"), calls);
        assertEquals(List.of(new LinkedCompanion(COMPANION_JID, 2, 1)), linked);
        assertTrue(store.accountStore().primaryAdvRawId().isPresent());
        assertEquals(1, store.accountStore().primaryAdvKeyIndex().getAsInt());
        assertEquals(List.of(new LinkedCompanion(COMPANION_JID, 2, 1)), PrimaryPairingDevices.list(store));
    }

    @Test
    @DisplayName("links a companion from a pairing code after the companion finish notification")
    void linksByPairingCode() throws Exception {
        var store = mobileStore();
        var ref = DataUtils.randomByteArray(16);
        var companionEphemeral = SignalIdentityKeyPair.random();
        var companionIdentity = SignalIdentityKeyPair.random();
        var companionServerAuth = DataUtils.randomByteArray(32);
        var wrappedCompanionEphemeral = wrapUnderCode(CODE, companionEphemeral.publicKey().toEncodedPoint());
        var hello = companionHello(ref, wrappedCompanionEphemeral, companionServerAuth);

        var calls = new ArrayList<String>();
        var linked = new ArrayList<LinkedCompanion>();
        var holder = new LivePrimaryPairingService[1];
        PrimaryPairingExchange exchange = (builder, timeout) -> {
            var request = builder.build();
            if (request.getChild("pair-device").isPresent()) {
                calls.add("pair-device");
                return successDevice();
            }
            calls.add("primary_hello");
            try {
                var reg = request.getChild("link_code_companion_reg").orElseThrow();
                var wrappedPrimary = childBytes(reg, "link_code_pairing_wrapped_primary_ephemeral_pub");
                var primaryIdentityPub = childBytes(reg, "primary_identity_pub");
                var primaryEphemeralPub = PrimaryPairingCrypto.unwrapCompanionEphemeralPub(CODE, wrappedPrimary);
                var ephemeralShared = Curve25519.sharedKey(companionEphemeral.privateKey().toEncodedPoint(), primaryEphemeralPub);
                var bundle = DataUtils.concatByteArrays(companionIdentity.publicKey().toEncodedPoint(),
                        primaryIdentityPub, DataUtils.randomByteArray(32));
                var wrappedBundle = wrapBundle(ephemeralShared, bundle);
                holder[0].handleCompanionFinish(companionFinish(ref, wrappedBundle,
                        companionIdentity.publicKey().toEncodedPoint()));
            } catch (GeneralSecurityException exception) {
                throw new IllegalStateException(exception);
            }
            return new StanzaBuilder().description("iq").attribute("type", "result").build();
        };
        holder[0] = new LivePrimaryPairingService(store, exchange, linked::add, request -> {});
        holder[0].handleCompanionHello(hello);
        assertTrue(holder[0].pendingRequest().isPresent());

        var result = holder[0].linkByPairingCode("1234-5678");

        assertEquals(COMPANION_JID, result.jid());
        assertEquals(List.of("primary_hello", "pair-device"), calls);
        assertEquals(List.of(new LinkedCompanion(COMPANION_JID, 2, 1)), linked);
        assertTrue(holder[0].pendingRequest().isEmpty());
    }

    @Test
    @DisplayName("rejects a pairing code when no companion request is pending")
    void rejectsWithoutPending() throws Exception {
        var service = new LivePrimaryPairingService(mobileStore(), assertDoesNotCallExchange(), c -> {}, r -> {});
        assertThrows(WhatsAppCompanionLinkException.NoPendingRequest.class, () -> service.linkByPairingCode(CODE));
    }

    private static PrimaryPairingExchange assertDoesNotCallExchange() {
        return (builder, timeout) -> {
            throw new AssertionError("exchange must not be called");
        };
    }

    private static LinkedWhatsAppStore mobileStore() throws IOException {
        var store = LinkedWhatsAppStoreFactory.temporary()
                .create(LinkedWhatsAppClientType.MOBILE, UUID.randomUUID());
        store.accountStore().setRegistered(true).setJid(Jid.of(5511999999999L));
        return store;
    }

    private static Stanza successDevice() {
        var device = new StanzaBuilder().description("device").attribute("jid", "5511999999999:2@s.whatsapp.net").build();
        return new StanzaBuilder().description("iq").attribute("type", "result").content(device).build();
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static byte[] childBytes(Stanza parent, String name) {
        return parent.getChild(name).flatMap(Stanza::toContentBytes).orElseThrow();
    }

    private static Stanza child(String name, byte[] content) {
        return new StanzaBuilder().description(name).content(content).build();
    }

    private static byte[] wrapUnderCode(String code, byte[] publicKey) throws GeneralSecurityException {
        var salt = DataUtils.randomByteArray(PrimaryPairingCrypto.SALT_LENGTH);
        var iv = DataUtils.randomByteArray(PrimaryPairingCrypto.CTR_IV_LENGTH);
        var cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, PrimaryPairingCrypto.derivePairingKey(code, salt), new IvParameterSpec(iv));
        return DataUtils.concatByteArrays(salt, iv, cipher.doFinal(publicKey));
    }

    private static byte[] wrapBundle(byte[] ephemeralShared, byte[] bundle) throws GeneralSecurityException {
        var salt = DataUtils.randomByteArray(PrimaryPairingCrypto.SALT_LENGTH);
        var nonce = DataUtils.randomByteArray(PrimaryPairingCrypto.GCM_NONCE_LENGTH);
        var key = KDF.getInstance("HKDF-SHA256").deriveData(HKDFParameterSpec.ofExtract()
                .addIKM(ephemeralShared)
                .addSalt(salt)
                .thenExpand(BUNDLE_INFO.getBytes(StandardCharsets.US_ASCII), PrimaryPairingCrypto.KEY_LENGTH));
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return DataUtils.concatByteArrays(salt, nonce, cipher.doFinal(bundle));
    }

    private static Stanza companionHello(byte[] ref, byte[] wrappedCompanionEphemeral, byte[] serverAuth) {
        var reg = new StanzaBuilder().description("link_code_companion_reg")
                .attribute("stage", "companion_hello")
                .content(child("link_code_pairing_wrapped_companion_ephemeral_pub", wrappedCompanionEphemeral),
                        child("companion_server_auth_key_pub", serverAuth),
                        child("link_code_pairing_ref", ref),
                        child("companion_platform_id", "1".getBytes(StandardCharsets.UTF_8)),
                        child("companion_platform_display", "Chrome".getBytes(StandardCharsets.UTF_8)))
                .build();
        return new StanzaBuilder().description("notification")
                .attribute("id", "hello-1")
                .attribute("type", "link_code_companion_reg")
                .content(reg)
                .build();
    }

    private static Stanza companionFinish(byte[] ref, byte[] wrappedBundle, byte[] companionIdentityPub) {
        var reg = new StanzaBuilder().description("link_code_companion_reg")
                .attribute("stage", "companion_finish")
                .content(child("link_code_pairing_wrapped_key_bundle", wrappedBundle),
                        child("companion_identity_public", companionIdentityPub),
                        child("link_code_pairing_ref", ref))
                .build();
        return new StanzaBuilder().description("notification")
                .attribute("id", "finish-1")
                .attribute("type", "link_code_companion_reg")
                .content(reg)
                .build();
    }
}
