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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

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

    @Test
    @DisplayName("a superseding companion hello fails the in-flight pairing-code ceremony with Expired")
    void supersedingHelloFailsInFlightCeremony() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        PrimaryPairingExchange exchange = (builder, timeout) -> {
            entered.countDown();
            awaitQuietly(release);
            return okResult();
        };
        var service = new LivePrimaryPairingService(mobileStore(), exchange, c -> {}, r -> {});
        pendingHello(service, DataUtils.randomByteArray(16));

        var executor = Executors.newVirtualThreadPerTaskExecutor();
        try {
            var inFlight = executor.submit(() -> service.linkByPairingCode(CODE));
            assertTrue(entered.await(10, TimeUnit.SECONDS));
            pendingHello(service, DataUtils.randomByteArray(16));
            release.countDown();

            var error = assertThrows(ExecutionException.class, () -> inFlight.get(10, TimeUnit.SECONDS));
            assertInstanceOf(WhatsAppCompanionLinkException.Expired.class, error.getCause());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    @DisplayName("a second ceremony fails with AlreadyInProgress while one is running")
    void rejectsConcurrentCeremony() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        PrimaryPairingExchange exchange = (builder, timeout) -> {
            entered.countDown();
            awaitQuietly(release);
            return successDevice();
        };
        var service = new LivePrimaryPairingService(mobileStore(), exchange, c -> {}, r -> {});
        var qr = validQr();

        var executor = Executors.newVirtualThreadPerTaskExecutor();
        try {
            var first = executor.submit(() -> service.linkByQr(qr));
            assertTrue(entered.await(10, TimeUnit.SECONDS));
            assertThrows(WhatsAppCompanionLinkException.AlreadyInProgress.class, () -> service.linkByQr(qr));
            release.countDown();
            assertEquals(COMPANION_JID, first.get(10, TimeUnit.SECONDS).jid());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    @DisplayName("reports UnsupportedClient for a web store and for an unregistered mobile store")
    void rejectsWhenDisabled() throws Exception {
        var web = LinkedWhatsAppStoreFactory.temporary().create(LinkedWhatsAppClientType.WEB, UUID.randomUUID());
        var webService = new LivePrimaryPairingService(web, assertDoesNotCallExchange(), c -> {}, r -> {});
        assertFalse(webService.isEnabled());
        assertThrows(WhatsAppCompanionLinkException.UnsupportedClient.class, () -> webService.linkByQr(validQr()));

        var unregistered = mobileStore();
        unregistered.accountStore().setRegistered(false);
        var unregisteredService = new LivePrimaryPairingService(unregistered, assertDoesNotCallExchange(), c -> {}, r -> {});
        assertFalse(unregisteredService.isEnabled());
        assertThrows(WhatsAppCompanionLinkException.UnsupportedClient.class,
                () -> unregisteredService.linkByPairingCode(CODE));
    }

    @Test
    @DisplayName("maps a pair-device error reply to ServerRejected with its code")
    void mapsPairDeviceErrorToServerRejected() throws Exception {
        var service = new LivePrimaryPairingService(mobileStore(), (builder, timeout) -> errorIq(465, "restricted"),
                c -> {}, r -> {});
        var error = assertThrows(WhatsAppCompanionLinkException.ServerRejected.class, () -> service.linkByQr(validQr()));
        assertEquals(465, error.code());
    }

    @Test
    @DisplayName("maps a primary-hello error reply to ServerRejected with its code")
    void mapsPrimaryHelloErrorToServerRejected() throws Exception {
        PrimaryPairingExchange exchange = (builder, timeout) -> errorIq(465, "restricted");
        var service = new LivePrimaryPairingService(mobileStore(), exchange, c -> {}, r -> {});
        pendingHello(service, DataUtils.randomByteArray(16));
        var error = assertThrows(WhatsAppCompanionLinkException.ServerRejected.class, () -> service.linkByPairingCode(CODE));
        assertEquals(465, error.code());
    }

    @Test
    @DisplayName("maps a missing exchange response to Timeout")
    void mapsMissingResponseToTimeout() throws Exception {
        var service = new LivePrimaryPairingService(mobileStore(), (builder, timeout) -> null, c -> {}, r -> {});
        assertThrows(WhatsAppCompanionLinkException.Timeout.class, () -> service.linkByQr(validQr()));
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            assertTrue(latch.await(10, TimeUnit.SECONDS));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(exception);
        }
    }

    private static String validQr() {
        return String.join(",", "2@REF", b64(new byte[32]), b64(DataUtils.randomByteArray(32)),
                b64(DataUtils.randomByteArray(32)), "e");
    }

    private static Stanza okResult() {
        return new StanzaBuilder().description("iq").attribute("type", "result").build();
    }

    private static Stanza errorIq(int code, String text) {
        var error = new StanzaBuilder().description("error")
                .attribute("code", code)
                .attribute("text", text)
                .build();
        return new StanzaBuilder().description("iq").attribute("type", "error").content(error).build();
    }

    private static void pendingHello(LivePrimaryPairingService service, byte[] ref) throws GeneralSecurityException {
        var companionEphemeral = SignalIdentityKeyPair.random();
        service.handleCompanionHello(companionHello(ref,
                wrapUnderCode(CODE, companionEphemeral.publicKey().toEncodedPoint()),
                DataUtils.randomByteArray(32)));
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
