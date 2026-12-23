package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientType;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.exception.linked.WhatsAppSessionException;
import com.github.auties00.cobalt.exception.linked.WhatsAppStreamException;
import com.github.auties00.cobalt.stanza.model.Stanza;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStore;
import com.github.auties00.cobalt.wire.core.util.DataUtils;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPairDeviceRequest;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPairDeviceResponse;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPrimaryHelloRequest;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPrimaryHelloResponse;
import com.github.auties00.cobalt.wire.stanza.smax.mdcompanion.SmaxMdCompanionFinishNotifyPrimaryResponse;
import com.github.auties00.cobalt.wire.stanza.smax.mdcompanion.SmaxMdCompanionHelloNotifyPrimaryResponse;
import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Links companion devices to a registered primary (mobile) account.
 *
 * <p>The QR flow parses the scanned payload, derives the ADV identity and sends a pair-device
 * request. The pairing-code flow first receives a companion hello notification, then exchanges
 * ephemeral keys with a primary-hello request, waits for the companion finish notification,
 * decrypts the key bundle and finally sends the pair-device request. Only one ceremony runs at a
 * time on an instance, and the pending companion request is cleared when its ceremony ends.
 */
public final class LivePrimaryPairingService implements PrimaryPairingService {
    /**
     * The maximum time to wait for the server to answer a pair-device request.
     */
    private static final Duration PAIR_DEVICE_TIMEOUT = Duration.ofSeconds(32);

    /**
     * The maximum time to wait for the server to answer a primary-hello request and for the
     * companion finish notification.
     */
    private static final Duration PRIMARY_HELLO_TIMEOUT = Duration.ofSeconds(120);

    /**
     * The lifetime of a companion hello notification before it is treated as expired.
     */
    private static final Duration COMPANION_HELLO_TTL = Duration.ofSeconds(360);

    /**
     * The length in bytes of Curve25519 public keys, shared secrets and the ADV secret.
     */
    private static final int KEY_LENGTH = 32;

    /**
     * The length in bytes of the HKDF salt used to derive the pair-device PEM secret.
     */
    private static final int PEM_SECRET_LENGTH = 32;

    /**
     * The HKDF info string used to derive the pair-device PEM secret.
     */
    private static final byte[] PEM_SECRET_INFO =
            "Canonical Ent Companion Nonce Encrypt".getBytes(StandardCharsets.US_ASCII);

    /**
     * The offset of the random value inside the decrypted key bundle, after both identity keys.
     */
    private static final int RANDOM_OFFSET = 2 * KEY_LENGTH;

    /**
     * The HKDF info string used to derive the key bundle encryption key.
     */
    private static final String BUNDLE_ENCRYPTION_INFO = "link_code_pairing_key_bundle_encryption_key";

    /**
     * The store holding the primary identity, account state and device lists.
     */
    private final LinkedWhatsAppStore store;

    /**
     * The transport used to send requests and wait for their responses.
     */
    private final PrimaryPairingExchange exchange;

    /**
     * The callback invoked with each companion successfully linked by this service.
     */
    private final Consumer<LinkedCompanion> onCompanionLinked;

    /**
     * The callback invoked when a companion hello notification becomes the pending request.
     */
    private final Consumer<LinkedCompanionPairingRequest> onPairingRequested;

    /**
     * The monitor that guards {@link #linking} and {@link #pending}.
     */
    private final Object lock = new Object();

    /**
     * Whether a linking ceremony is currently running, guarded by {@link #lock}.
     */
    private boolean linking;

    /**
     * The companion hello notification awaiting a pairing code, or {@code null} if none, guarded by
     * {@link #lock}.
     */
    private Pending pending;

    /**
     * Creates a primary pairing service.
     *
     * @param store the linked store of the primary account, not {@code null}
     * @param exchange the transport used to send requests, not {@code null}
     * @param onCompanionLinked the callback invoked with each linked companion, not {@code null}
     * @param onPairingRequested the callback invoked when a companion requests pairing, not {@code null}
     * @throws NullPointerException if any argument is {@code null}
     */
    public LivePrimaryPairingService(LinkedWhatsAppStore store, PrimaryPairingExchange exchange,
                                     Consumer<LinkedCompanion> onCompanionLinked,
                                     Consumer<LinkedCompanionPairingRequest> onPairingRequested) {
        this.store = Objects.requireNonNull(store, "store must not be null");
        this.exchange = Objects.requireNonNull(exchange, "exchange must not be null");
        this.onCompanionLinked = Objects.requireNonNull(onCompanionLinked, "onCompanionLinked must not be null");
        this.onPairingRequested = Objects.requireNonNull(onPairingRequested, "onPairingRequested must not be null");
    }

    /**
     * {@inheritDoc}
     *
     * <p>This implementation reports enabled when the account is a registered mobile client.
     */
    @Override
    public boolean isEnabled() {
        return store.accountStore().clientType() == LinkedWhatsAppClientType.MOBILE
                && store.accountStore().registered();
    }

    /**
     * {@inheritDoc}
     *
     * <p>The payload's reference is sent as UTF-8 bytes and its noise public key is sent base64
     * encoded. The linked companion is reported through the constructor callback before this method
     * returns.
     */
    @Override
    public LinkedCompanionLinkResult linkByQr(String qr) {
        requireEnabled();
        var payload = PrimaryLinkingQrPayload.parse(qr);
        var ref = payload.ref().getBytes(StandardCharsets.UTF_8);
        var pubKeyBase64 = Base64.getEncoder().encodeToString(payload.noisePublicKey());
        return runPairing(() -> {
            var result = performPairDevice(ref, pubKeyBase64, payload.noisePublicKey(),
                    payload.identityPublicKey(), payload.advSecret());
            onCompanionLinked.accept(new LinkedCompanion(result.jid(), result.deviceId(), result.keyIndex()));
            return result;
        });
    }

    /**
     * {@inheritDoc}
     *
     * <p>A request whose expiry has passed is cleared as a side effect of this call.
     */
    @Override
    public Optional<LinkedCompanionPairingRequest> pendingRequest() {
        synchronized (lock) {
            if (pending == null) {
                return Optional.empty();
            }
            if (Instant.now().isAfter(pending.expiresAt)) {
                pending = null;
                return Optional.empty();
            }
            return Optional.of(new LinkedCompanionPairingRequest(pending.platformId, pending.platformDisplay, pending.expiresAt));
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>The notification supersedes any pending request. The superseded request's finish future is
     * completed exceptionally with {@link WhatsAppCompanionLinkException.Expired}, so a pairing-code
     * ceremony still waiting on it fails at once instead of running until its timeout. The
     * pairing-requested callback is invoked after the lock is released.
     */
    @Override
    public void handleCompanionHello(Stanza notification) {
        var parsed = SmaxMdCompanionHelloNotifyPrimaryResponse.of(notification).orElse(null);
        if (parsed == null) {
            return;
        }
        var expiresAt = Instant.now().plus(COMPANION_HELLO_TTL);
        synchronized (lock) {
            if (pending != null) {
                pending.finish.completeExceptionally(new WhatsAppCompanionLinkException.Expired());
            }
            pending = new Pending(
                    parsed.linkCodePairingRef(),
                    parsed.wrappedCompanionEphemeralPub(),
                    parsed.companionServerAuthKeyPub(),
                    parsed.companionPlatformId(),
                    parsed.companionPlatformDisplay(),
                    expiresAt
            );
        }
        onPairingRequested.accept(new LinkedCompanionPairingRequest(
                parsed.companionPlatformId(), parsed.companionPlatformDisplay(), expiresAt));
    }

    /**
     * {@inheritDoc}
     *
     * <p>The notification completes the finish future of the pending request only when its pairing
     * reference matches that request.
     */
    @Override
    public void handleCompanionFinish(Stanza notification) {
        var parsed = SmaxMdCompanionFinishNotifyPrimaryResponse.of(notification).orElse(null);
        if (parsed == null) {
            return;
        }
        synchronized (lock) {
            if (pending != null && Arrays.equals(pending.ref, parsed.linkCodePairingRef())) {
                pending.finish.complete(parsed);
            }
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>The pending request is consumed by this call whether it succeeds or fails, unless a newer
     * companion hello notification replaced it while the ceremony ran.
     */
    @Override
    public LinkedCompanionLinkResult linkByPairingCode(String code) {
        requireEnabled();
        var normalized = PrimaryPairingCrypto.normalizePairingCode(code);
        Pending current;
        synchronized (lock) {
            if (linking) {
                throw new WhatsAppCompanionLinkException.AlreadyInProgress();
            }
            if (pending == null) {
                throw new WhatsAppCompanionLinkException.NoPendingRequest();
            }
            if (Instant.now().isAfter(pending.expiresAt)) {
                pending = null;
                throw new WhatsAppCompanionLinkException.Expired();
            }
            linking = true;
            current = pending;
        }
        try {
            var primaryKeyPair = store.signalStore().identityKeyPair();
            byte[] ephShared;
            byte[] companionEphemeralPub;
            var primaryEphemeral = SignalIdentityKeyPair.random();
            var primaryEphemeralPub = primaryEphemeral.publicKey().toEncodedPoint();
            try {
                companionEphemeralPub = PrimaryPairingCrypto.unwrapCompanionEphemeralPub(normalized,
                        current.wrappedCompanionEphemeralPub);
                ephShared = Curve25519.sharedKey(primaryEphemeral.privateKey().toEncodedPoint(), companionEphemeralPub);
                var salt = DataUtils.randomByteArray(PrimaryPairingCrypto.SALT_LENGTH);
                var iv = DataUtils.randomByteArray(PrimaryPairingCrypto.CTR_IV_LENGTH);
                var wrappedPrimary = PrimaryPairingCrypto.wrapPrimaryEphemeralPub(normalized, primaryEphemeralPub, salt, iv);
                var helloRequest = new IqPrimaryHelloRequest(wrappedPrimary, primaryKeyPair.publicKey().toEncodedPoint(), current.ref);
                var helloResponse = sendIq(helloRequest.toStanza(), PRIMARY_HELLO_TIMEOUT);
                var helloParsed = IqPrimaryHelloResponse.of(helloResponse)
                        .orElseThrow(() -> new WhatsAppCompanionLinkException.ServerRejected(-1, "Unexpected primary_hello response"));
                if (helloParsed instanceof IqPrimaryHelloResponse.Error error) {
                    throw new WhatsAppCompanionLinkException.ServerRejected(error.code(), error.text());
                }
            } catch (GeneralSecurityException exception) {
                throw new WhatsAppCompanionLinkException.CryptoFailure("Cannot derive pairing keys", exception);
            }

            var finish = awaitFinish(current);
            byte[] advSecret;
            try {
                var plaintext = PrimaryPairingCrypto.unwrapKeyBundle(ephShared, finish.wrappedKeyBundle());
                var bundleCompanionIdentity = Arrays.copyOfRange(plaintext, 0, KEY_LENGTH);
                var bundlePrimaryIdentity = Arrays.copyOfRange(plaintext, KEY_LENGTH, RANDOM_OFFSET);
                var random = Arrays.copyOfRange(plaintext, RANDOM_OFFSET, plaintext.length);
                if (!MessageDigest.isEqual(bundlePrimaryIdentity, primaryKeyPair.publicKey().toEncodedPoint())
                        || !MessageDigest.isEqual(bundleCompanionIdentity, finish.companionIdentityPublic())) {
                    throw new WhatsAppCompanionLinkException.IdentityMismatch();
                }
                var identityShared = Curve25519.sharedKey(primaryKeyPair.privateKey().toEncodedPoint(),
                        finish.companionIdentityPublic());
                advSecret = PrimaryPairingCrypto.deriveAdvSecret(ephShared, identityShared, random);
            } catch (GeneralSecurityException exception) {
                throw new WhatsAppCompanionLinkException.CryptoFailure("Cannot decrypt key bundle", exception);
            }

            var pubKeyBase64 = Base64.getEncoder().encodeToString(current.companionServerAuthKeyPub);
            var result = performPairDevice(current.ref, pubKeyBase64, current.companionServerAuthKeyPub,
                    finish.companionIdentityPublic(), advSecret);
            onCompanionLinked.accept(new LinkedCompanion(result.jid(), result.deviceId(), result.keyIndex()));
            return result;
        } finally {
            synchronized (lock) {
                linking = false;
                if (pending == current) {
                    pending = null;
                }
            }
        }
    }

    /**
     * Waits for the companion finish notification of a pending request.
     *
     * <p>The wait ends at the request expiry, bounded by {@link #PRIMARY_HELLO_TIMEOUT}, and at least
     * one millisecond long.
     *
     * @param current the pending request whose finish future is awaited, not {@code null}
     * @return the finish notification
     * @throws WhatsAppCompanionLinkException the cause recorded on the request when it was superseded,
     *         normally {@link WhatsAppCompanionLinkException.Expired}
     * @throws WhatsAppCompanionLinkException.Timeout if the notification does not arrive in time or the
     *         wait is interrupted
     */
    private SmaxMdCompanionFinishNotifyPrimaryResponse awaitFinish(Pending current) {
        var remainingMillis = Duration.between(Instant.now(), current.expiresAt).toMillis();
        var waitMillis = Math.min(Math.max(1, remainingMillis), PRIMARY_HELLO_TIMEOUT.toMillis());
        try {
            return current.finish.get(waitMillis, TimeUnit.MILLISECONDS);
        } catch (ExecutionException exception) {
            if (exception.getCause() instanceof WhatsAppCompanionLinkException cause) {
                throw cause;
            }
            throw new WhatsAppCompanionLinkException.Timeout();
        } catch (TimeoutException exception) {
            throw new WhatsAppCompanionLinkException.Timeout();
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new WhatsAppCompanionLinkException.Timeout();
        }
    }

    /**
     * Pairs the companion device with a pair-device request and records it on success.
     *
     * <p>The ADV state is advanced, the ADV identity is built and sent in a pair-device request, and
     * the linked companion is recorded in the device list and account state before the result is
     * returned.
     *
     * @param ref the pairing reference, not {@code null}
     * @param pubKeyBase64 the base64 encoded companion public key sent in the request, not {@code null}
     * @param companionNoisePub the companion noise public key used to derive the PEM secret, not {@code null}
     * @param companionIdentity the companion identity public key, not {@code null}
     * @param advSecret the 32-byte ADV secret of the companion, not {@code null}
     * @return the linked companion result
     * @throws WhatsAppCompanionLinkException.InvalidAdvState if the ADV state cannot advance
     * @throws WhatsAppCompanionLinkException.CryptoFailure if a local cryptographic step fails
     * @throws WhatsAppCompanionLinkException.ServerRejected if the server refuses the request or answers unexpectedly
     * @throws WhatsAppCompanionLinkException.Timeout if the server does not answer in time
     */
    private LinkedCompanionLinkResult performPairDevice(byte[] ref, String pubKeyBase64, byte[] companionNoisePub,
                                                        byte[] companionIdentity, byte[] advSecret) {
        var state = PrimaryPairingDevices.nextState(store, Instant.now().getEpochSecond(),
                () -> ThreadLocalRandom.current().nextInt(1, Integer.MAX_VALUE));
        var companionIndexes = PrimaryPairingDevices.list(store).stream()
                .map(LinkedCompanion::keyIndex)
                .filter(index -> index > 0)
                .toList();
        var primaryKeyPair = store.signalStore().identityKeyPair();

        byte[] pemSecret;
        try {
            pemSecret = KDF.getInstance("HKDF-SHA256").deriveData(HKDFParameterSpec.ofExtract()
                    .addIKM(advSecret)
                    .addSalt(companionNoisePub)
                    .thenExpand(PEM_SECRET_INFO, PEM_SECRET_LENGTH));
        } catch (GeneralSecurityException exception) {
            throw new WhatsAppCompanionLinkException.CryptoFailure("Cannot derive pair-device secret", exception);
        }

        PrimaryPairingAdvData adv;
        try {
            adv = PrimaryPairingAdv.build(state.rawId(), Instant.ofEpochSecond(state.timestamp()), state.keyIndex(),
                    companionIndexes, primaryKeyPair, companionIdentity, advSecret);
        } catch (GeneralSecurityException exception) {
            throw new WhatsAppCompanionLinkException.CryptoFailure("Cannot build ADV identity", exception);
        }

        var request = new IqPairDeviceRequest(ref, pubKeyBase64, adv.deviceIdentity(), adv.signedKeyIndexList(),
                adv.timestamp(), pemSecret);
        var response = sendIq(request.toStanza(), PAIR_DEVICE_TIMEOUT);
        var parsed = IqPairDeviceResponse.of(response)
                .orElseThrow(() -> new WhatsAppCompanionLinkException.ServerRejected(-1, "Unexpected pair-device response"));
        if (!(parsed instanceof IqPairDeviceResponse.Success success)) {
            var error = (IqPairDeviceResponse.Error) parsed;
            throw new WhatsAppCompanionLinkException.ServerRejected(error.code(), error.text());
        }

        var companionJid = success.deviceJid();
        var companion = new LinkedCompanion(companionJid, companionJid.device(), state.keyIndex());
        PrimaryPairingDevices.recordLinked(store, companion, state);
        return new LinkedCompanionLinkResult(companionJid, companionJid.device(), state.keyIndex());
    }

    /**
     * Sends a request over the exchange and returns its response.
     *
     * <p>A closed session is reported as not connected, and a stream failure is reported as a
     * timeout, so that callers only see companion-link failures.
     *
     * @param request the request to send, not {@code null}
     * @param timeout the maximum time to wait for the response, not {@code null}
     * @return the non-null response stanza
     * @throws WhatsAppCompanionLinkException.NotConnected if the session is closed
     * @throws WhatsAppCompanionLinkException.Timeout if no response is produced or the stream fails
     */
    private Stanza sendIq(StanzaBuilder request, Duration timeout) {
        Stanza response;
        try {
            response = exchange.exchange(request, timeout);
        } catch (WhatsAppSessionException.Closed exception) {
            throw new WhatsAppCompanionLinkException.NotConnected();
        } catch (WhatsAppStreamException exception) {
            throw new WhatsAppCompanionLinkException.Timeout();
        }
        if (response == null) {
            throw new WhatsAppCompanionLinkException.Timeout();
        }
        return response;
    }

    /**
     * Runs a linking action while holding the single-ceremony flag.
     *
     * @param action the linking action to run, not {@code null}
     * @return the result of the action
     * @throws WhatsAppCompanionLinkException.AlreadyInProgress if another ceremony is running
     */
    private LinkedCompanionLinkResult runPairing(Supplier<LinkedCompanionLinkResult> action) {
        synchronized (lock) {
            if (linking) {
                throw new WhatsAppCompanionLinkException.AlreadyInProgress();
            }
            linking = true;
        }
        try {
            return action.get();
        } finally {
            synchronized (lock) {
                linking = false;
            }
        }
    }

    /**
     * Ensures that companion linking is enabled on this session.
     *
     * @throws WhatsAppCompanionLinkException.UnsupportedClient if {@link #isEnabled()} is {@code false}
     */
    private void requireEnabled() {
        if (!isEnabled()) {
            throw new WhatsAppCompanionLinkException.UnsupportedClient();
        }
    }

    /**
     * A companion hello notification awaiting its pairing code and finish notification.
     *
     * <p>The finish future is completed by {@link LivePrimaryPairingService#handleCompanionFinish(Stanza)}.
     */
    private static final class Pending {
        /**
         * The pairing reference that identifies this ceremony.
         */
        private final byte[] ref;

        /**
         * The companion ephemeral public key wrapped under the pairing code.
         */
        private final byte[] wrappedCompanionEphemeralPub;

        /**
         * The companion server authentication public key.
         */
        private final byte[] companionServerAuthKeyPub;

        /**
         * The platform identifier reported by the companion.
         */
        private final String platformId;

        /**
         * The human readable platform name reported by the companion.
         */
        private final String platformDisplay;

        /**
         * The instant after which this request is no longer valid.
         */
        private final Instant expiresAt;

        /**
         * The future completed when the companion finish notification arrives.
         */
        private final CompletableFuture<SmaxMdCompanionFinishNotifyPrimaryResponse> finish =
                new CompletableFuture<>();

        /**
         * Creates a pending companion request.
         *
         * @param ref the pairing reference
         * @param wrappedCompanionEphemeralPub the wrapped companion ephemeral public key
         * @param companionServerAuthKeyPub the companion server authentication public key
         * @param platformId the platform identifier of the companion
         * @param platformDisplay the display name of the companion platform
         * @param expiresAt the instant after which the request expires
         */
        private Pending(byte[] ref, byte[] wrappedCompanionEphemeralPub, byte[] companionServerAuthKeyPub,
                        String platformId, String platformDisplay, Instant expiresAt) {
            this.ref = ref;
            this.wrappedCompanionEphemeralPub = wrappedCompanionEphemeralPub;
            this.companionServerAuthKeyPub = companionServerAuthKeyPub;
            this.platformId = platformId;
            this.platformDisplay = platformDisplay;
            this.expiresAt = expiresAt;
        }
    }
}
