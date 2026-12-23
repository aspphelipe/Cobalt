package com.github.auties00.cobalt.wire.stanza.iq.md;

import com.github.auties00.cobalt.meta.annotation.WhatsAppMobileClass;
import com.github.auties00.cobalt.meta.model.WhatsAppMobilePlatform;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.github.auties00.cobalt.wire.stanza.iq.IqStanza;

import java.util.Objects;

/**
 * Builds the primary-side {@code pair-device} IQ that authorizes a companion device.
 *
 * <p>This request carries the QR reference, the companion server authentication public key, the
 * HMAC-wrapped signed device identity, the signed key index list and the companion nonce key. The
 * relay validates the payload and creates the companion device record.
 */
@WhatsAppMobileClass(className = "CompanionDeviceQrHandler", platform = WhatsAppMobilePlatform.ANDROID)
public final class IqPairDeviceRequest implements IqStanza.Request {
    /**
     * Holds the pairing reference bytes echoed from the companion.
     */
    private final byte[] ref;

    /**
     * Holds the base64-encoded companion server authentication public key.
     */
    private final String pubKeyBase64;

    /**
     * Holds the serialized {@code ADVSignedDeviceIdentityHMAC} payload.
     */
    private final byte[] deviceIdentity;

    /**
     * Holds the serialized {@code ADVSignedKeyIndexList} payload.
     */
    private final byte[] signedKeyIndexList;

    /**
     * Holds the Unix-seconds timestamp embedded in the identity and key index list.
     */
    private final long timestamp;

    /**
     * Holds the derived nonce key placed inside the {@code pem} child.
     */
    private final byte[] pemSecret;

    /**
     * Constructs a pair-device request from its protocol fields.
     *
     * @param ref                 the pairing reference bytes
     * @param pubKeyBase64        the base64 companion server authentication public key
     * @param deviceIdentity      the HMAC-wrapped signed device identity bytes
     * @param signedKeyIndexList  the signed key index list bytes
     * @param timestamp           the Unix-seconds timestamp
     * @param pemSecret           the derived nonce key bytes
     * @throws NullPointerException if any array or {@code pubKeyBase64} is {@code null}
     */
    public IqPairDeviceRequest(byte[] ref, String pubKeyBase64, byte[] deviceIdentity,
                               byte[] signedKeyIndexList, long timestamp, byte[] pemSecret) {
        this.ref = Objects.requireNonNull(ref, "ref cannot be null");
        this.pubKeyBase64 = Objects.requireNonNull(pubKeyBase64, "pubKeyBase64 cannot be null");
        this.deviceIdentity = Objects.requireNonNull(deviceIdentity, "deviceIdentity cannot be null");
        this.signedKeyIndexList = Objects.requireNonNull(signedKeyIndexList, "signedKeyIndexList cannot be null");
        this.timestamp = timestamp;
        this.pemSecret = Objects.requireNonNull(pemSecret, "pemSecret cannot be null");
    }

    /**
     * Returns the pairing reference bytes.
     *
     * @return the pairing reference bytes, never {@code null}
     */
    public byte[] ref() {
        return ref;
    }

    /**
     * Returns the base64 companion server authentication public key.
     *
     * @return the base64 public key, never {@code null}
     */
    public String pubKeyBase64() {
        return pubKeyBase64;
    }

    /**
     * Returns the serialized HMAC-wrapped signed device identity.
     *
     * @return the device identity bytes, never {@code null}
     */
    public byte[] deviceIdentity() {
        return deviceIdentity;
    }

    /**
     * Returns the serialized signed key index list.
     *
     * @return the signed key index list bytes, never {@code null}
     */
    public byte[] signedKeyIndexList() {
        return signedKeyIndexList;
    }

    /**
     * Returns the Unix-seconds timestamp embedded in the payload.
     *
     * @return the timestamp in seconds
     */
    public long timestamp() {
        return timestamp;
    }

    /**
     * Returns the derived nonce key bytes.
     *
     * @return the nonce key bytes, never {@code null}
     */
    public byte[] pemSecret() {
        return pemSecret;
    }

    /**
     * {@inheritDoc}
     *
     * <p>Produces an {@code <iq xmlns="md" type="set">} envelope addressed to
     * {@link Jid#userServer()} containing the {@code <pair-device>} payload.
     *
     * @return the stanza builder carrying the pair-device IQ
     */
    @Override
    public StanzaBuilder toStanza() {
        var innerPem = new StanzaBuilder().description("pem").content(pemSecret).build();
        var ttl = new StanzaBuilder().description("ttl").attribute("ts_s", 432000).build();
        var keyId = new StanzaBuilder().description("key_id").content(1).build();
        var pem = new StanzaBuilder().description("pem")
                .attribute("version", 1)
                .attribute("algorithm", "rsa2048")
                .content(innerPem, ttl, keyId)
                .build();
        var pairDevice = new StanzaBuilder().description("pair-device")
                .content(new StanzaBuilder().description("ref").content(ref).build(),
                        new StanzaBuilder().description("pub-key").content(pubKeyBase64).build(),
                        new StanzaBuilder().description("device-identity").content(deviceIdentity).build(),
                        new StanzaBuilder().description("key-index-list").attribute("ts", timestamp).content(signedKeyIndexList).build(),
                        pem,
                        new StanzaBuilder().description("companion_qr_origin_source").content(1).build())
                .build();
        return new StanzaBuilder().description("iq")
                .attribute("xmlns", "md")
                .attribute("to", Jid.userServer())
                .attribute("type", "set")
                .content(pairDevice);
    }
}
