package com.github.auties00.cobalt.wire.stanza.smax.mdcompanion;

import com.github.auties00.cobalt.stanza.model.Stanza;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

/**
 * Models the primary-side {@code companion_hello} notification delivered for the link-code flow.
 *
 * <p>The notification tells the primary that a companion started a pairing-code request and carries
 * the wrapped companion ephemeral public key, the companion server authentication key, the pairing
 * reference and the companion platform labels.
 */
public final class SmaxMdCompanionHelloNotifyPrimaryResponse {
    /**
     * Holds the notification id attribute.
     */
    private final String notificationId;

    /**
     * Holds the wrapped companion ephemeral public key bytes.
     */
    private final byte[] wrappedCompanionEphemeralPub;

    /**
     * Holds the companion server authentication public key bytes.
     */
    private final byte[] companionServerAuthKeyPub;

    /**
     * Holds the pairing reference bytes.
     */
    private final byte[] linkCodePairingRef;

    /**
     * Holds the companion platform identifier.
     */
    private final String companionPlatformId;

    /**
     * Holds the companion platform display label.
     */
    private final String companionPlatformDisplay;

    /**
     * Constructs a parsed companion_hello notification.
     *
     * @param notificationId                    the notification id
     * @param wrappedCompanionEphemeralPub      the wrapped companion ephemeral public key bytes
     * @param companionServerAuthKeyPub         the companion server authentication public key bytes
     * @param linkCodePairingRef                the pairing reference bytes
     * @param companionPlatformId               the companion platform identifier
     * @param companionPlatformDisplay          the companion platform display label
     * @throws NullPointerException if any argument is {@code null}
     */
    public SmaxMdCompanionHelloNotifyPrimaryResponse(String notificationId,
                                                     byte[] wrappedCompanionEphemeralPub,
                                                     byte[] companionServerAuthKeyPub,
                                                     byte[] linkCodePairingRef,
                                                     String companionPlatformId,
                                                     String companionPlatformDisplay) {
        this.notificationId = Objects.requireNonNull(notificationId, "notificationId cannot be null");
        this.wrappedCompanionEphemeralPub = Objects.requireNonNull(wrappedCompanionEphemeralPub, "wrappedCompanionEphemeralPub cannot be null");
        this.companionServerAuthKeyPub = Objects.requireNonNull(companionServerAuthKeyPub, "companionServerAuthKeyPub cannot be null");
        this.linkCodePairingRef = Objects.requireNonNull(linkCodePairingRef, "linkCodePairingRef cannot be null");
        this.companionPlatformId = Objects.requireNonNull(companionPlatformId, "companionPlatformId cannot be null");
        this.companionPlatformDisplay = Objects.requireNonNull(companionPlatformDisplay, "companionPlatformDisplay cannot be null");
    }

    /**
     * Parses a companion_hello notification stanza.
     *
     * @param stanza the inbound notification stanza
     * @return the parsed model, or empty when the stanza is not a complete companion_hello notification
     * @throws NullPointerException if {@code stanza} is {@code null}
     */
    public static Optional<SmaxMdCompanionHelloNotifyPrimaryResponse> of(Stanza stanza) {
        Objects.requireNonNull(stanza, "stanza cannot be null");
        if (!stanza.hasAttribute("type", "link_code_companion_reg")) {
            return Optional.empty();
        }
        var reg = stanza.getChild("link_code_companion_reg").orElse(null);
        if (reg == null || !reg.hasAttribute("stage", "companion_hello")) {
            return Optional.empty();
        }
        var wrapped = childBytes(reg, "link_code_pairing_wrapped_companion_ephemeral_pub").orElse(null);
        var authKey = childBytes(reg, "companion_server_auth_key_pub").orElse(null);
        var ref = childBytes(reg, "link_code_pairing_ref").orElse(null);
        var platformId = childString(reg, "companion_platform_id").orElse(null);
        var platformDisplay = childString(reg, "companion_platform_display").orElse(null);
        if (wrapped == null || authKey == null || ref == null || platformId == null || platformDisplay == null) {
            return Optional.empty();
        }
        var notificationId = stanza.getAttributeAsString("id", "");
        return Optional.of(new SmaxMdCompanionHelloNotifyPrimaryResponse(
                notificationId, wrapped, authKey, ref, platformId, platformDisplay));
    }

    /**
     * Returns the notification id.
     *
     * @return the notification id, never {@code null}
     */
    public String notificationId() {
        return notificationId;
    }

    /**
     * Returns the wrapped companion ephemeral public key bytes.
     *
     * @return the wrapped key bytes, never {@code null}
     */
    public byte[] wrappedCompanionEphemeralPub() {
        return wrappedCompanionEphemeralPub;
    }

    /**
     * Returns the companion server authentication public key bytes.
     *
     * @return the server authentication key bytes, never {@code null}
     */
    public byte[] companionServerAuthKeyPub() {
        return companionServerAuthKeyPub;
    }

    /**
     * Returns the pairing reference bytes.
     *
     * @return the pairing reference bytes, never {@code null}
     */
    public byte[] linkCodePairingRef() {
        return linkCodePairingRef;
    }

    /**
     * Returns the companion platform identifier.
     *
     * @return the platform identifier, never {@code null}
     */
    public String companionPlatformId() {
        return companionPlatformId;
    }

    /**
     * Returns the companion platform display label.
     *
     * @return the platform display label, never {@code null}
     */
    public String companionPlatformDisplay() {
        return companionPlatformDisplay;
    }

    /**
     * Reads a child element's content as bytes.
     *
     * @param parent the parent stanza
     * @param name   the child description
     * @return the content bytes, or empty when absent or blank
     */
    private static Optional<byte[]> childBytes(Stanza parent, String name) {
        return parent.getChild(name)
                .flatMap(Stanza::toContentBytes)
                .filter(bytes -> bytes.length > 0);
    }

    /**
     * Reads a child element's content as UTF-8 text.
     *
     * @param parent the parent stanza
     * @param name   the child description
     * @return the content text, or empty when absent or blank
     */
    private static Optional<String> childString(Stanza parent, String name) {
        return parent.getChild(name)
                .flatMap(Stanza::toContentBytes)
                .filter(bytes -> bytes.length > 0)
                .map(bytes -> new String(bytes, StandardCharsets.UTF_8));
    }
}
