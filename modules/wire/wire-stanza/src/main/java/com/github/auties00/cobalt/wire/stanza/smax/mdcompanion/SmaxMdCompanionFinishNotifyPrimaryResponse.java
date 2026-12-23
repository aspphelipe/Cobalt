package com.github.auties00.cobalt.wire.stanza.smax.mdcompanion;

import com.github.auties00.cobalt.stanza.model.Stanza;

import java.util.Objects;
import java.util.Optional;

/**
 * Models the primary-side {@code companion_finish} notification delivered for the link-code flow.
 *
 * <p>The notification carries the encrypted key bundle produced by the companion, the companion
 * identity public key and the pairing reference so the primary can finish the handshake and build
 * the {@code pair-device} IQ.
 */
public final class SmaxMdCompanionFinishNotifyPrimaryResponse {
    /**
     * Holds the notification id attribute.
     */
    private final String notificationId;

    /**
     * Holds the wrapped key bundle bytes.
     */
    private final byte[] wrappedKeyBundle;

    /**
     * Holds the companion identity public key bytes.
     */
    private final byte[] companionIdentityPublic;

    /**
     * Holds the pairing reference bytes.
     */
    private final byte[] linkCodePairingRef;

    /**
     * Constructs a parsed companion_finish notification.
     *
     * @param notificationId           the notification id
     * @param wrappedKeyBundle         the wrapped key bundle bytes
     * @param companionIdentityPublic  the companion identity public key bytes
     * @param linkCodePairingRef       the pairing reference bytes
     * @throws NullPointerException if any argument is {@code null}
     */
    public SmaxMdCompanionFinishNotifyPrimaryResponse(String notificationId,
                                                      byte[] wrappedKeyBundle,
                                                      byte[] companionIdentityPublic,
                                                      byte[] linkCodePairingRef) {
        this.notificationId = Objects.requireNonNull(notificationId, "notificationId cannot be null");
        this.wrappedKeyBundle = Objects.requireNonNull(wrappedKeyBundle, "wrappedKeyBundle cannot be null");
        this.companionIdentityPublic = Objects.requireNonNull(companionIdentityPublic, "companionIdentityPublic cannot be null");
        this.linkCodePairingRef = Objects.requireNonNull(linkCodePairingRef, "linkCodePairingRef cannot be null");
    }

    /**
     * Parses a companion_finish notification stanza.
     *
     * @param stanza the inbound notification stanza
     * @return the parsed model, or empty when the stanza is not a complete companion_finish notification
     * @throws NullPointerException if {@code stanza} is {@code null}
     */
    public static Optional<SmaxMdCompanionFinishNotifyPrimaryResponse> of(Stanza stanza) {
        Objects.requireNonNull(stanza, "stanza cannot be null");
        if (!stanza.hasAttribute("type", "link_code_companion_reg")) {
            return Optional.empty();
        }
        var reg = stanza.getChild("link_code_companion_reg").orElse(null);
        if (reg == null || !reg.hasAttribute("stage", "companion_finish")) {
            return Optional.empty();
        }
        var bundle = childBytes(reg, "link_code_pairing_wrapped_key_bundle").orElse(null);
        var identity = childBytes(reg, "companion_identity_public").orElse(null);
        var ref = childBytes(reg, "link_code_pairing_ref").orElse(null);
        if (bundle == null || identity == null || ref == null) {
            return Optional.empty();
        }
        var notificationId = stanza.getAttributeAsString("id", "");
        return Optional.of(new SmaxMdCompanionFinishNotifyPrimaryResponse(notificationId, bundle, identity, ref));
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
     * Returns the wrapped key bundle bytes.
     *
     * @return the wrapped key bundle bytes, never {@code null}
     */
    public byte[] wrappedKeyBundle() {
        return wrappedKeyBundle;
    }

    /**
     * Returns the companion identity public key bytes.
     *
     * @return the companion identity public key bytes, never {@code null}
     */
    public byte[] companionIdentityPublic() {
        return companionIdentityPublic;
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
}
