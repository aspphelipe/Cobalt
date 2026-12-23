package com.github.auties00.cobalt.wire.stanza.iq.md;

import com.github.auties00.cobalt.meta.annotation.WhatsAppMobileClass;
import com.github.auties00.cobalt.meta.model.WhatsAppMobilePlatform;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.github.auties00.cobalt.wire.stanza.iq.IqStanza;

import java.util.Objects;

/**
 * Builds the primary-side {@code primary_hello} IQ for the link-code pairing flow.
 *
 * <p>The request carries the wrapped primary ephemeral public key, the primary identity public key
 * and the pairing reference so the companion can complete its {@code companion_finish} step.
 */
@WhatsAppMobileClass(className = "LinkCodeCompanionRegNotificationHandler", platform = WhatsAppMobilePlatform.ANDROID)
public final class IqPrimaryHelloRequest implements IqStanza.Request {
    /**
     * Holds the wrapped primary ephemeral public key bytes.
     */
    private final byte[] wrappedPrimaryEphemeralPub;

    /**
     * Holds the raw primary identity public key bytes.
     */
    private final byte[] primaryIdentityPub;

    /**
     * Holds the pairing reference bytes.
     */
    private final byte[] ref;

    /**
     * Constructs a primary_hello request from its protocol fields.
     *
     * @param wrappedPrimaryEphemeralPub the wrapped primary ephemeral public key bytes
     * @param primaryIdentityPub         the raw primary identity public key bytes
     * @param ref                        the pairing reference bytes
     * @throws NullPointerException if any argument is {@code null}
     */
    public IqPrimaryHelloRequest(byte[] wrappedPrimaryEphemeralPub, byte[] primaryIdentityPub, byte[] ref) {
        this.wrappedPrimaryEphemeralPub = Objects.requireNonNull(wrappedPrimaryEphemeralPub, "wrappedPrimaryEphemeralPub cannot be null");
        this.primaryIdentityPub = Objects.requireNonNull(primaryIdentityPub, "primaryIdentityPub cannot be null");
        this.ref = Objects.requireNonNull(ref, "ref cannot be null");
    }

    /**
     * Returns the wrapped primary ephemeral public key bytes.
     *
     * @return the wrapped primary ephemeral public key bytes, never {@code null}
     */
    public byte[] wrappedPrimaryEphemeralPub() {
        return wrappedPrimaryEphemeralPub;
    }

    /**
     * Returns the raw primary identity public key bytes.
     *
     * @return the primary identity public key bytes, never {@code null}
     */
    public byte[] primaryIdentityPub() {
        return primaryIdentityPub;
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
     * {@inheritDoc}
     *
     * <p>Produces an {@code <iq xmlns="md" type="set">} envelope addressed to
     * {@link Jid#userServer()} containing the {@code <link_code_companion_reg stage="primary_hello">}
     * payload.
     *
     * @return the stanza builder carrying the primary_hello IQ
     */
    @Override
    public StanzaBuilder toStanza() {
        var reg = new StanzaBuilder().description("link_code_companion_reg")
                .attribute("stage", "primary_hello")
                .content(new StanzaBuilder().description("link_code_pairing_wrapped_primary_ephemeral_pub")
                                .content(wrappedPrimaryEphemeralPub).build(),
                        new StanzaBuilder().description("primary_identity_pub")
                                .content(primaryIdentityPub).build(),
                        new StanzaBuilder().description("link_code_pairing_ref")
                                .content(ref).build())
                .build();
        return new StanzaBuilder().description("iq")
                .attribute("xmlns", "md")
                .attribute("to", Jid.userServer())
                .attribute("type", "set")
                .content(reg);
    }
}
