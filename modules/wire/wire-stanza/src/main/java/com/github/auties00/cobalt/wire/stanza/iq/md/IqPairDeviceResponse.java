package com.github.auties00.cobalt.wire.stanza.iq.md;

import com.github.auties00.cobalt.stanza.model.Stanza;
import com.github.auties00.cobalt.wire.core.jid.Jid;

import java.util.Objects;
import java.util.Optional;

/**
 * Models the relay reply to a primary-side {@link IqPairDeviceRequest}.
 *
 * <p>The reply is either a success carrying the newly linked companion device JID or an error
 * carrying the relay error code and text.
 */
public sealed interface IqPairDeviceResponse
        permits IqPairDeviceResponse.Success, IqPairDeviceResponse.Error {

    /**
     * Parses the reply stanza into the matching variant.
     *
     * @param stanza the inbound IQ stanza
     * @return the parsed variant, or empty when the stanza is neither a success nor an error
     * @throws NullPointerException if {@code stanza} is {@code null}
     */
    static Optional<IqPairDeviceResponse> of(Stanza stanza) {
        Objects.requireNonNull(stanza, "stanza cannot be null");
        var type = stanza.getAttributeAsString("type", null);
        if ("result".equals(type)) {
            var deviceJid = stanza.getChild("device")
                    .flatMap(node -> node.getAttributeAsJid("jid"))
                    .orElse(null);
            return deviceJid == null ? Optional.empty() : Optional.of(new Success(deviceJid));
        }
        if ("error".equals(type)) {
            var errorNode = stanza.getChild("error").orElse(null);
            var code = errorNode == null ? -1 : errorNode.getAttributeAsInt("code", -1);
            var text = errorNode == null ? "" : errorNode.getAttributeAsString("text", "");
            return Optional.of(new Error(code, text));
        }
        return Optional.empty();
    }

    /**
     * Signals that the relay linked the companion and returned its device JID.
     */
    final class Success implements IqPairDeviceResponse {
        /**
         * Holds the newly linked companion device JID.
         */
        private final Jid deviceJid;

        /**
         * Constructs a success variant with the linked companion JID.
         *
         * @param deviceJid the linked companion device JID
         * @throws NullPointerException if {@code deviceJid} is {@code null}
         */
        public Success(Jid deviceJid) {
            this.deviceJid = Objects.requireNonNull(deviceJid, "deviceJid cannot be null");
        }

        /**
         * Returns the newly linked companion device JID.
         *
         * @return the companion device JID, never {@code null}
         */
        public Jid deviceJid() {
            return deviceJid;
        }
    }

    /**
     * Signals that the relay rejected the pair-device request.
     */
    final class Error implements IqPairDeviceResponse {
        /**
         * Holds the relay error code.
         */
        private final int code;

        /**
         * Holds the relay error text.
         */
        private final String text;

        /**
         * Constructs an error variant with the relay code and text.
         *
         * @param code the relay error code, or {@code -1} when absent
         * @param text the relay error text, or an empty string when absent
         */
        public Error(int code, String text) {
            this.code = code;
            this.text = Objects.requireNonNullElse(text, "");
        }

        /**
         * Returns the relay error code.
         *
         * @return the relay error code
         */
        public int code() {
            return code;
        }

        /**
         * Returns the relay error text.
         *
         * @return the relay error text, never {@code null}
         */
        public String text() {
            return text;
        }
    }
}
