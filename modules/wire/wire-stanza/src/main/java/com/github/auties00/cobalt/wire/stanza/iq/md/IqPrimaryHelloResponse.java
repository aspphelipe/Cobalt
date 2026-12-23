package com.github.auties00.cobalt.wire.stanza.iq.md;

import com.github.auties00.cobalt.stanza.model.Stanza;

import java.util.Objects;
import java.util.Optional;

/**
 * Models the relay reply to a primary-side {@link IqPrimaryHelloRequest}.
 *
 * <p>The reply is either an empty success result or an error carrying the relay error code and text.
 */
public sealed interface IqPrimaryHelloResponse
        permits IqPrimaryHelloResponse.Success, IqPrimaryHelloResponse.Error {

    /**
     * Parses the reply stanza into the matching variant.
     *
     * @param stanza the inbound IQ stanza
     * @return the parsed variant, or empty when the stanza is neither a success nor an error
     * @throws NullPointerException if {@code stanza} is {@code null}
     */
    static Optional<IqPrimaryHelloResponse> of(Stanza stanza) {
        Objects.requireNonNull(stanza, "stanza cannot be null");
        var type = stanza.getAttributeAsString("type", null);
        if ("result".equals(type)) {
            return Optional.of(new Success());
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
     * Signals that the relay accepted the primary_hello request.
     */
    final class Success implements IqPrimaryHelloResponse {
        /**
         * Constructs an empty success variant.
         */
        public Success() {
        }
    }

    /**
     * Signals that the relay rejected the primary_hello request.
     */
    final class Error implements IqPrimaryHelloResponse {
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
