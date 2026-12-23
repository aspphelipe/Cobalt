package com.github.auties00.cobalt.exception.linked;

import com.github.auties00.cobalt.client.linked.WhatsAppLinkedClientErrorResult;

/**
 * Sealed root for failures raised while a primary device links a companion device.
 *
 * <p>Each nested subtype describes one distinct way the companion-linking ceremony can fail:
 * a malformed QR payload ({@link InvalidQr}), an unsupported hosted companion
 * ({@link HostedUnsupported}), a rejected pairing code ({@link InvalidPairingCode}), a missing
 * or stale pairing request ({@link NoPendingRequest}, {@link Expired}), a concurrent ceremony
 * ({@link AlreadyInProgress}), a client that is not connected or not a primary
 * ({@link NotConnected}, {@link UnsupportedClient}), cryptographic or ADV state failures
 * ({@link IdentityMismatch}, {@link InvalidAdvState}), an unsupported server challenge
 * ({@link UnsupportedChallenge}), a missing server reply ({@link Timeout}), and an explicit
 * server refusal ({@link ServerRejected}), and a local cryptographic failure ({@link CryptoFailure}).
 *
 * @apiNote
 * Every failure is scoped to a single linking attempt and leaves the primary session intact, so
 * each subtype returns {@link WhatsAppLinkedClientErrorResult#DISCARD} from
 * {@link #toErrorResult()}.
 */
public abstract sealed class WhatsAppCompanionLinkException extends WhatsAppLinkedException
        permits WhatsAppCompanionLinkException.InvalidQr,
                WhatsAppCompanionLinkException.HostedUnsupported,
                WhatsAppCompanionLinkException.InvalidPairingCode,
                WhatsAppCompanionLinkException.NoPendingRequest,
                WhatsAppCompanionLinkException.Expired,
                WhatsAppCompanionLinkException.AlreadyInProgress,
                WhatsAppCompanionLinkException.NotConnected,
                WhatsAppCompanionLinkException.UnsupportedClient,
                WhatsAppCompanionLinkException.IdentityMismatch,
                WhatsAppCompanionLinkException.InvalidAdvState,
                WhatsAppCompanionLinkException.UnsupportedChallenge,
                WhatsAppCompanionLinkException.Timeout,
                WhatsAppCompanionLinkException.ServerRejected,
                WhatsAppCompanionLinkException.CryptoFailure {

    /**
     * Constructs a new companion link exception with the specified detail message.
     *
     * @param message the detail message describing the failure
     */
    protected WhatsAppCompanionLinkException(String message) {
        super(message);
    }

    /**
     * Constructs a new companion link exception with the specified detail message and cause.
     *
     * @param message the detail message describing the failure
     * @param cause   the underlying cause of the failure
     */
    protected WhatsAppCompanionLinkException(String message, Throwable cause) {
        super(message, cause);
    }

    /**
     * {@inheritDoc}
     *
     * <p>Companion-link failures abort only the current linking attempt, so the result is
     * {@link WhatsAppLinkedClientErrorResult#DISCARD}.
     *
     * @return {@link WhatsAppLinkedClientErrorResult#DISCARD}
     */
    @Override
    public WhatsAppLinkedClientErrorResult toErrorResult() {
        return WhatsAppLinkedClientErrorResult.DISCARD;
    }

    /**
     * Thrown when a scanned QR payload cannot be parsed as a companion pairing QR.
     */
    public static final class InvalidQr extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new invalid QR exception with the specified message.
         *
         * @param message the detail message describing the malformed payload
         */
        public InvalidQr(String message) {
            super(message);
        }

        /**
         * Constructs a new invalid QR exception with the specified message and cause.
         *
         * @param message the detail message describing the malformed payload
         * @param cause   the underlying parse failure
         */
        public InvalidQr(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Thrown when the companion to link is a hosted companion, which is not supported.
     */
    public static final class HostedUnsupported extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new hosted-unsupported exception with a default message.
         */
        public HostedUnsupported() {
            super("Hosted companion pairing is not supported");
        }
    }

    /**
     * Thrown when a pairing code is malformed or does not match the pending request.
     */
    public static final class InvalidPairingCode extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new invalid pairing code exception with the specified message.
         *
         * @param message the detail message describing why the code was rejected
         */
        public InvalidPairingCode(String message) {
            super(message);
        }
    }

    /**
     * Thrown when a pairing code is submitted but no companion pairing request is pending.
     */
    public static final class NoPendingRequest extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new no-pending-request exception with a default message.
         */
        public NoPendingRequest() {
            super("No pending companion pairing request");
        }
    }

    /**
     * Thrown when the pairing request or QR payload has expired.
     */
    public static final class Expired extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new expired exception with a default message.
         */
        public Expired() {
            super("Companion pairing request expired");
        }
    }

    /**
     * Thrown when a companion linking ceremony is already running on this client.
     */
    public static final class AlreadyInProgress extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new already-in-progress exception with a default message.
         */
        public AlreadyInProgress() {
            super("A companion link is already in progress");
        }
    }

    /**
     * Thrown when companion linking is attempted on a client that is not connected.
     */
    public static final class NotConnected extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new not-connected exception with a default message.
         */
        public NotConnected() {
            super("Client is not connected");
        }
    }

    /**
     * Thrown when companion linking is attempted on a client that is not a primary device.
     */
    public static final class UnsupportedClient extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new unsupported-client exception with a default message.
         */
        public UnsupportedClient() {
            super("Companion linking requires a connected primary (mobile) client");
        }
    }

    /**
     * Thrown when the companion identity does not match the expected pairing identity.
     */
    public static final class IdentityMismatch extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new identity mismatch exception with a default message.
         */
        public IdentityMismatch() {
            super("Companion identity does not match the pairing request");
        }
    }

    /**
     * Thrown when the ADV (account device verification) state is missing or inconsistent.
     */
    public static final class InvalidAdvState extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new invalid ADV state exception with the specified message.
         *
         * @param message the detail message describing the inconsistency
         */
        public InvalidAdvState(String message) {
            super(message);
        }
    }

    /**
     * Thrown when the server issues a linking challenge that this client cannot answer.
     */
    public static final class UnsupportedChallenge extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new unsupported challenge exception.
         *
         * @param detail a description of the unsupported challenge
         */
        public UnsupportedChallenge(String detail) {
            super("Unsupported companion link challenge: " + detail);
        }
    }

    /**
     * Thrown when the server does not answer a linking request in time.
     */
    public static final class Timeout extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new timeout exception with a default message.
         */
        public Timeout() {
            super("Timed out waiting for the companion link response");
        }
    }

    /**
     * Thrown when the server explicitly rejects a linking request.
     */
    public static final class ServerRejected extends WhatsAppCompanionLinkException {
        /**
         * The numeric error code returned by the server.
         */
        private final int code;

        /**
         * The error text returned by the server.
         */
        private final String text;

        /**
         * Constructs a new server-rejected exception.
         *
         * @param code the numeric error code returned by the server
         * @param text the error text returned by the server
         */
        public ServerRejected(int code, String text) {
            super("Companion link rejected by server: " + code + " " + text);
            this.code = code;
            this.text = text;
        }

        /**
         * Returns the numeric error code returned by the server.
         *
         * @return the error code
         */
        public int code() {
            return code;
        }

        /**
         * Returns the error text returned by the server.
         *
         * @return the error text
         */
        public String text() {
            return text;
        }
    }

    /**
     * Thrown when a local cryptographic operation of the companion-linking ceremony fails.
     */
    public static final class CryptoFailure extends WhatsAppCompanionLinkException {
        /**
         * Constructs a new crypto failure exception with the specified message and cause.
         *
         * @param message the detail message describing the failed operation
         * @param cause   the underlying cryptographic failure
         */
        public CryptoFailure(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
