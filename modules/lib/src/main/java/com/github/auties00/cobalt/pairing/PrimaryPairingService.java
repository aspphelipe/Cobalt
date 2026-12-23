package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.stanza.model.Stanza;

import java.util.Optional;

/**
 * Links companion devices to a primary (mobile) account through QR or pairing-code ceremonies.
 *
 * <p>A linking attempt starts either from a scanned QR payload, which is paired immediately, or
 * from a companion hello notification followed by a user-entered pairing code. The service keeps
 * at most one ceremony in flight per instance.
 */
public interface PrimaryPairingService {
    /**
     * Returns whether this session is allowed to link companion devices.
     *
     * <p>Linking requires a registered primary (mobile) account. When this returns {@code false},
     * every linking entry point fails with
     * {@link com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.UnsupportedClient}.
     *
     * @return {@code true} if companion linking is available on this session
     */
    boolean isEnabled();

    /**
     * Links the companion described by a scanned QR payload.
     *
     * <p>The payload is parsed, the companion is paired through a single pair-device request, and
     * the device list and linked-device state are updated on success.
     *
     * @param qr the scanned QR text, a deep link or a base64 QR image
     * @return the result describing the newly linked companion device
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.InvalidQr if the payload is malformed
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.HostedUnsupported if the companion is hosted
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.AlreadyInProgress if another ceremony is running
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.UnsupportedClient if linking is not enabled
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.ServerRejected if the server refuses the pairing
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.Timeout if the server does not answer in time
     */
    LinkedCompanionLinkResult linkByQr(String qr);

    /**
     * Returns the companion pairing request currently waiting for a pairing code, if any.
     *
     * <p>A request is pending after a valid companion hello notification has been received and
     * before it expires or a pairing code attempt completes. Expired requests are cleared and
     * reported as absent.
     *
     * @return the pending request, or an empty {@link Optional} if none is waiting
     */
    Optional<LinkedCompanionPairingRequest> pendingRequest();

    /**
     * Links the companion whose hello notification is pending, using the code shown on that companion.
     *
     * <p>The code is normalized, used to unwrap the companion ephemeral key, and the companion is
     * then paired with a pair-device request once the companion finish notification arrives.
     *
     * @param code the pairing code entered by the user, separators and lowercase letters allowed
     * @return the result describing the newly linked companion device
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.InvalidPairingCode if the code is malformed
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.NoPendingRequest if no request is pending
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.Expired if the pending request has expired
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.AlreadyInProgress if another ceremony is running
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.IdentityMismatch if the key bundle does not match the identities
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.CryptoFailure if a local cryptographic step fails
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.ServerRejected if the server refuses a request
     * @throws com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException.Timeout if the server or the companion does not answer in time
     */
    LinkedCompanionLinkResult linkByPairingCode(String code);

    /**
     * Records a companion hello notification as the pending pairing request.
     *
     * <p>Notifications that are not companion hello stanzas are ignored. A valid notification
     * replaces any previously pending request and notifies the pairing-requested listeners.
     *
     * @param notification the inbound link-code companion notification stanza, not {@code null}
     */
    void handleCompanionHello(Stanza notification);

    /**
     * Delivers a companion finish notification to the ceremony waiting for it.
     *
     * <p>The notification is applied only when its pairing reference matches the pending request.
     * Other notifications are ignored.
     *
     * @param notification the inbound link-code companion notification stanza, not {@code null}
     */
    void handleCompanionFinish(Stanza notification);
}
