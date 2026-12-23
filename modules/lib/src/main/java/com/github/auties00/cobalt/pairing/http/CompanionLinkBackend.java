package com.github.auties00.cobalt.pairing.http;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.listener.WhatsAppListener;
import com.github.auties00.cobalt.wire.core.jid.Jid;

import java.util.List;
import java.util.Optional;

/**
 * Port between the HTTP server and a linked MOBILE client.
 *
 * <p>The indirection keeps the server testable with a fake backend and isolates the HTTP layer
 * from the client API.
 */
public interface CompanionLinkBackend {
    /**
     * Returns whether the client socket is open.
     *
     * @return {@code true} when connected
     */
    boolean connected();

    /**
     * Returns the account phone number, or {@code null} when unknown.
     *
     * @return the phone number or {@code null}
     */
    Long phoneNumber();

    /**
     * Links by QR payload or image.
     *
     * @param qr the QR payload or image
     * @return the linked companion result
     */
    LinkedCompanionLinkResult linkByQr(String qr);

    /**
     * Returns the pending pairing-code request.
     *
     * @return the pending request or empty
     */
    Optional<LinkedCompanionPairingRequest> pendingRequest();

    /**
     * Completes the pending pairing-code request.
     *
     * @param code the pairing code
     * @return the linked companion result
     */
    LinkedCompanionLinkResult linkByPairingCode(String code);

    /**
     * Lists companions, optionally refreshing from the server.
     *
     * @param refresh whether to refresh first
     * @return the companions, never {@code null}
     */
    List<LinkedCompanion> companions(boolean refresh);

    /**
     * Unpairs the companion device.
     *
     * @param companion the companion device JID
     */
    void unpair(Jid companion);

    /**
     * Registers an event listener on the client.
     *
     * @param listener the listener
     */
    void addListener(WhatsAppListener listener);

    /**
     * Removes an event listener from the client.
     *
     * @param listener the listener
     */
    void removeListener(WhatsAppListener listener);
}
