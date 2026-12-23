package com.github.auties00.cobalt.listener.linked;

import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientListener;

/**
 * A functional interface for the {@link LinkedWhatsAppClientListener#onCompanionPairingRequested onCompanionPairingRequested} event.
 *
 * <p>{@link LinkedWhatsAppClientListener} extends this interface and supplies an empty
 * default implementation, so the event can also be observed in isolation as a
 * lambda.
 *
 * @see LinkedWhatsAppClientListener
 */
@FunctionalInterface
public non-sealed interface LinkedCompanionPairingRequestedListener extends LinkedListener {
    /**
     * Notifies the listener that a companion device requested to be linked to this primary account.
     *
     * @param whatsapp the client emitting the event
     * @param request  the pending pairing request
     */
    void onCompanionPairingRequested(LinkedWhatsAppClient whatsapp, LinkedCompanionPairingRequest request);
}
