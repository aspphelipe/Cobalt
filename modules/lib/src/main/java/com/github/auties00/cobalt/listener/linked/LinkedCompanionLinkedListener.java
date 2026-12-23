package com.github.auties00.cobalt.listener.linked;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientListener;

/**
 * A functional interface for the {@link LinkedWhatsAppClientListener#onCompanionLinked onCompanionLinked} event.
 *
 * <p>{@link LinkedWhatsAppClientListener} extends this interface and supplies an empty
 * default implementation, so the event can also be observed in isolation as a
 * lambda.
 *
 * @see LinkedWhatsAppClientListener
 */
@FunctionalInterface
public non-sealed interface LinkedCompanionLinkedListener extends LinkedListener {
    /**
     * Notifies the listener that a companion device was linked to this primary account.
     *
     * @param whatsapp  the client emitting the event
     * @param companion the newly linked companion
     */
    void onCompanionLinked(LinkedWhatsAppClient whatsapp, LinkedCompanion companion);
}
