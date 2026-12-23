package com.github.auties00.cobalt.listener.linked;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientListener;

/**
 * A functional interface for the {@link LinkedWhatsAppClientListener#onCompanionRemoved onCompanionRemoved} event.
 *
 * <p>{@link LinkedWhatsAppClientListener} extends this interface and supplies an empty
 * default implementation, so the event can also be observed in isolation as a
 * lambda.
 *
 * @see LinkedWhatsAppClientListener
 */
@FunctionalInterface
public non-sealed interface LinkedCompanionRemovedListener extends LinkedListener {
    /**
     * Notifies the listener that a companion device was removed from this primary account.
     *
     * @param whatsapp  the client emitting the event
     * @param companion the companion that was removed
     */
    void onCompanionRemoved(LinkedWhatsAppClient whatsapp, LinkedCompanion companion);
}
