package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.stanza.model.Stanza;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;

import java.time.Duration;

/**
 * Sends a request stanza over the primary session and waits for its matching response.
 *
 * <p>The primary pairing flow uses this indirection so that the transport is supplied by the
 * owning client, while the pairing service only describes the request it wants to send.
 */
@FunctionalInterface
public interface PrimaryPairingExchange {
    /**
     * Sends the request and blocks until the matching response arrives or the timeout elapses.
     *
     * <p>Implementations must return the response stanza whose id correlates with the request.
     * They may throw the session or stream exceptions of the underlying transport; the caller maps
     * those to companion-link failures.
     *
     * @param request the request stanza to send, not {@code null}
     * @param timeout the maximum time to wait for the response, not {@code null}
     * @return the response stanza, or {@code null} if no response was produced
     */
    Stanza exchange(StanzaBuilder request, Duration timeout);
}
