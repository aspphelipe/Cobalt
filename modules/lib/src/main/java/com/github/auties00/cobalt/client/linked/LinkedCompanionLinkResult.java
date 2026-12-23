package com.github.auties00.cobalt.client.linked;

import com.github.auties00.cobalt.wire.core.jid.Jid;

import java.util.Objects;

/**
 * The outcome of a successful companion linking ceremony.
 *
 * @param jid      the device JID assigned to the new companion; never {@code null}
 * @param deviceId the companion device id; strictly positive
 * @param keyIndex the ADV key index assigned to the companion; zero or greater
 */
public record LinkedCompanionLinkResult(Jid jid, int deviceId, int keyIndex) {
    /**
     * Validates the record components.
     *
     * @throws NullPointerException     if {@code jid} is {@code null}
     * @throws IllegalArgumentException if {@code deviceId} is not positive or {@code keyIndex} is negative
     */
    public LinkedCompanionLinkResult {
        Objects.requireNonNull(jid, "jid");
        if (deviceId <= 0) {
            throw new IllegalArgumentException("deviceId must be positive: " + deviceId);
        }
        if (keyIndex < 0) {
            throw new IllegalArgumentException("keyIndex must not be negative: " + keyIndex);
        }
    }
}
