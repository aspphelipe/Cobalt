package com.github.auties00.cobalt.client.linked;

import com.github.auties00.cobalt.wire.core.jid.Jid;

import java.util.Objects;

/**
 * A companion device linked to this primary account.
 *
 * @param jid      the device JID of the companion; never {@code null}
 * @param deviceId the companion device id; strictly positive
 * @param keyIndex the ADV key index assigned to the companion; zero or greater
 */
public record LinkedCompanion(Jid jid, int deviceId, int keyIndex) {
    /**
     * Validates the record components.
     *
     * @throws NullPointerException     if {@code jid} is {@code null}
     * @throws IllegalArgumentException if {@code deviceId} is not positive or {@code keyIndex} is negative
     */
    public LinkedCompanion {
        Objects.requireNonNull(jid, "jid");
        if (deviceId <= 0) {
            throw new IllegalArgumentException("deviceId must be positive: " + deviceId);
        }
        if (keyIndex < 0) {
            throw new IllegalArgumentException("keyIndex must not be negative: " + keyIndex);
        }
    }
}
