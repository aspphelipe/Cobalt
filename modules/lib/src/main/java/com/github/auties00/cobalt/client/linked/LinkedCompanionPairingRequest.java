package com.github.auties00.cobalt.client.linked;

import java.time.Instant;
import java.util.Objects;

/**
 * A pending request from a companion device asking to be linked to this primary account.
 *
 * @param platformId      the platform identifier reported by the companion; never {@code null}
 * @param platformDisplay the human-readable platform description of the companion; never {@code null}
 * @param expiresAt       the instant after which the request is no longer valid; never {@code null}
 */
public record LinkedCompanionPairingRequest(String platformId, String platformDisplay, Instant expiresAt) {
    /**
     * Validates the record components.
     *
     * @throws NullPointerException if any component is {@code null}
     */
    public LinkedCompanionPairingRequest {
        Objects.requireNonNull(platformId, "platformId");
        Objects.requireNonNull(platformDisplay, "platformDisplay");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }
}
