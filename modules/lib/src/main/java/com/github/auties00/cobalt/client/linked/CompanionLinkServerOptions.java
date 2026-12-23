package com.github.auties00.cobalt.client.linked;

import java.net.URI;
import java.util.Objects;

/**
 * Configuration for the optional embedded companion-link HTTP server on a MOBILE client.
 *
 * @param bindAddress        the bind address, or {@code null} for the wildcard address
 * @param port               the TCP port in {@code 0..65535}; {@code 0} picks an ephemeral port
 * @param apiToken           the non-blank Bearer token required on every request
 * @param eventWebhookUrl    the optional URL receiving companion events, or {@code null} to disable webhooks
 * @param eventWebhookSecret the HMAC-SHA256 secret for event signatures, required when a URL is set
 */
public record CompanionLinkServerOptions(String bindAddress, int port, String apiToken,
                                         URI eventWebhookUrl, String eventWebhookSecret) {
    /**
     * Validates the options.
     *
     * @throws IllegalArgumentException if the port is out of range, the token is blank, the webhook
     *                                  URL scheme is unsupported, or the URL is set without a secret
     * @throws NullPointerException     if {@code apiToken} is {@code null}, or if the URL is set without a secret
     */
    public CompanionLinkServerOptions {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port must be between 0 and 65535");
        }
        Objects.requireNonNull(apiToken, "apiToken cannot be null");
        if (apiToken.isBlank()) {
            throw new IllegalArgumentException("apiToken cannot be blank");
        }
        if (eventWebhookUrl != null) {
            Objects.requireNonNull(eventWebhookSecret, "eventWebhookSecret is required when eventWebhookUrl is set");
            if (eventWebhookSecret.isBlank()) {
                throw new IllegalArgumentException("eventWebhookSecret cannot be blank");
            }
            var scheme = eventWebhookUrl.getScheme();
            if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
                throw new IllegalArgumentException("eventWebhookUrl must use http or https");
            }
        }
    }
}
