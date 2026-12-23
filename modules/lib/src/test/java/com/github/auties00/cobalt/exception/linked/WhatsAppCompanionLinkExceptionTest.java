package com.github.auties00.cobalt.exception.linked;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.client.linked.WhatsAppLinkedClientErrorResult;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Covers the companion-link exception subtypes and the public companion value records.
 */
class WhatsAppCompanionLinkExceptionTest {
    private static final Jid JID = Jid.of("5511999999999:2@s.whatsapp.net");

    @Test
    @DisplayName("every subtype maps to DISCARD")
    void discard() {
        var all = List.<WhatsAppCompanionLinkException>of(
                new WhatsAppCompanionLinkException.InvalidQr("x"),
                new WhatsAppCompanionLinkException.InvalidQr("x", new RuntimeException()),
                new WhatsAppCompanionLinkException.HostedUnsupported(),
                new WhatsAppCompanionLinkException.InvalidPairingCode("x"),
                new WhatsAppCompanionLinkException.NoPendingRequest(),
                new WhatsAppCompanionLinkException.Expired(),
                new WhatsAppCompanionLinkException.AlreadyInProgress(),
                new WhatsAppCompanionLinkException.NotConnected(),
                new WhatsAppCompanionLinkException.UnsupportedClient(),
                new WhatsAppCompanionLinkException.IdentityMismatch(),
                new WhatsAppCompanionLinkException.InvalidAdvState("x"),
                new WhatsAppCompanionLinkException.UnsupportedChallenge("x"),
                new WhatsAppCompanionLinkException.Timeout(),
                new WhatsAppCompanionLinkException.ServerRejected(400, "bad"));
        for (var e : all) {
            assertEquals(WhatsAppLinkedClientErrorResult.DISCARD, e.toErrorResult());
        }
    }

    @Test
    @DisplayName("ServerRejected exposes code and text")
    void serverRejected() {
        var e = new WhatsAppCompanionLinkException.ServerRejected(409, "conflict");
        assertEquals(409, e.code());
        assertEquals("conflict", e.text());
    }

    @Test
    @DisplayName("records validate their fields")
    void records() {
        assertEquals(2, new LinkedCompanion(JID, 2, 0).deviceId());
        assertEquals(2, new LinkedCompanionLinkResult(JID, 2, 0).deviceId());
        assertThrows(IllegalArgumentException.class, () -> new LinkedCompanion(JID, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new LinkedCompanion(JID, 2, -1));
        assertThrows(IllegalArgumentException.class, () -> new LinkedCompanionLinkResult(JID, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new LinkedCompanionLinkResult(JID, 2, -1));
        assertThrows(NullPointerException.class, () -> new LinkedCompanion(null, 2, 0));
        assertThrows(NullPointerException.class, () -> new LinkedCompanionPairingRequest(null, "d", Instant.now()));
        assertThrows(NullPointerException.class, () -> new LinkedCompanionPairingRequest("p", null, Instant.now()));
        assertThrows(NullPointerException.class, () -> new LinkedCompanionPairingRequest("p", "d", null));
    }
}
