package com.github.auties00.cobalt.client.linked;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStoreFactory;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class LiveClientCompanionLinkApiTest {
    @Test
    @DisplayName("companion API rejects operations while the socket is disconnected")
    void requiresConnection() throws Exception {
        var store = LinkedWhatsAppStoreFactory.temporary().create(LinkedWhatsAppClientType.MOBILE, UUID.randomUUID());
        store.accountStore().setRegistered(true).setJid(Jid.of(5511999999999L));
        var client = new LiveLinkedWhatsAppClient(store, null, WhatsAppLinkedClientErrorHandler.toTerminal());
        assertThrows(WhatsAppCompanionLinkException.NotConnected.class, () -> client.linkCompanionByQr("x"));
        assertThrows(WhatsAppCompanionLinkException.NotConnected.class, () -> client.linkCompanionByPairingCode("12345678"));
        assertTrue(client.pendingCompanionPairingRequest().isEmpty());
        assertTrue(client.queryLinkedCompanions().isEmpty());
        assertSame(client, client.addCompanionLinkedListener((w, c) -> {}));
        assertSame(client, client.addCompanionRemovedListener((w, c) -> {}));
        assertSame(client, client.addCompanionPairingRequestedListener((w, r) -> {}));
    }
}
