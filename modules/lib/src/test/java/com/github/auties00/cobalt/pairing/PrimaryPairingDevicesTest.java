package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientType;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.pairing.PrimaryPairingDevices.PrimaryAdvState;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStore;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStoreFactory;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class PrimaryPairingDevicesTest {
    private static final long NOW = 1_800_000_000L;
    private static final Jid COMPANION_JID = Jid.of("5511999999999:2@s.whatsapp.net");

    @Test
    @DisplayName("starts a fresh ADV state with the random raw id when nothing is stored")
    void freshStateWithoutStoredState() throws IOException {
        var state = PrimaryPairingDevices.nextState(mobileStore(), NOW, () -> 77);
        assertEquals(new PrimaryAdvState(77, 1, NOW), state);
    }

    @Test
    @DisplayName("increments the raw id and resets the key index when no companion is linked")
    void incrementsRawIdWithoutCompanions() throws IOException {
        var store = mobileStore();
        store.accountStore().setPrimaryAdvRawId(5).setPrimaryAdvKeyIndex(3)
                .setPrimaryAdvTimestamp(Instant.ofEpochSecond(NOW - 10));
        var state = PrimaryPairingDevices.nextState(store, NOW, () -> fail("random raw id must not be drawn"));
        assertEquals(new PrimaryAdvState(6, 1, NOW), state);
    }

    @Test
    @DisplayName("keeps the raw id and advances the key index when a companion is linked")
    void advancesKeyIndexWithCompanion() throws IOException {
        var store = mobileStore();
        PrimaryPairingDevices.recordLinked(store, new LinkedCompanion(COMPANION_JID, 2, 1),
                new PrimaryAdvState(5, 1, NOW - 100));
        var state = PrimaryPairingDevices.nextState(store, NOW, () -> fail("random raw id must not be drawn"));
        assertEquals(new PrimaryAdvState(5, 2, NOW), state);
    }

    @Test
    @DisplayName("rejects a stored timestamp more than a day ahead of now")
    void rejectsFutureTimestamp() throws IOException {
        var store = mobileStore();
        store.accountStore().setPrimaryAdvRawId(5).setPrimaryAdvKeyIndex(1)
                .setPrimaryAdvTimestamp(Instant.ofEpochSecond(NOW + 86400 + 10));
        assertThrows(WhatsAppCompanionLinkException.InvalidAdvState.class,
                () -> PrimaryPairingDevices.nextState(store, NOW, () -> 1));
    }

    @Test
    @DisplayName("rejects a raw id that cannot be incremented")
    void rejectsRawIdOverflow() throws IOException {
        var store = mobileStore();
        store.accountStore().setPrimaryAdvRawId(Integer.MAX_VALUE);
        assertThrows(WhatsAppCompanionLinkException.InvalidAdvState.class,
                () -> PrimaryPairingDevices.nextState(store, NOW, () -> 1));
    }

    private static LinkedWhatsAppStore mobileStore() throws IOException {
        var store = LinkedWhatsAppStoreFactory.temporary()
                .create(LinkedWhatsAppClientType.MOBILE, UUID.randomUUID());
        store.accountStore().setRegistered(true).setJid(Jid.of(5511999999999L));
        return store;
    }
}
