package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientType;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionLinkedListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionRemovedListener;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStore;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStoreFactory;
import com.github.auties00.cobalt.pairing.PrimaryPairingDevices.PrimaryAdvState;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVEncryptionType;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceInfo;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceList;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceListBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class PrimaryPairingDeviceEventsTest {
    private static final long PHONE = 5511999999999L;
    private static final Jid SELF = Jid.of(PHONE);

    @Test
    @DisplayName("records a linked companion, exposes it in the list and emits link/remove diffs")
    void recordsAndEmits() throws Exception {
        var store = store();
        var linkedLatch = new CountDownLatch(1);
        var removedLatch = new CountDownLatch(1);
        var linked = new ArrayList<LinkedCompanion>();
        var removed = new ArrayList<LinkedCompanion>();
        store.addListener((LinkedCompanionLinkedListener) (client, companion) -> {
            linked.add(companion);
            linkedLatch.countDown();
        });
        store.addListener((LinkedCompanionRemovedListener) (client, companion) -> {
            removed.add(companion);
            removedLatch.countDown();
        });
        var state = new PrimaryAdvState(7, 1, 1_700_000_000L);
        var companion = new LinkedCompanion(Jid.of("5511999999999:2@s.whatsapp.net"), 2, 1);
        PrimaryPairingDevices.recordLinked(store, companion, state);
        assertEquals(List.of(companion), PrimaryPairingDevices.list(store));
        assertEquals(List.of(companion.jid()), store.accountStore().linkedDevices());

        var previous = list(SELF, DeviceInfo.ofE2EE(0, 0));
        var updated = list(SELF, DeviceInfo.ofE2EE(0, 0), DeviceInfo.ofE2EE(2, 1));
        PrimaryPairingDevices.handleOwnDeviceListChange(null, store, SELF, previous, updated);
        assertTrue(linkedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(List.of(companion), linked);

        var afterRemove = list(SELF, DeviceInfo.ofE2EE(0, 0));
        PrimaryPairingDevices.handleOwnDeviceListChange(null, store, SELF, updated, afterRemove);
        assertTrue(removedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(companion, removed.getFirst());
        assertTrue(store.accountStore().linkedDevices().isEmpty());
    }

    @Test
    @DisplayName("emits snapshot diff for refresh and ignores device lists of other users")
    void snapshotDiffAndOtherUserIgnored() throws Exception {
        var store = store();
        var linkedLatch = new CountDownLatch(1);
        var linked = new ArrayList<LinkedCompanion>();
        store.addListener((LinkedCompanionLinkedListener) (client, companion) -> {
            linked.add(companion);
            linkedLatch.countDown();
        });
        var companionJid = Jid.of("5511999999999:2@s.whatsapp.net");
        PrimaryPairingDevices.emitSnapshotDiff(null, store, List.of(), List.of(companionJid));
        assertTrue(linkedLatch.await(2, TimeUnit.SECONDS));
        assertEquals(1, linked.size());
        assertEquals(companionJid, linked.getFirst().jid());

        var otherUser = Jid.of(5511888888888L);
        var previous = list(otherUser, DeviceInfo.ofE2EE(0, 0));
        var updated = list(otherUser, DeviceInfo.ofE2EE(0, 0), DeviceInfo.ofE2EE(3, 1));
        PrimaryPairingDevices.handleOwnDeviceListChange(null, store, otherUser, previous, updated);
        Thread.sleep(200);
        assertEquals(1, linked.size());
    }

    private static LinkedWhatsAppStore store() throws IOException {
        var store = LinkedWhatsAppStoreFactory.temporary()
                .create(LinkedWhatsAppClientType.MOBILE, UUID.randomUUID());
        store.accountStore().setRegistered(true).setJid(SELF);
        return store;
    }

    private static DeviceList list(Jid userJid, DeviceInfo... devices) {
        return new DeviceListBuilder()
                .userJid(userJid)
                .devices(List.of(devices))
                .timestamp(Instant.now())
                .rawId("1")
                .deleted(false)
                .deletedChangedToHost(false)
                .advAccountType(ADVEncryptionType.E2EE)
                .currentIndex(2)
                .validIndexes(new LinkedHashSet<>(List.of(0, 1, 2)))
                .build();
    }
}
