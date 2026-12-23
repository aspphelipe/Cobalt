package com.github.auties00.cobalt.store.linked.protobuf;

import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClientType;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStoreFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.OptionalInt;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PrimaryAdvStateStoreTest {
    @Test
    @DisplayName("persists primary ADV raw id, key index and timestamp through protobuf round-trip")
    void roundTripsPrimaryAdvState() throws Exception {
        var store = LinkedWhatsAppStoreFactory.temporary()
                .create(LinkedWhatsAppClientType.MOBILE, UUID.randomUUID());
        var accountStore = store.accountStore();
        assertTrue(accountStore.primaryAdvRawId().isEmpty());
        assertTrue(accountStore.primaryAdvKeyIndex().isEmpty());
        assertTrue(accountStore.primaryAdvTimestamp().isEmpty());

        var timestamp = Instant.ofEpochSecond(1_700_000_000L);
        accountStore.setPrimaryAdvRawId(42)
                .setPrimaryAdvKeyIndex(3)
                .setPrimaryAdvTimestamp(timestamp);

        var protobufStore = (ProtobufLinkedWhatsAppAccountStore) accountStore;
        var decoded = ProtobufLinkedWhatsAppAccountStoreSpec.decode(
                ProtobufLinkedWhatsAppAccountStoreSpec.encode(protobufStore));

        assertEquals(OptionalInt.of(42), decoded.primaryAdvRawId());
        assertEquals(OptionalInt.of(3), decoded.primaryAdvKeyIndex());
        assertEquals(timestamp, decoded.primaryAdvTimestamp().orElseThrow());
    }
}
