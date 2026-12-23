package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionLinkedListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionRemovedListener;
import com.github.auties00.cobalt.store.linked.LinkedWhatsAppStore;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.github.auties00.cobalt.wire.core.jid.JidServer;
import com.github.auties00.cobalt.wire.linked.device.DeviceConstants;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVEncryptionType;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceInfo;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceList;
import com.github.auties00.cobalt.wire.linked.device.info.DeviceListBuilder;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.function.IntSupplier;

/**
 * Reads and updates the companion-device state kept by a primary account during linking.
 *
 * <p>The companion devices of the primary account are the non-primary, non-hosted entries of the
 * account's own {@link DeviceList}. This class derives that view, computes the next ADV state for
 * a pair-device request, records a freshly linked companion, and emits companion listener events
 * for changes observed in the own device list.
 */
public final class PrimaryPairingDevices {
    /**
     * The maximum number of seconds an ADV timestamp may lead the local clock.
     */
    private static final long MAX_CLOCK_SKEW_SECONDS = 86400L;

    /**
     * The lock that serializes read-modify-write cycles of the own device list within this class.
     */
    private static final Object DEVICE_LOCK = new Object();

    /**
     * Prevents instantiation of this utility class.
     */
    private PrimaryPairingDevices() {
    }

    /**
     * Returns the companion devices currently linked to the primary account.
     *
     * <p>The primary device and the hosted device are excluded. Each returned companion carries
     * the device JID built from the account's user JID, its device id and its key index, which is
     * clamped to zero when negative. An empty list is returned when no own device list exists.
     *
     * @param store the linked store to read, not {@code null}
     * @return an unmodifiable list of companion devices, possibly empty
     */
    public static List<LinkedCompanion> list(LinkedWhatsAppStore store) {
        var self = selfDeviceList(store).orElse(null);
        if (self == null) {
            return List.of();
        }
        var userJid = self.userJid();
        var companions = new ArrayList<LinkedCompanion>();
        for (var device : self.devices()) {
            if (device.isPrimary() || device.id() == DeviceConstants.HOSTED_DEVICE_ID) {
                continue;
            }
            companions.add(new LinkedCompanion(
                    device.toDeviceJid(userJid.user(), userJid.server()),
                    device.id(),
                    Math.max(0, device.keyIndex())
            ));
        }
        return List.copyOf(companions);
    }

    /**
     * Computes the ADV state to use for the next pair-device request.
     *
     * <p>Without a stored raw id, a fresh raw id is drawn from {@code randomRawId} (at least one)
     * and the key index is {@code 1}. When the primary has a stored raw id but no companions, the raw
     * id is incremented and the key index resets to {@code 1}. Otherwise the stored raw id is kept and
     * the key index advances past the stored one. The timestamp is the later of {@code nowSeconds}
     * and one second after the stored timestamp.
     *
     * @param store the linked store holding the stored ADV state, not {@code null}
     * @param nowSeconds the current time in epoch seconds
     * @param randomRawId the supplier of a random raw id, used only when no raw id is stored
     * @return the next ADV state, never {@code null}
     * @throws WhatsAppCompanionLinkException.InvalidAdvState if the raw id or key index would overflow,
     *         or the stored timestamp lies more than one day after {@code nowSeconds}
     */
    public static PrimaryAdvState nextState(LinkedWhatsAppStore store, long nowSeconds, IntSupplier randomRawId) {
        var account = store.accountStore();
        var storedRawId = account.primaryAdvRawId();
        var storedKeyIndex = account.primaryAdvKeyIndex();
        var storedTimestamp = account.primaryAdvTimestamp();
        var hasCompanions = !list(store).isEmpty();

        int rawId;
        int keyIndex;
        if (storedRawId.isEmpty()) {
            rawId = Math.max(1, randomRawId.getAsInt());
            keyIndex = 1;
        } else if (!hasCompanions) {
            if (storedRawId.getAsInt() == Integer.MAX_VALUE) {
                throw new WhatsAppCompanionLinkException.InvalidAdvState("ADV raw id overflow");
            }
            rawId = storedRawId.getAsInt() + 1;
            keyIndex = 1;
        } else {
            rawId = storedRawId.getAsInt();
            var previousIndex = storedKeyIndex.orElse(0);
            keyIndex = previousIndex + 1;
            if (keyIndex <= 0) {
                throw new WhatsAppCompanionLinkException.InvalidAdvState("ADV key index overflow");
            }
        }

        var lastTimestamp = storedTimestamp.map(Instant::getEpochSecond).orElse(0L);
        if (lastTimestamp + 1 > nowSeconds + MAX_CLOCK_SKEW_SECONDS) {
            throw new WhatsAppCompanionLinkException.InvalidAdvState("ADV timestamp is invalid");
        }
        var timestamp = Math.max(nowSeconds, lastTimestamp + 1);
        return new PrimaryAdvState(rawId, keyIndex, timestamp);
    }

    /**
     * Records a newly linked companion in the own device list and the account state.
     *
     * <p>The own device list is merged with the companion entry and the primary entry, and the
     * valid key indexes are set to {@code 0}, the key index of every companion and the new state's
     * key index. The updated list is stored in the contact store, and the account stores the ADV
     * raw id, key index, timestamp and the companion JIDs.
     *
     * @implNote
     * This implementation holds a JVM-wide lock across the read-modify-write of the own device list,
     * so it is serialized with {@link #handleOwnDeviceListChange} and {@link #emitSnapshotDiff}. Device
     * list writes made by components that do not take this lock, such as a server device-list refresh,
     * can still interleave with the merge, so the update is not atomic with respect to those writers.
     *
     * @param store the linked store to update, not {@code null}
     * @param companion the companion device that was linked, not {@code null}
     * @param state the ADV state used for the pair-device request, not {@code null}
     * @throws WhatsAppCompanionLinkException.UnsupportedClient if the user JID of the account is unknown
     */
    public static void recordLinked(LinkedWhatsAppStore store, LinkedCompanion companion, PrimaryAdvState state) {
        synchronized (DEVICE_LOCK) {
            var existing = selfDeviceList(store).orElse(null);
            var userJid = existing != null
                    ? existing.userJid()
                    : store.accountStore().jid().map(Jid::toUserJid)
                    .orElseThrow(WhatsAppCompanionLinkException.UnsupportedClient::new);

            var devices = new LinkedHashMap<Integer, DeviceInfo>();
            if (existing != null) {
                for (var device : existing.devices()) {
                    devices.put(device.id(), device);
                }
            }
            devices.put(companion.deviceId(), DeviceInfo.ofE2EE(companion.deviceId(), companion.keyIndex()));
            devices.putIfAbsent(DeviceConstants.PRIMARY_DEVICE_ID, DeviceInfo.ofE2EE(DeviceConstants.PRIMARY_DEVICE_ID, 0));

            var validIndexes = new LinkedHashSet<Integer>();
            validIndexes.add(0);
            for (var device : devices.values()) {
                if (!device.isPrimary() && device.id() != DeviceConstants.HOSTED_DEVICE_ID) {
                    validIndexes.add(device.keyIndex());
                }
            }
            validIndexes.add(state.keyIndex());

            var updated = new DeviceListBuilder()
                    .userJid(userJid)
                    .devices(List.copyOf(devices.values()))
                    .timestamp(Instant.now())
                    .rawId(String.valueOf(state.rawId()))
                    .deleted(false)
                    .deletedChangedToHost(false)
                    .advAccountType(ADVEncryptionType.E2EE)
                    .currentIndex(state.keyIndex())
                    .validIndexes(validIndexes)
                    .build();
            store.contactStore().addDeviceList(updated);

            store.accountStore()
                    .setPrimaryAdvRawId(state.rawId())
                    .setPrimaryAdvKeyIndex(state.keyIndex())
                    .setPrimaryAdvTimestamp(Instant.ofEpochSecond(state.timestamp()))
                    .setLinkedDevices(companionJids(updated));
        }
    }

    /**
     * Reacts to a change of the own device list by emitting companion events.
     *
     * <p>Companion JIDs present only in the updated list trigger
     * {@link LinkedCompanionLinkedListener#onCompanionLinked(LinkedWhatsAppClient, LinkedCompanion)}, and
     * JIDs present only in the previous list trigger
     * {@link LinkedCompanionRemovedListener#onCompanionRemoved(LinkedWhatsAppClient, LinkedCompanion)}.
     * The account's linked-device JIDs are replaced with the companions of the updated list. The
     * call is ignored when {@code updated} is {@code null} or {@code userJid} is not the account.
     *
     * @param client the client that owns the store, passed to the listeners
     * @param store the linked store to update, not {@code null}
     * @param userJid the user whose device list changed, not {@code null}
     * @param previous the device list before the change, may be {@code null}
     * @param updated the device list after the change, may be {@code null}
     */
    public static void handleOwnDeviceListChange(LinkedWhatsAppClient client, LinkedWhatsAppStore store, Jid userJid,
                                                 DeviceList previous, DeviceList updated) {
        synchronized (DEVICE_LOCK) {
            if (updated == null || !isSelf(store, userJid)) {
                return;
            }
            var previousCompanions = previous == null ? Map.<Jid, LinkedCompanion>of() : mapDevices(updated.userJid(), previous);
            var updatedCompanions = mapDevices(updated.userJid(), updated);
            var added = updatedCompanions.keySet().stream()
                    .filter(jid -> !previousCompanions.containsKey(jid))
                    .toList();
            var removed = previousCompanions.keySet().stream()
                    .filter(jid -> !updatedCompanions.containsKey(jid))
                    .toList();
            store.accountStore().setLinkedDevices(companionJids(updated));
            for (var jid : added) {
                emitLinked(client, store, updatedCompanions.get(jid));
            }
            for (var jid : removed) {
                emitRemoved(client, store, previousCompanions.get(jid));
            }
        }
    }

    /**
     * Emits companion events for a difference between two sets of companion device JIDs.
     *
     * <p>The key index of each companion is taken from the own device list, or is zero when the
     * device is unknown to it. Primary and hosted device JIDs are ignored.
     *
     * @param client the client that owns the store, passed to the listeners
     * @param store the linked store to read, not {@code null}
     * @param previous the companion JIDs before the change, not {@code null}
     * @param current the companion JIDs after the change, not {@code null}
     */
    public static void emitSnapshotDiff(LinkedWhatsAppClient client, LinkedWhatsAppStore store,
                                        Collection<Jid> previous, Collection<Jid> current) {
        synchronized (DEVICE_LOCK) {
            var self = selfDeviceList(store).orElse(null);
            Set<Jid> previousSet = Set.copyOf(previous);
            Set<Jid> currentSet = Set.copyOf(current);
            for (var jid : currentSet) {
                if (!previousSet.contains(jid) && isCompanionJid(jid)) {
                    emitLinked(client, store, toCompanion(jid, self));
                }
            }
            for (var jid : previousSet) {
                if (!currentSet.contains(jid) && isCompanionJid(jid)) {
                    emitRemoved(client, store, toCompanion(jid, self));
                }
            }
        }
    }

    /**
     * Returns the own device list, looked up by the account phone-number JID and then by its LID.
     *
     * @param store the linked store to read, not {@code null}
     * @return the own device list, or an empty {@link Optional} when none is stored
     */
    private static Optional<DeviceList> selfDeviceList(LinkedWhatsAppStore store) {
        var byJid = store.accountStore().jid()
                .flatMap(jid -> store.contactStore().findDeviceList(jid.toUserJid()));
        if (byJid.isPresent()) {
            return byJid;
        }
        return store.accountStore().lid()
                .flatMap(lid -> store.contactStore().findDeviceList(lid.toUserJid()));
    }

    /**
     * Returns whether a user JID refers to the account, by its phone-number JID or its LID.
     *
     * @param store the linked store to read, not {@code null}
     * @param userJid the JID to compare, not {@code null}
     * @return {@code true} if the user JID matches the account
     */
    private static boolean isSelf(LinkedWhatsAppStore store, Jid userJid) {
        var user = userJid.toUserJid();
        return store.accountStore().jid().map(Jid::toUserJid).filter(user::equals).isPresent()
                || store.accountStore().lid().map(Jid::toUserJid).filter(user::equals).isPresent();
    }

    /**
     * Returns the companion device JIDs of a device list.
     *
     * @param deviceList the device list to read, not {@code null}
     * @return an unmodifiable list of companion device JIDs, possibly empty
     */
    private static List<Jid> companionJids(DeviceList deviceList) {
        var userJid = deviceList.userJid();
        return mapDevices(userJid, deviceList).keySet().stream().toList();
    }

    /**
     * Maps the companion devices of a device list by their device JID.
     *
     * <p>The primary and hosted entries are skipped. Device JIDs are built from {@code userJid}.
     *
     * @param userJid the user JID used to build the device JIDs, not {@code null}
     * @param deviceList the device list to read, not {@code null}
     * @return an insertion-ordered map from device JID to companion, possibly empty
     */
    private static Map<Jid, LinkedCompanion> mapDevices(Jid userJid, DeviceList deviceList) {
        var companions = new LinkedHashMap<Jid, LinkedCompanion>();
        for (var device : deviceList.devices()) {
            if (device.isPrimary() || device.id() == DeviceConstants.HOSTED_DEVICE_ID) {
                continue;
            }
            var deviceJid = device.toDeviceJid(userJid.user(), userJid.server());
            companions.put(deviceJid, new LinkedCompanion(deviceJid, device.id(), Math.max(0, device.keyIndex())));
        }
        return companions;
    }

    /**
     * Returns whether a device JID denotes a companion device.
     *
     * @param jid the device JID to test, not {@code null}
     * @return {@code true} if the device id is neither the primary nor the hosted id
     */
    private static boolean isCompanionJid(Jid jid) {
        return jid.device() != DeviceConstants.PRIMARY_DEVICE_ID && jid.device() != DeviceConstants.HOSTED_DEVICE_ID;
    }

    /**
     * Builds a companion for a device JID, using the key index recorded in the own device list.
     *
     * @param deviceJid the companion device JID, not {@code null}
     * @param self the own device list, may be {@code null}
     * @return the companion, with key index zero when the device is unknown
     */
    private static LinkedCompanion toCompanion(Jid deviceJid, DeviceList self) {
        var keyIndex = OptionalInt.empty();
        if (self != null) {
            keyIndex = self.devices().stream()
                    .filter(device -> device.id() == deviceJid.device())
                    .mapToInt(device -> Math.max(0, device.keyIndex()))
                    .findFirst();
        }
        return new LinkedCompanion(deviceJid, deviceJid.device(), keyIndex.orElse(0));
    }

    /**
     * Starts a virtual thread that delivers a companion-linked event to every matching listener.
     *
     * @param client the client passed to the listeners
     * @param store the linked store whose listeners are notified
     * @param companion the linked companion
     */
    private static void emitLinked(LinkedWhatsAppClient client, LinkedWhatsAppStore store, LinkedCompanion companion) {
        for (var listener : store.listeners()) {
            if (listener instanceof LinkedCompanionLinkedListener typed) {
                Thread.startVirtualThread(() -> typed.onCompanionLinked(client, companion));
            }
        }
    }

    /**
     * Starts a virtual thread that delivers a companion-removed event to every matching listener.
     *
     * @param client the client passed to the listeners
     * @param store the linked store whose listeners are notified
     * @param companion the removed companion
     */
    private static void emitRemoved(LinkedWhatsAppClient client, LinkedWhatsAppStore store, LinkedCompanion companion) {
        for (var listener : store.listeners()) {
            if (listener instanceof LinkedCompanionRemovedListener typed) {
                Thread.startVirtualThread(() -> typed.onCompanionRemoved(client, companion));
            }
        }
    }

    /**
     * The ADV state of the primary account used for a pair-device request.
     *
     * @param rawId the raw device identifier of the ADV identity
     * @param keyIndex the key index assigned to the companion
     * @param timestamp the epoch second embedded in the ADV identity
     */
    public record PrimaryAdvState(int rawId, int keyIndex, long timestamp) {
    }
}
