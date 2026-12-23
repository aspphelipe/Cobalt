package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.meta.annotation.WhatsAppMobileClass;
import com.github.auties00.cobalt.meta.model.WhatsAppMobilePlatform;
import com.github.auties00.cobalt.wire.core.util.DataUtils;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVDeviceIdentity;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVDeviceIdentityBuilder;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVDeviceIdentitySpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVEncryptionType;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVKeyIndexListBuilder;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVKeyIndexListSpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentityBuilder;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentityHMACBuilder;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentityHMACSpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentitySpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedKeyIndexListBuilder;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedKeyIndexListSpec;
import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;

import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;

/**
 * Builds the ADV signed identity and key index list delivered to the companion during pair-device.
 *
 * <p>The primary account signs the companion identity together with the device identity details,
 * wraps the result with an HMAC keyed by the ADV secret, and signs the list of valid key indexes
 * for the companion device.
 */
@WhatsAppMobileClass(className = "CompanionDeviceAdvUtil", platform = WhatsAppMobilePlatform.ANDROID)
final class PrimaryPairingAdv {
    /**
     * The prefix prepended to the account signature message.
     */
    private static final byte[] ACCOUNT_SIGNATURE_PREFIX = {0x06, 0x00};

    /**
     * The prefix prepended to the key index list signature message.
     */
    private static final byte[] KEY_INDEX_LIST_SIGNATURE_PREFIX = {0x06, 0x02};

    /**
     * Length in bytes of the companion identity public key and the ADV secret.
     */
    private static final int KEY_LENGTH = 32;

    /**
     * Prevents instantiation of this utility class.
     */
    private PrimaryPairingAdv() {
    }

    /**
     * Builds the wrapped ADV device identity and the signed key index list for a companion device.
     *
     * <p>The device identity details carry the raw id, timestamp, key index and E2EE account and
     * device types. The account signature covers the {@code 0x06 0x00} prefix, the encoded details
     * and the companion identity public key. The wrapped identity is authenticated with an
     * HMAC-SHA256 over the signed identity bytes keyed by the ADV secret. The key index list contains
     * index {@code 0}, every non-null companion key index and the current key index, in insertion
     * order without duplicates, and is signed over the {@code 0x06 0x02} prefix and its encoded
     * details.
     *
     * @param rawId the raw device identifier embedded in the ADV details
     * @param timestamp the instant embedded in the ADV details and key index list, must not be {@code null}
     * @param keyIndex the current key index of the companion device
     * @param companionKeyIndexes the additional key indexes the companion reports as valid, may be
     *                            empty but its non-null entries are included in the list
     * @param primaryIdentity the primary account identity key pair used for signing
     * @param companionIdentity the 32-byte companion identity public key
     * @param advSecret the 32-byte ADV secret used as the HMAC key
     * @return the encoded wrapped identity, the encoded signed key index list and the derived metadata
     * @throws GeneralSecurityException if the HMAC-SHA256 computation fails
     * @throws NullPointerException if {@code timestamp}, {@code primaryIdentity}, {@code companionIdentity}
     *                              or {@code advSecret} is {@code null}
     * @throws IllegalArgumentException if {@code companionIdentity} or {@code advSecret} is not 32 bytes long
     */
    static PrimaryPairingAdvData build(int rawId, Instant timestamp, int keyIndex, List<Integer> companionKeyIndexes,
                                       SignalIdentityKeyPair primaryIdentity, byte[] companionIdentity, byte[] advSecret)
            throws GeneralSecurityException {
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        Objects.requireNonNull(primaryIdentity, "primaryIdentity must not be null");
        Objects.requireNonNull(companionIdentity, "companionIdentity must not be null");
        Objects.requireNonNull(advSecret, "advSecret must not be null");
        if (companionIdentity.length != KEY_LENGTH) {
            throw new IllegalArgumentException("companionIdentity must be " + KEY_LENGTH + " bytes");
        }
        if (advSecret.length != KEY_LENGTH) {
            throw new IllegalArgumentException("advSecret must be " + KEY_LENGTH + " bytes");
        }

        var detailsIdentity = new ADVDeviceIdentityBuilder()
                .rawId(rawId)
                .timestamp(timestamp)
                .keyIndex(keyIndex)
                .accountType(ADVEncryptionType.E2EE)
                .deviceType(ADVEncryptionType.E2EE)
                .build();
        var details = ADVDeviceIdentitySpec.encode(detailsIdentity);
        var accountMessage = DataUtils.concatByteArrays(ACCOUNT_SIGNATURE_PREFIX, details, companionIdentity);
        var accountSignature = Curve25519.sign(primaryIdentity.privateKey().toEncodedPoint(), accountMessage);
        var signedIdentity = new ADVSignedDeviceIdentityBuilder()
                .details(details)
                .accountSignatureKey(primaryIdentity.publicKey().toEncodedPoint())
                .accountSignature(accountSignature)
                .build();
        var signedBytes = ADVSignedDeviceIdentitySpec.encode(signedIdentity);
        var hmac = PrimaryPairingCrypto.hmacSha256(advSecret, signedBytes);
        var wrappedIdentity = new ADVSignedDeviceIdentityHMACBuilder()
                .details(signedBytes)
                .hmac(hmac)
                .accountType(ADVEncryptionType.E2EE)
                .build();
        var wrappedBytes = ADVSignedDeviceIdentityHMACSpec.encode(wrappedIdentity);

        var validIndexes = new LinkedHashSet<Integer>();
        validIndexes.add(0);
        if (companionKeyIndexes != null) {
            for (var index : companionKeyIndexes) {
                if (index != null) {
                    validIndexes.add(index);
                }
            }
        }
        validIndexes.add(keyIndex);
        var keyIndexList = new ADVKeyIndexListBuilder()
                .rawId(rawId)
                .timestamp(timestamp)
                .currentIndex(keyIndex)
                .validIndexes(new ArrayList<>(validIndexes))
                .accountType(ADVEncryptionType.E2EE)
                .build();
        var listDetails = ADVKeyIndexListSpec.encode(keyIndexList);
        var listSignature = Curve25519.sign(
                primaryIdentity.privateKey().toEncodedPoint(),
                DataUtils.concatByteArrays(KEY_INDEX_LIST_SIGNATURE_PREFIX, listDetails)
        );
        var signedList = new ADVSignedKeyIndexListBuilder()
                .details(listDetails)
                .accountSignature(listSignature)
                .build();

        return new PrimaryPairingAdvData(
                wrappedBytes,
                ADVSignedKeyIndexListSpec.encode(signedList),
                timestamp.getEpochSecond(),
                keyIndex
        );
    }
}

/**
 * The output of {@link PrimaryPairingAdv#build(int, Instant, int, List, SignalIdentityKeyPair, byte[], byte[])}.
 *
 * <p>The byte arrays are the encoded protobuf messages that the pair-device payload carries.
 *
 * @param deviceIdentity the encoded {@code ADVSignedDeviceIdentityHMAC} wrapping the signed identity
 * @param signedKeyIndexList the encoded {@code ADVSignedKeyIndexList} for the companion device
 * @param timestamp the epoch second of the instant used to build the identity
 * @param keyIndex the current key index of the companion device
 */
record PrimaryPairingAdvData(byte[] deviceIdentity, byte[] signedKeyIndexList, long timestamp, int keyIndex) {
}
