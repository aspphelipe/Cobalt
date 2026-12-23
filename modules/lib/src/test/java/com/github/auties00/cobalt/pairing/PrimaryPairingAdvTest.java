package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.wire.core.util.DataUtils;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVDeviceIdentitySpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVKeyIndexListSpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentityHMACSpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedDeviceIdentitySpec;
import com.github.auties00.cobalt.wire.linked.device.identity.ADVSignedKeyIndexListSpec;
import com.github.auties00.curve25519.Curve25519;
import com.github.auties00.libsignal.key.SignalIdentityKeyPair;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("PrimaryPairingAdv")
class PrimaryPairingAdvTest {
    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    @DisplayName("wraps a signed identity authenticated by the ADV secret HMAC")
    void wrappedIdentityHmac() throws Exception {
        var fixture = fixture();

        var wrapped = ADVSignedDeviceIdentityHMACSpec.decode(fixture.data().deviceIdentity());
        assertArrayEquals(
                PrimaryPairingCrypto.hmacSha256(fixture.advSecret(), wrapped.details().orElseThrow()),
                wrapped.hmac().orElseThrow()
        );
    }

    @Test
    @DisplayName("signs the account identity with the primary identity key")
    void accountSignature() throws Exception {
        var fixture = fixture();
        var wrapped = ADVSignedDeviceIdentityHMACSpec.decode(fixture.data().deviceIdentity());
        var signed = ADVSignedDeviceIdentitySpec.decode(wrapped.details().orElseThrow());
        var details = signed.details().orElseThrow();

        assertTrue(Curve25519.verifySignature(
                fixture.primary().publicKey().toEncodedPoint(),
                DataUtils.concatByteArrays(new byte[]{0x06, 0x00}, details, fixture.companionIdentity()),
                signed.accountSignature().orElseThrow()
        ));

        var deviceIdentity = ADVDeviceIdentitySpec.decode(details);
        assertEquals(2, deviceIdentity.keyIndex().orElseThrow());
        assertEquals(42, deviceIdentity.rawId().orElseThrow());
        assertEquals(fixture.timestamp(), deviceIdentity.timestamp().orElseThrow());
    }

    @Test
    @DisplayName("signs the key index list with the primary identity key and lists valid indexes")
    void keyIndexList() throws Exception {
        var fixture = fixture();
        var signedList = ADVSignedKeyIndexListSpec.decode(fixture.data().signedKeyIndexList());
        var listDetails = signedList.details().orElseThrow();

        assertTrue(Curve25519.verifySignature(
                fixture.primary().publicKey().toEncodedPoint(),
                DataUtils.concatByteArrays(new byte[]{0x06, 0x02}, listDetails),
                signedList.accountSignature().orElseThrow()
        ));

        var keyIndexList = ADVKeyIndexListSpec.decode(listDetails);
        assertEquals(42, keyIndexList.rawId().orElseThrow());
        assertEquals(2, keyIndexList.currentIndex().orElseThrow());
        assertEquals(List.of(0, 1, 2), keyIndexList.validIndexes());
    }

    @Test
    @DisplayName("exposes the epoch second timestamp and key index in the result")
    void resultMetadata() throws Exception {
        var fixture = fixture();

        assertEquals(1_700_000_123L, fixture.data().timestamp());
        assertEquals(2, fixture.data().keyIndex());
    }

    @Test
    @DisplayName("rejects companion identity keys that are not 32 bytes")
    void rejectsInvalidCompanionIdentity() {
        var primary = SignalIdentityKeyPair.random();
        assertThrows(IllegalArgumentException.class, () -> PrimaryPairingAdv.build(
                42, Instant.ofEpochSecond(1_700_000_123L), 2, List.of(1), primary, new byte[31], randomBytes()));
    }

    @Test
    @DisplayName("rejects ADV secrets that are not 32 bytes")
    void rejectsInvalidAdvSecret() {
        var primary = SignalIdentityKeyPair.random();
        assertThrows(IllegalArgumentException.class, () -> PrimaryPairingAdv.build(
                42, Instant.ofEpochSecond(1_700_000_123L), 2, List.of(1), primary, randomBytes(), new byte[33]));
    }

    private record Fixture(SignalIdentityKeyPair primary, byte[] companionIdentity, byte[] advSecret,
                           Instant timestamp, PrimaryPairingAdvData data) {
    }

    private static Fixture fixture() throws Exception {
        var primary = SignalIdentityKeyPair.random();
        var companionIdentity = randomBytes();
        var advSecret = randomBytes();
        var timestamp = Instant.ofEpochSecond(1_700_000_123L);
        var data = PrimaryPairingAdv.build(42, timestamp, 2, List.of(1), primary, companionIdentity, advSecret);
        return new Fixture(primary, companionIdentity, advSecret, timestamp, data);
    }

    private static byte[] randomBytes() {
        var bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
}
