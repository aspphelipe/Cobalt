package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPairDeviceRequest;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPairDeviceResponse;
import com.github.auties00.cobalt.wire.stanza.iq.md.IqPrimaryHelloRequest;
import com.github.auties00.cobalt.wire.stanza.smax.mdcompanion.SmaxMdCompanionFinishNotifyPrimaryResponse;
import com.github.auties00.cobalt.wire.stanza.smax.mdcompanion.SmaxMdCompanionHelloNotifyPrimaryResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class PrimaryLinkingWireModelsTest {
    @Test
    @DisplayName("builds the primary pair-device IQ with ref, pub-key, identity, key-index-list and pem")
    void buildsPairDevice() {
        var request = new IqPairDeviceRequest("ref".getBytes(StandardCharsets.UTF_8), "pub", new byte[]{1},
                new byte[]{2}, 1234L, new byte[]{3});
        var stanza = request.toStanza().build();
        assertEquals("iq", stanza.description());
        assertEquals("md", stanza.getAttributeAsString("xmlns").orElseThrow());
        var payload = stanza.getChild("pair-device").orElseThrow();
        assertEquals("ref", new String(payload.getChild("ref").orElseThrow().toContentBytes().orElseThrow(), StandardCharsets.UTF_8));
        assertEquals("pub", payload.getChild("pub-key").orElseThrow().toContentBytes().map(bytes -> new String(bytes, StandardCharsets.UTF_8)).orElseThrow());
        assertArrayEquals(new byte[]{1}, payload.getChild("device-identity").orElseThrow().toContentBytes().orElseThrow());
        var list = payload.getChild("key-index-list").orElseThrow();
        assertEquals(1234L, list.getAttributeAsLong("ts").orElseThrow());
        assertArrayEquals(new byte[]{2}, list.toContentBytes().orElseThrow());
        var outerPem = payload.getChild("pem").orElseThrow();
        assertEquals("rsa2048", outerPem.getAttributeAsString("algorithm").orElseThrow());
        assertArrayEquals(new byte[]{3}, outerPem.getChild("pem").orElseThrow().toContentBytes().orElseThrow());
        assertEquals(432000L, outerPem.getChild("ttl").orElseThrow().getAttributeAsLong("ts_s").orElseThrow());
        assertEquals("1", outerPem.getChild("key_id").orElseThrow().toContentString().orElseThrow());
        assertEquals("1", payload.getChild("companion_qr_origin_source").orElseThrow().toContentString().orElseThrow());
    }

    @Test
    @DisplayName("builds the primary_hello IQ and parses success/error responses")
    void buildsPrimaryHelloAndParsesResponses() {
        var request = new IqPrimaryHelloRequest(new byte[]{1}, new byte[]{2}, new byte[]{3});
        var stanza = request.toStanza().build();
        var reg = stanza.getChild("link_code_companion_reg").orElseThrow();
        assertEquals("primary_hello", reg.getAttributeAsString("stage").orElseThrow());

        var ok = new StanzaBuilder().description("iq").attribute("type", "result")
                .attribute("id", "1")
                .content(new StanzaBuilder().description("device").attribute("jid", Jid.of("5511999999999:2@s.whatsapp.net")).build())
                .build();
        var parsedOk = IqPairDeviceResponse.of(ok).orElseThrow();
        assertInstanceOf(IqPairDeviceResponse.Success.class, parsedOk);
        assertEquals(2, ((IqPairDeviceResponse.Success) parsedOk).deviceJid().device());

        var error = new StanzaBuilder().description("iq").attribute("type", "error")
                .content(new StanzaBuilder().description("error").attribute("code", 496).attribute("text", "too old").build())
                .build();
        var parsedErr = IqPairDeviceResponse.of(error).orElseThrow();
        assertInstanceOf(IqPairDeviceResponse.Error.class, parsedErr);
        assertEquals(496, ((IqPairDeviceResponse.Error) parsedErr).code());
    }

    @Test
    @DisplayName("parses companion_hello and companion_finish notifications")
    void parsesNotifications() {
        var helloStanza = new StanzaBuilder().description("notification").attribute("type", "link_code_companion_reg").attribute("id", "n1")
                .content(new StanzaBuilder().description("link_code_companion_reg").attribute("stage", "companion_hello")
                        .content(new StanzaBuilder().description("link_code_pairing_wrapped_companion_ephemeral_pub").content(new byte[]{1}).build(),
                                new StanzaBuilder().description("companion_server_auth_key_pub").content(new byte[]{2}).build(),
                                new StanzaBuilder().description("link_code_pairing_ref").content(new byte[]{3}).build(),
                                new StanzaBuilder().description("companion_platform_id").content("edge".getBytes(StandardCharsets.UTF_8)).build(),
                                new StanzaBuilder().description("companion_platform_display").content("Edge (Windows)".getBytes(StandardCharsets.UTF_8)).build())
                        .build())
                .build();
        var hello = SmaxMdCompanionHelloNotifyPrimaryResponse.of(helloStanza).orElseThrow();
        assertEquals("n1", hello.notificationId());
        assertArrayEquals(new byte[]{1}, hello.wrappedCompanionEphemeralPub());
        assertArrayEquals(new byte[]{2}, hello.companionServerAuthKeyPub());
        assertArrayEquals(new byte[]{3}, hello.linkCodePairingRef());
        assertEquals("edge", hello.companionPlatformId());
        assertEquals("Edge (Windows)", hello.companionPlatformDisplay());

        var finishStanza = new StanzaBuilder().description("notification").attribute("type", "link_code_companion_reg").attribute("id", "n2")
                .content(new StanzaBuilder().description("link_code_companion_reg").attribute("stage", "companion_finish")
                        .content(new StanzaBuilder().description("link_code_pairing_wrapped_key_bundle").content(new byte[]{4}).build(),
                                new StanzaBuilder().description("companion_identity_public").content(new byte[]{5}).build(),
                                new StanzaBuilder().description("link_code_pairing_ref").content(new byte[]{3}).build())
                        .build())
                .build();
        var finish = SmaxMdCompanionFinishNotifyPrimaryResponse.of(finishStanza).orElseThrow();
        assertArrayEquals(new byte[]{4}, finish.wrappedKeyBundle());
        assertArrayEquals(new byte[]{5}, finish.companionIdentityPublic());
        assertArrayEquals(new byte[]{3}, finish.linkCodePairingRef());
        assertTrue(SmaxMdCompanionHelloNotifyPrimaryResponse.of(finishStanza).isEmpty());
    }
}
