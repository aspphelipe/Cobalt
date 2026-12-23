package com.github.auties00.cobalt.stream.notification.device;

import com.github.auties00.cobalt.ack.AckSender;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.client.linked.LinkedWhatsAppClient;
import com.github.auties00.cobalt.pairing.PrimaryPairingService;
import com.github.auties00.cobalt.stanza.model.Stanza;
import com.github.auties00.cobalt.stanza.model.StanzaBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

final class PrimaryPairingNotificationRoutingTest {
    @Test
    @DisplayName("routes companion_hello and companion_finish to the primary service when it is enabled")
    void routesPrimaryStages() {
        var seen = new ArrayList<String>();
        PrimaryPairingService primary = new PrimaryPairingService() {
            public boolean isEnabled() { return true; }
            public LinkedCompanionLinkResult linkByQr(String qr) { throw new UnsupportedOperationException(); }
            public Optional<LinkedCompanionPairingRequest> pendingRequest() { return Optional.empty(); }
            public LinkedCompanionLinkResult linkByPairingCode(String code) { throw new UnsupportedOperationException(); }
            public void handleCompanionHello(Stanza notification) { seen.add("hello"); }
            public void handleCompanionFinish(Stanza notification) { seen.add("finish"); }
        };
        var client = (LinkedWhatsAppClient) java.lang.reflect.Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class[]{LinkedWhatsAppClient.class},
                (proxy, method, args) -> null);
        var handler = new NotificationLinkingStreamHandler(client, null, null, null, null, new AckSender(client), primary);
        for (var stage : new String[]{"companion_hello", "companion_finish"}) {
            handler.handle(new StanzaBuilder().description("notification").attribute("type", "link_code_companion_reg")
                    .content(new StanzaBuilder().description("link_code_companion_reg").attribute("stage", stage).build())
                    .build());
        }
        assertEquals(List.of("hello", "finish"), seen);
    }
}
