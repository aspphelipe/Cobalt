package com.github.auties00.cobalt.pairing.http;

import com.alibaba.fastjson2.JSON;
import com.github.auties00.cobalt.client.linked.CompanionLinkServerOptions;
import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.listener.WhatsAppListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionLinkedListener;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class CompanionLinkServerTest {
    private static final Jid COMPANION_JID = Jid.of("5511999999999:2@s.whatsapp.net");

    private static final class FakeBackend implements CompanionLinkBackend {
        private final List<WhatsAppListener> listeners = new CopyOnWriteArrayList<>();
        private volatile LinkedCompanionPairingRequest pending;
        private final List<Jid> unpaired = new CopyOnWriteArrayList<>();

        @Override public boolean connected() { return true; }
        @Override public Long phoneNumber() { return 5511999999999L; }
        @Override public LinkedCompanionLinkResult linkByQr(String qr) {
            if ("bad".equals(qr)) throw new WhatsAppCompanionLinkException.InvalidQr("bad qr");
            return new LinkedCompanionLinkResult(COMPANION_JID, 2, 1);
        }
        @Override public Optional<LinkedCompanionPairingRequest> pendingRequest() { return Optional.ofNullable(pending); }
        @Override public LinkedCompanionLinkResult linkByPairingCode(String code) {
            if ("bad".equals(code)) throw new WhatsAppCompanionLinkException.InvalidPairingCode("bad code");
            if (pending == null) throw new WhatsAppCompanionLinkException.NoPendingRequest();
            return new LinkedCompanionLinkResult(COMPANION_JID, 2, 1);
        }
        @Override public List<LinkedCompanion> companions(boolean refresh) {
            return List.of(new LinkedCompanion(COMPANION_JID, 2, 1));
        }
        @Override public void unpair(Jid companion) { unpaired.add(companion); }
        @Override public void addListener(WhatsAppListener listener) { listeners.add(listener); }
        @Override public void removeListener(WhatsAppListener listener) { listeners.remove(listener); }

        void fireLinked(LinkedCompanion companion) {
            for (var listener : listeners) {
                if (listener instanceof LinkedCompanionLinkedListener typed) {
                    typed.onCompanionLinked(null, companion);
                }
            }
        }
    }

    private static HttpResponse<String> send(HttpClient http, String url, String token, String body) throws Exception {
        var builder = HttpRequest.newBuilder(URI.create(url));
        if (token != null) builder.header("Authorization", "Bearer " + token);
        if (body != null) {
            builder.header("Content-Type", "application/json");
            builder.POST(HttpRequest.BodyPublishers.ofString(body));
        } else {
            builder.GET();
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("serves authenticated routes, maps errors and exposes companions")
    void servesRoutes() throws Exception {
        var backend = new FakeBackend();
        var server = new CompanionLinkServer(new CompanionLinkServerOptions("127.0.0.1", 0, "secret", null, null), backend);
        server.start();
        try {
            var http = HttpClient.newHttpClient();
            var base = "http://127.0.0.1:" + server.port();

            var unauthorized = send(http, base + "/health", null, null);
            assertEquals(401, unauthorized.statusCode());
            assertTrue(unauthorized.body().contains("unauthorized"));

            var health = send(http, base + "/health", "secret", null);
            assertEquals(200, health.statusCode());
            assertTrue(health.body().contains("\"connected\":true"));
            assertTrue(health.body().contains("\"phone\":\"5511999999999\""));

            var qr = send(http, base + "/companions/qr", "secret", "{\"qr\":\"good\"}");
            assertEquals(200, qr.statusCode());
            assertTrue(qr.body().contains("\"deviceId\":2"));

            var invalidQr = send(http, base + "/companions/qr", "secret", "{\"qr\":\"bad\"}");
            assertEquals(400, invalidQr.statusCode());
            assertTrue(invalidQr.body().contains("invalid_qr"));

            var missingQr = send(http, base + "/companions/qr", "secret", "{}");
            assertEquals(400, missingQr.statusCode());
            assertTrue(missingQr.body().contains("invalid_request"));

            var malformed = send(http, base + "/companions/qr", "secret", "not-json");
            assertEquals(400, malformed.statusCode());
            assertTrue(malformed.body().contains("invalid_request"));

            backend.pending = new LinkedCompanionPairingRequest("edge", "Edge (Windows)", Instant.parse("2030-01-01T00:00:00Z"));
            var pending = send(http, base + "/companions/pending", "secret", null);
            assertEquals(200, pending.statusCode());
            assertTrue(pending.body().contains("\"platformId\":\"edge\""));

            backend.pending = null;
            var noPending = send(http, base + "/companions/pending", "secret", null);
            assertEquals(200, noPending.statusCode());
            assertTrue(noPending.body().contains("\"pending\":null"));

            var badCode = send(http, base + "/companions/paircode", "secret", "{\"code\":\"bad\"}");
            assertEquals(400, badCode.statusCode());
            assertTrue(badCode.body().contains("invalid_pairing_code"));

            var missingPending = send(http, base + "/companions/paircode", "secret", "{\"code\":\"12345678\"}");
            assertEquals(409, missingPending.statusCode());
            assertTrue(missingPending.body().contains("no_pending_pairing_request"));

            backend.pending = new LinkedCompanionPairingRequest("edge", "Edge (Windows)", Instant.parse("2030-01-01T00:00:00Z"));
            var paircode = send(http, base + "/companions/paircode", "secret", "{\"code\":\"1234-5678\"}");
            assertEquals(200, paircode.statusCode());
            assertTrue(paircode.body().contains("\"deviceId\":2"));

            var companions = send(http, base + "/companions", "secret", null);
            assertEquals(200, companions.statusCode());
            assertTrue(companions.body().contains("\"deviceId\":2"));

            var unpair = send(http, base + "/companions/unpair", "secret",
                    "{\"jid\":\"" + COMPANION_JID + "\"}");
            assertEquals(200, unpair.statusCode());
            assertEquals(List.of(COMPANION_JID), backend.unpaired);

            var unknownUnpair = send(http, base + "/companions/unpair", "secret",
                    "{\"jid\":\"5511888888888:2@s.whatsapp.net\"}");
            assertEquals(400, unknownUnpair.statusCode());

            var unknown = send(http, base + "/nope", "secret", null);
            assertEquals(404, unknown.statusCode());
            assertTrue(unknown.body().contains("not_found"));

            var wrongMethod = send(http, base + "/health", "secret", "{}");
            assertEquals(405, wrongMethod.statusCode());
            assertTrue(wrongMethod.body().contains("method_not_allowed"));
        } finally {
            server.stop();
        }
    }

    @Test
    @DisplayName("delivers signed companion_linked webhook events")
    void deliversSignedWebhook() throws Exception {
        var received = new AtomicReference<String>();
        var signature = new AtomicReference<String>();
        var latch = new CountDownLatch(1);
        var receiver = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        receiver.createContext("/hook", exchange -> {
            try (exchange) {
                received.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                signature.set(exchange.getRequestHeaders().getFirst("X-Cobalt-Signature"));
                exchange.sendResponseHeaders(200, -1);
                latch.countDown();
            }
        });
        receiver.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
        receiver.start();
        var backend = new FakeBackend();
        var hookUrl = URI.create("http://127.0.0.1:" + receiver.getAddress().getPort() + "/hook");
        var server = new CompanionLinkServer(new CompanionLinkServerOptions("127.0.0.1", 0, "secret", hookUrl, "whsec"), backend);
        server.start();
        try {
            backend.fireLinked(new LinkedCompanion(COMPANION_JID, 2, 1));
            assertTrue(latch.await(10, TimeUnit.SECONDS));
            var body = received.get();
            assertNotNull(body);
            assertTrue(body.contains("\"event\":\"companion_linked\""));
            assertTrue(body.contains("\"deviceId\":2"));
            var sig = signature.get();
            assertNotNull(sig);
            assertTrue(sig.startsWith("sha256="));
            assertEquals("sha256=" + hmacHex(body.getBytes(StandardCharsets.UTF_8), "whsec"), sig);
            assertEquals(2, JSON.parseObject(body).getJSONObject("data").getIntValue("deviceId"));
        } finally {
            server.stop();
            receiver.stop(0);
        }
    }

    private static String hmacHex(byte[] body, String secret) throws Exception {
        var mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return java.util.HexFormat.of().formatHex(mac.doFinal(body));
    }
}
