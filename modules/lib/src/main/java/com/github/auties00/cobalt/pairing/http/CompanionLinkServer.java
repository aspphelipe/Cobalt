package com.github.auties00.cobalt.pairing.http;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.alibaba.fastjson2.JSONWriter;
import com.github.auties00.cobalt.client.linked.CompanionLinkServerOptions;
import com.github.auties00.cobalt.client.linked.LinkedCompanion;
import com.github.auties00.cobalt.client.linked.LinkedCompanionLinkResult;
import com.github.auties00.cobalt.client.linked.LinkedCompanionPairingRequest;
import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.github.auties00.cobalt.listener.WhatsAppListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionLinkedListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionPairingRequestedListener;
import com.github.auties00.cobalt.listener.linked.LinkedCompanionRemovedListener;
import com.github.auties00.cobalt.telemetry.log.Log;
import com.github.auties00.cobalt.wire.core.jid.Jid;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executors;

/**
 * Embedded HTTP server exposing the primary-side companion linking routes for a gateway.
 *
 * <p>The server binds a {@link HttpServer} on virtual threads, authenticates every request with a
 * Bearer token and optionally posts companion lifecycle events to a signed webhook.
 */
public final class CompanionLinkServer {
    /**
     * The logger for {@link CompanionLinkServer}.
     */
    private static final System.Logger LOGGER = Log.get(CompanionLinkServer.class);

    /**
     * The shared HTTP client used for webhook deliveries.
     */
    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();

    /**
     * The server configuration.
     */
    private final CompanionLinkServerOptions options;

    /**
     * The backend driving the client.
     */
    private final CompanionLinkBackend backend;

    /**
     * The running HTTP server, or {@code null} while stopped.
     */
    private volatile HttpServer server;

    /**
     * The listener forwarding linked companion events to the webhook.
     */
    private final WhatsAppListener linkedListener = (LinkedCompanionLinkedListener) (client, companion) ->
            deliver("companion_linked", companionJson(companion));

    /**
     * The listener forwarding removed companion events to the webhook.
     */
    private final WhatsAppListener removedListener = (LinkedCompanionRemovedListener) (client, companion) ->
            deliver("companion_removed", companionJson(companion));

    /**
     * The listener forwarding pending pairing-code requests to the webhook.
     */
    private final WhatsAppListener pairingRequestedListener = (LinkedCompanionPairingRequestedListener) (client, request) ->
            deliver("companion_pairing_requested", requestJson(request));

    /**
     * Creates a server for the given options and backend.
     *
     * @param options the server options, not {@code null}
     * @param backend the backend, not {@code null}
     * @throws NullPointerException if either argument is {@code null}
     */
    public CompanionLinkServer(CompanionLinkServerOptions options, CompanionLinkBackend backend) {
        this.options = Objects.requireNonNull(options, "options cannot be null");
        this.backend = Objects.requireNonNull(backend, "backend cannot be null");
    }

    /**
     * Starts the HTTP server and registers its event listeners.
     *
     * @throws IllegalStateException if the server is already running or the port cannot be bound
     */
    public synchronized void start() {
        if (server != null) {
            throw new IllegalStateException("companion link server already running");
        }
        try {
            var address = options.bindAddress() == null
                    ? new InetSocketAddress(options.port())
                    : new InetSocketAddress(options.bindAddress(), options.port());
            var created = HttpServer.create(address, 0);
            created.createContext("/", this::handle);
            created.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
            backend.addListener(linkedListener);
            backend.addListener(removedListener);
            backend.addListener(pairingRequestedListener);
            created.start();
            this.server = created;
        } catch (IOException exception) {
            throw new IllegalStateException("Failed to bind companion link server", exception);
        }
    }

    /**
     * Stops the server and unregisters its listeners; a no-op when stopped.
     */
    public synchronized void stop() {
        var running = server;
        if (running == null) {
            return;
        }
        backend.removeListener(linkedListener);
        backend.removeListener(removedListener);
        backend.removeListener(pairingRequestedListener);
        running.stop(0);
        this.server = null;
    }

    /**
     * Returns the effective bound port, or {@code -1} when not running.
     *
     * @return the bound port or {@code -1}
     */
    public int port() {
        var running = server;
        return running == null ? -1 : running.getAddress().getPort();
    }

    /**
     * Routes one HTTP request to the matching handler.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the response cannot be written
     */
    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!authorized(exchange)) {
                respondError(exchange, 401, "unauthorized", "Invalid or missing Bearer token", null);
                return;
            }
            var path = exchange.getRequestURI().getPath();
            var method = exchange.getRequestMethod();
            try {
                switch (path) {
                    case "/health" -> { if (!requireGet(exchange, method)) return; handleHealth(exchange); }
                    case "/companions/qr" -> { if (!requirePost(exchange, method)) return; handleQr(exchange); }
                    case "/companions/pending" -> { if (!requireGet(exchange, method)) return; handlePending(exchange); }
                    case "/companions/paircode" -> { if (!requirePost(exchange, method)) return; handlePaircode(exchange); }
                    case "/companions" -> { if (!requireGet(exchange, method)) return; handleCompanions(exchange); }
                    case "/companions/unpair" -> { if (!requirePost(exchange, method)) return; handleUnpair(exchange); }
                    default -> respondError(exchange, 404, "not_found", "Unknown route", null);
                }
            } catch (WhatsAppCompanionLinkException exception) {
                respondLinkError(exchange, exception);
            } catch (IllegalArgumentException exception) {
                respondError(exchange, 400, "invalid_request", exception.getMessage(), null);
            } catch (RuntimeException exception) {
                if (Log.ERROR) LOGGER.log(System.Logger.Level.ERROR, "companion link server request failed", exception);
                respondError(exchange, 500, "internal_error", "Internal server error", null);
            }
        }
    }

    /**
     * Rejects non-GET requests with a 405 when {@code method} is not GET.
     *
     * @param exchange the HTTP exchange
     * @param method   the request method
     * @return {@code true} when the method is GET
     * @throws IOException if the error response cannot be written
     */
    private boolean requireGet(HttpExchange exchange, String method) throws IOException {
        if ("GET".equalsIgnoreCase(method)) {
            return true;
        }
        respondError(exchange, 405, "method_not_allowed", "Method not allowed", null);
        return false;
    }

    /**
     * Rejects non-POST requests with a 405 when {@code method} is not POST.
     *
     * @param exchange the HTTP exchange
     * @param method   the request method
     * @return {@code true} when the method is POST
     * @throws IOException if the error response cannot be written
     */
    private boolean requirePost(HttpExchange exchange, String method) throws IOException {
        if ("POST".equalsIgnoreCase(method)) {
            return true;
        }
        respondError(exchange, 405, "method_not_allowed", "Method not allowed", null);
        return false;
    }

    /**
     * Answers {@code GET /health}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the response cannot be written
     */
    private void handleHealth(HttpExchange exchange) throws IOException {
        var out = new JSONObject();
        out.put("status", "ok");
        out.put("connected", backend.connected());
        var phone = backend.phoneNumber();
        out.put("phone", phone == null ? null : String.valueOf(phone));
        respondJson(exchange, 200, out);
    }

    /**
     * Answers {@code POST /companions/qr}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the body cannot be read or the response cannot be written
     */
    private void handleQr(HttpExchange exchange) throws IOException {
        var body = readJson(exchange);
        var qr = body.getString("qr");
        if (qr == null || qr.isBlank()) {
            throw new IllegalArgumentException("Missing qr field");
        }
        var result = backend.linkByQr(qr);
        var out = new JSONObject();
        out.put("companion", companionJson(result));
        respondJson(exchange, 200, out);
    }

    /**
     * Answers {@code GET /companions/pending}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the response cannot be written
     */
    private void handlePending(HttpExchange exchange) throws IOException {
        var out = new JSONObject();
        out.put("pending", backend.pendingRequest().map(this::requestJson).orElse(null));
        respondJson(exchange, 200, out);
    }

    /**
     * Answers {@code POST /companions/paircode}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the body cannot be read or the response cannot be written
     */
    private void handlePaircode(HttpExchange exchange) throws IOException {
        var body = readJson(exchange);
        var code = body.getString("code");
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("Missing code field");
        }
        var result = backend.linkByPairingCode(code);
        var out = new JSONObject();
        out.put("companion", companionJson(result));
        respondJson(exchange, 200, out);
    }

    /**
     * Answers {@code GET /companions}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the response cannot be written
     */
    private void handleCompanions(HttpExchange exchange) throws IOException {
        var query = parseQuery(exchange.getRequestURI().getRawQuery());
        var refresh = "1".equals(query.get("refresh"));
        var arr = new JSONArray();
        for (var companion : backend.companions(refresh)) {
            arr.add(companionJson(companion));
        }
        var out = new JSONObject();
        out.put("companions", arr);
        respondJson(exchange, 200, out);
    }

    /**
     * Answers {@code POST /companions/unpair}.
     *
     * @param exchange the HTTP exchange
     * @throws IOException if the body cannot be read or the response cannot be written
     */
    private void handleUnpair(HttpExchange exchange) throws IOException {
        var body = readJson(exchange);
        var rawJid = body.getString("jid");
        if (rawJid == null || rawJid.isBlank()) {
            throw new IllegalArgumentException("Missing jid field");
        }
        Jid jid;
        try {
            jid = Jid.of(rawJid);
        } catch (RuntimeException exception) {
            throw new IllegalArgumentException("Invalid jid");
        }
        var matches = backend.companions(false).stream().anyMatch(c -> c.jid().equals(jid));
        if (!matches) {
            throw new IllegalArgumentException("Companion is not linked to this account");
        }
        backend.unpair(jid);
        var out = new JSONObject();
        out.put("unpaired", jid.toString());
        respondJson(exchange, 200, out);
    }

    /**
     * Parses the request body as a JSON object.
     *
     * @param exchange the HTTP exchange
     * @return the parsed object
     * @throws IOException if the body cannot be read
     */
    private JSONObject readJson(HttpExchange exchange) throws IOException {
        var body = exchange.getRequestBody().readAllBytes();
        if (body.length == 0) {
            throw new IllegalArgumentException("Missing JSON body");
        }
        try {
            var parsed = JSON.parseObject(new String(body, StandardCharsets.UTF_8));
            if (parsed == null) {
                throw new IllegalArgumentException("Malformed JSON body");
            }
            return parsed;
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (RuntimeException exception) {
            throw new IllegalArgumentException("Malformed JSON body");
        }
    }

    /**
     * Checks the Bearer token in the Authorization header.
     *
     * @param exchange the HTTP exchange
     * @return {@code true} when the token matches
     */
    private boolean authorized(HttpExchange exchange) {
        var header = exchange.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            return false;
        }
        var supplied = header.substring("Bearer ".length()).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(supplied, options.apiToken().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Parses a raw query string into decoded key-value pairs.
     *
     * @param rawQuery the raw query string, possibly {@code null}
     * @return the decoded pairs
     */
    private static Map<String, String> parseQuery(String rawQuery) {
        var out = new HashMap<String, String>();
        if (rawQuery == null || rawQuery.isBlank()) {
            return out;
        }
        for (var pair : rawQuery.split("&")) {
            var idx = pair.indexOf('=');
            var key = idx < 0 ? pair : pair.substring(0, idx);
            var value = idx < 0 ? "" : pair.substring(idx + 1);
            out.put(URLDecoder.decode(key, StandardCharsets.UTF_8), URLDecoder.decode(value, StandardCharsets.UTF_8));
        }
        return out;
    }

    /**
     * Serializes a linked companion to the response JSON shape.
     *
     * @param companion the companion
     * @return the JSON object
     */
    private JSONObject companionJson(LinkedCompanion companion) {
        var out = new JSONObject();
        out.put("jid", companion.jid().toString());
        out.put("deviceId", companion.deviceId());
        out.put("keyIndex", companion.keyIndex());
        return out;
    }

    /**
     * Serializes a link result to the response JSON shape.
     *
     * @param result the link result
     * @return the JSON object
     */
    private JSONObject companionJson(LinkedCompanionLinkResult result) {
        var out = new JSONObject();
        out.put("jid", result.jid().toString());
        out.put("deviceId", result.deviceId());
        out.put("keyIndex", result.keyIndex());
        return out;
    }

    /**
     * Serializes a pending pairing-code request to the response JSON shape.
     *
     * @param request the pending request
     * @return the JSON object
     */
    private JSONObject requestJson(LinkedCompanionPairingRequest request) {
        var out = new JSONObject();
        out.put("platformId", request.platformId());
        out.put("platformDisplay", request.platformDisplay());
        out.put("expiresAt", request.expiresAt().toString());
        return out;
    }

    /**
     * Maps a companion link exception to the HTTP error response.
     *
     * @param exchange  the HTTP exchange
     * @param exception the failure
     * @throws IOException if the response cannot be written
     */
    private void respondLinkError(HttpExchange exchange, WhatsAppCompanionLinkException exception) throws IOException {
        if (exception instanceof WhatsAppCompanionLinkException.InvalidQr) {
            respondError(exchange, 400, "invalid_qr", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.HostedUnsupported) {
            respondError(exchange, 400, "hosted_not_supported", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.InvalidPairingCode) {
            respondError(exchange, 400, "invalid_pairing_code", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.AlreadyInProgress) {
            respondError(exchange, 409, "already_in_progress", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.NoPendingRequest) {
            respondError(exchange, 409, "no_pending_pairing_request", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.Expired) {
            respondError(exchange, 410, "pairing_expired", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.NotConnected) {
            respondError(exchange, 503, "not_connected", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.UnsupportedClient) {
            respondError(exchange, 503, "unsupported_client", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.Timeout) {
            respondError(exchange, 504, "pairing_timeout", exception.getMessage(), null);
        } else if (exception instanceof WhatsAppCompanionLinkException.ServerRejected rejected) {
            respondError(exchange, 422, "server_rejected", rejected.getMessage(), rejected.code());
        } else {
            respondError(exchange, 422, "server_rejected", exception.getMessage(), null);
        }
    }

    /**
     * Writes a standardized error response.
     *
     * @param exchange   the HTTP exchange
     * @param status     the HTTP status
     * @param code       the error code
     * @param message    the error message
     * @param serverCode the optional relay server code
     * @throws IOException if the response cannot be written
     */
    private void respondError(HttpExchange exchange, int status, String code, String message, Integer serverCode) throws IOException {
        var error = new JSONObject();
        error.put("code", code);
        error.put("message", message == null ? code : message);
        if (serverCode != null) {
            error.put("serverCode", serverCode);
        }
        var out = new JSONObject();
        out.put("error", error);
        respondJson(exchange, status, out);
    }

    /**
     * Writes a JSON response.
     *
     * @param exchange the HTTP exchange
     * @param status   the HTTP status
     * @param body     the JSON body
     * @throws IOException if the response cannot be written
     */
    private void respondJson(HttpExchange exchange, int status, JSONObject body) throws IOException {
        var bytes = JSON.toJSONString(body, JSONWriter.Feature.WriteMapNullValue).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    /**
     * Delivers a signed event webhook asynchronously with up to three attempts.
     *
     * @param event the event name
     * @param data  the event payload
     */
    private void deliver(String event, JSONObject data) {
        var url = options.eventWebhookUrl();
        if (url == null) {
            return;
        }
        var out = new JSONObject();
        out.put("event", event);
        out.put("timestamp", Instant.now().toString());
        out.put("data", data);
        var body = JSON.toJSONString(out, JSONWriter.Feature.WriteMapNullValue).getBytes(StandardCharsets.UTF_8);
        var signature = hmacHex(body, options.eventWebhookSecret());
        Thread.startVirtualThread(() -> {
            for (var attempt = 0; attempt < 3; attempt++) {
                try {
                    var request = HttpRequest.newBuilder(url)
                            .timeout(Duration.ofSeconds(10))
                            .header("Content-Type", "application/json")
                            .header("X-Cobalt-Signature", "sha256=" + signature)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                            .build();
                    var response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.discarding());
                    if (response.statusCode() >= 200 && response.statusCode() < 300) {
                        return;
                    }
                } catch (Exception exception) {
                    if (Log.WARNING) LOGGER.log(System.Logger.Level.WARNING, "companion link webhook attempt failed", exception);
                }
                if (attempt < 2) {
                    try {
                        Thread.sleep(attempt == 0 ? 1_000L : 5_000L);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        });
    }

    /**
     * Computes the hex HMAC-SHA256 signature of the event body.
     *
     * @param body   the body bytes
     * @param secret the webhook secret
     * @return the lowercase hex signature
     */
    private static String hmacHex(byte[] body, String secret) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(body));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("HmacSHA256 unavailable", exception);
        }
    }
}
