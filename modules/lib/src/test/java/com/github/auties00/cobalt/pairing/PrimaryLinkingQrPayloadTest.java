package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.MultiFormatWriter;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("PrimaryLinkingQrPayload")
class PrimaryLinkingQrPayloadTest {
    private static String b64(int fill) {
        var bytes = new byte[32];
        Arrays.fill(bytes, (byte) fill);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static final String RAW4 = "ref123," + b64(1) + "," + b64(2) + "," + b64(3);
    private static final String RAW5 = RAW4 + ",e";

    private static byte[] qrPng(String text) throws Exception {
        var matrix = new MultiFormatWriter().encode(text, BarcodeFormat.QR_CODE, 400, 400);
        var out = new ByteArrayOutputStream();
        MatrixToImageWriter.writeToStream(matrix, "PNG", out);
        return out.toByteArray();
    }

    private static void assertKeys(PrimaryLinkingQrPayload p) {
        assertEquals("ref123", p.ref());
        assertArrayEquals(Base64.getDecoder().decode(b64(1)), p.noisePublicKey());
        assertArrayEquals(Base64.getDecoder().decode(b64(2)), p.identityPublicKey());
        assertArrayEquals(Base64.getDecoder().decode(b64(3)), p.advSecret());
    }

    @Test
    @DisplayName("parses raw and deep-link payloads with and without client type")
    void parsesText() {
        var raw4 = PrimaryLinkingQrPayload.parse(RAW4);
        assertKeys(raw4);
        assertNull(raw4.clientType());

        var raw5 = PrimaryLinkingQrPayload.parse("  " + RAW5 + "  ");
        assertKeys(raw5);
        assertEquals("e", raw5.clientType());

        var web = PrimaryLinkingQrPayload.parse("https://wa.me/settings/linked_devices#"
                + URLEncoder.encode(RAW5, StandardCharsets.UTF_8));
        assertKeys(web);
        assertEquals("e", web.clientType());

        var app = PrimaryLinkingQrPayload.parse("whatsapp://settings/linked_devices#"
                + URLEncoder.encode(RAW4, StandardCharsets.UTF_8));
        assertKeys(app);
        assertNull(app.clientType());
    }

    @Test
    @DisplayName("preserves literal plus signs in unencoded deep-link fragments")
    void preservesPlus() {
        var plusKey = Base64.getEncoder().encodeToString(new byte[]{(byte) 0xfb, (byte) 0xef, (byte) 0xbe,
                (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb,
                (byte) 0xef, (byte) 0xbe, (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb, (byte) 0xef,
                (byte) 0xbe, (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb, (byte) 0xef, (byte) 0xbe,
                (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb, (byte) 0xef, (byte) 0xbe, (byte) 0xfb,
                (byte) 0xef});
        assertTrue(plusKey.contains("+"));
        var payload = "ref123," + plusKey + "," + b64(2) + "," + b64(3);
        for (var prefix : new String[]{"https://wa.me/settings/linked_devices#", "whatsapp://settings/linked_devices#"}) {
            var parsed = PrimaryLinkingQrPayload.parse(prefix + payload);
            assertArrayEquals(Base64.getDecoder().decode(plusKey), parsed.noisePublicKey());
        }
    }

    @Test
    @DisplayName("rejects malformed payloads")
    void rejects() {
        assertThrows(WhatsAppCompanionLinkException.InvalidQr.class, () -> PrimaryLinkingQrPayload.parse(" "));
        assertThrows(WhatsAppCompanionLinkException.InvalidQr.class,
                () -> PrimaryLinkingQrPayload.parse("CAPI_x," + b64(1) + "," + b64(2) + "," + b64(3)));
        assertThrows(WhatsAppCompanionLinkException.HostedUnsupported.class,
                () -> PrimaryLinkingQrPayload.parse(RAW4 + ",j"));
        assertThrows(WhatsAppCompanionLinkException.InvalidQr.class,
                () -> PrimaryLinkingQrPayload.parse("ref," + b64(1) + "," + b64(2)));
        assertThrows(WhatsAppCompanionLinkException.InvalidQr.class,
                () -> PrimaryLinkingQrPayload.parse("ref,!!!," + b64(2) + "," + b64(3)));
        var shortKey = Base64.getEncoder().encodeToString(new byte[16]);
        assertThrows(WhatsAppCompanionLinkException.InvalidQr.class,
                () -> PrimaryLinkingQrPayload.parse("ref," + shortKey + "," + b64(2) + "," + b64(3)));
    }

    @Test
    @DisplayName("decodes QR images as data URL and raw base64")
    void decodesImages() throws Exception {
        var png = Base64.getEncoder().encodeToString(qrPng(RAW5));
        var fromDataUrl = PrimaryLinkingQrPayload.parse("data:image/png;base64," + png);
        assertKeys(fromDataUrl);
        assertEquals("e", fromDataUrl.clientType());
        var fromRaw = PrimaryLinkingQrPayload.parse(png);
        assertKeys(fromRaw);
        assertEquals("e", fromRaw.clientType());
    }
}
