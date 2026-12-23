package com.github.auties00.cobalt.pairing;

import com.github.auties00.cobalt.exception.linked.WhatsAppCompanionLinkException;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.HybridBinarizer;

import javax.imageio.ImageIO;
import java.io.ByteArrayInputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Parsed contents of the QR code displayed by a companion device that wants to be linked.
 *
 * <p>The textual form is a comma separated list: the pairing reference, the base64 noise public
 * key, the base64 identity public key, the base64 ADV secret and an optional client type.
 *
 * @param ref               the non-empty pairing reference
 * @param noisePublicKey    the 32-byte noise public key of the companion
 * @param identityPublicKey the 32-byte identity public key of the companion
 * @param advSecret         the 32-byte ADV secret of the companion
 * @param clientType        the client type token, or {@code null} when absent
 */
record PrimaryLinkingQrPayload(String ref, byte[] noisePublicKey, byte[] identityPublicKey, byte[] advSecret,
                               String clientType) {
    /**
     * Prefix of the web deep link wrapping a QR payload.
     */
    private static final String WEB_PREFIX = "https://wa.me/settings/linked_devices#";

    /**
     * Prefix of the app deep link wrapping a QR payload.
     */
    private static final String APP_PREFIX = "whatsapp://settings/linked_devices#";

    /**
     * Length in bytes of every key carried by the payload.
     */
    private static final int KEY_LENGTH = 32;

    /**
     * Parses a QR payload from its textual form, a deep link, a QR image data URL or a base64 QR image.
     *
     * @param qr the scanned text or encoded image
     * @return the parsed payload
     * @throws WhatsAppCompanionLinkException.InvalidQr         if the input is malformed
     * @throws WhatsAppCompanionLinkException.HostedUnsupported if the companion is a hosted client
     */
    static PrimaryLinkingQrPayload parse(String qr) {
        if (qr == null || qr.isBlank()) {
            throw new WhatsAppCompanionLinkException.InvalidQr("Empty QR payload");
        }

        var text = qr.strip();
        if (text.startsWith(WEB_PREFIX)) {
            text = URLDecoder.decode(text.substring(WEB_PREFIX.length()), StandardCharsets.UTF_8);
        } else if (text.startsWith(APP_PREFIX)) {
            text = URLDecoder.decode(text.substring(APP_PREFIX.length()), StandardCharsets.UTF_8);
        }

        if (text.startsWith("data:image/")) {
            var comma = text.indexOf(',');
            var decoded = comma < 0 ? null : decodeImage(text.substring(comma + 1));
            if (decoded == null) {
                throw new WhatsAppCompanionLinkException.InvalidQr("Cannot decode QR image");
            }
            text = decoded;
        } else if (text.indexOf(',') < 0) {
            var decoded = decodeImage(text);
            if (decoded == null) {
                throw new WhatsAppCompanionLinkException.InvalidQr("Cannot decode QR image");
            }
            text = decoded;
        }

        var parts = text.split(",", -1);
        if (parts.length < 4) {
            throw new WhatsAppCompanionLinkException.InvalidQr("QR payload has fewer than 4 fields");
        }

        var ref = parts[0].strip();
        if (ref.isEmpty() || ref.startsWith("CAPI_")) {
            throw new WhatsAppCompanionLinkException.InvalidQr("Unsupported or empty QR reference");
        }

        var clientType = parts.length > 4 && !parts[4].isBlank() ? parts[4].strip() : null;
        if ("j".equals(clientType)) {
            throw new WhatsAppCompanionLinkException.HostedUnsupported();
        }

        return new PrimaryLinkingQrPayload(ref, decodeKey(parts[1]), decodeKey(parts[2]), decodeKey(parts[3]), clientType);
    }

    /**
     * Decodes a standard base64 field into a 32-byte key.
     *
     * @param value the base64 text
     * @return the decoded key
     * @throws WhatsAppCompanionLinkException.InvalidQr if the text is not base64 or not 32 bytes long
     */
    private static byte[] decodeKey(String value) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(value.strip());
        } catch (IllegalArgumentException exception) {
            throw new WhatsAppCompanionLinkException.InvalidQr("Invalid base64 in QR payload", exception);
        }
        if (bytes.length != KEY_LENGTH) {
            throw new WhatsAppCompanionLinkException.InvalidQr("QR key must be " + KEY_LENGTH + " bytes");
        }
        return bytes;
    }

    /**
     * Decodes the QR code contained in a base64 encoded image.
     *
     * @param base64 the base64 image bytes
     * @return the QR text, or {@code null} if the image or QR code cannot be decoded
     */
    private static String decodeImage(String base64) {
        try {
            var bytes = Base64.getMimeDecoder().decode(base64.strip());
            var image = ImageIO.read(new ByteArrayInputStream(bytes));
            if (image == null) {
                return null;
            }
            var source = new BufferedImageLuminanceSource(image);
            var bitmap = new BinaryBitmap(new HybridBinarizer(source));
            return new MultiFormatReader().decode(bitmap).getText();
        } catch (Exception exception) {
            return null;
        }
    }
}
