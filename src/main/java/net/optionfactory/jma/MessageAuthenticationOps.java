package net.optionfactory.jma;

import java.nio.ByteBuffer;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.function.Supplier;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.Mac;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import net.optionfactory.jma.stores.ConsumedTokenStore;

/// Authenticates and optionally encrypts self-contained JSON message tokens,
/// with optional single-use (replay-protected) semantics. Tokens have the form
/// `nonce.window.payload.hmac` (dot-separated, url-safe base64 parts), where
/// `window` packs the millisecond creation timestamp and the validity (ttl)
/// fixed at issuance. Because the validity is embedded in the token and covered
/// by the HMAC, it is committed at issuance and cannot be reinterpreted (or
/// extended) at verification time. Every part must be in canonical encoding (no
/// padding, zero trailing bits), so a byte sequence has exactly one spelling.
///
/// Two modes: [ #authenticate ]/[ #verifyAndDecode ] provide **integrity only**
/// (the payload is embedded in clear); [ #encryptThenAuthenticate ]/
/// [ #authenticateThenDecrypt ] also AES-encrypt the payload.
///
/// Decoders return a [SingleUse] wrapping the payload and a [SingleUse#recycle]
/// or [SingleUse#refund] action for, respectively, an action that ran and
/// failed (bounded retry) and one that never ran (attempt given back). The
/// `attempts` argument bounds decodes net of refunds: `0` disables single-use,
/// `1` is strict (one non-refunded decode), `N` allows up to `N`.
public class MessageAuthenticationOps {

    private final Base64.Encoder b64enc = Base64.getUrlEncoder().withoutPadding();
    private final Base64.Decoder b64dec = Base64.getUrlDecoder();
    private final ConsumedTokenStore consumedTokenStore;
    private final SecretKeySpec aesKey;
    private final SecretKeySpec hmacKey;
    private final SecureRandom random;
    private final Supplier<Long> clock;
    private final int ivLength = 16;
    private final int saltLength = 12;

    /// Domain-separation tags, MAC'd as the first byte of input so that tokens
    /// of the two modes can never authenticate for each other, independently
    /// of nonce lengths.
    private static final byte AUTHENTICATED_TAG = 0x01;
    private static final byte ENCRYPTED_TAG = 0x02;

    public MessageAuthenticationOps(ConsumedTokenStore consumedTokenStore, SecretKeySpec aesKey, SecretKeySpec hmacKey, SecureRandom random, Supplier<Long> clock) {
        require("AES".equals(aesKey.getAlgorithm()) && aesKey.getEncoded().length == 32, "aesKey must be AES 32B long");
        require("HmacSHA256".equals(hmacKey.getAlgorithm()) && hmacKey.getEncoded().length == 64, "hmacKey must be HmacSHA256 64B long");
        this.consumedTokenStore = consumedTokenStore;
        this.aesKey = aesKey;
        this.hmacKey = hmacKey;
        this.random = random;
        this.clock = clock;
    }

    /// Builds an ops with raw keys.
    ///
    /// @param consumedTokenStore tracks consumed tokens for replay protection.
    /// @param aesKey             32-byte AES key.
    /// @param hmacKey            64-byte HMAC-SHA256 key.
    /// @param random             source of nonces/IVs.
    /// @param clock              millisecond clock used for token timestamps/expiry.
    public static MessageAuthenticationOps create(ConsumedTokenStore consumedTokenStore, byte[] aesKey, byte[] hmacKey, SecureRandom random, Supplier<Long> clock) {
        return new MessageAuthenticationOps(
                consumedTokenStore,
                new SecretKeySpec(aesKey, "AES"),
                new SecretKeySpec(hmacKey, "HmacSHA256"),
                random,
                clock
        );
    }

    /// Builds an ops with string-encoded keys (see [KeyEncoding]).
    public static MessageAuthenticationOps create(ConsumedTokenStore consumedTokenStore, String encodedAesKey, String encodedHmacKey, SecureRandom random, Supplier<Long> clock, KeyEncoding keyEncoding) {
        final var aesKey = keyEncoding.decode(encodedAesKey);
        final var hmacKey = keyEncoding.decode(encodedHmacKey);
        return MessageAuthenticationOps.create(consumedTokenStore, aesKey, hmacKey, random, clock);
    }

    private byte[] randomBytes(int len) {
        final byte[] iv = new byte[len];
        random.nextBytes(iv);
        return iv;
    }

    private static void require(boolean test, String message) {
        if (!test) {
            throw new IllegalArgumentException(message);
        }
    }

    /// Big-endian `createdAt || ttl` — the authenticated window: it is both a
    /// wire part (base64-encoded, second) and an input of the MAC, in the same
    /// order as on the wire.
    private static byte[] encodeWindow(long createdAt, long validityMs) {
        return ByteBuffer.allocate(16).putLong(createdAt).putLong(validityMs).array();
    }

    private record Window(long createdAt, long ttlMillis) {

        /// Token-intrinsic expiry, saturating on overflow so a window cannot wrap
        /// into the past, whichever side of the epoch it was minted on.
        long expiresAt() {
            return createdAt > Long.MAX_VALUE - ttlMillis ? Long.MAX_VALUE : createdAt + ttlMillis;
        }
    }

    private Mac initHmacSha256() {
        try {
            final var mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacKey);
            return mac;
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException(ex.getMessage());
        }
    }

    private Cipher initAesCbcPkcs7(byte[] iv, int mode) {
        try {
            final var cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(mode, aesKey, new IvParameterSpec(iv));
            return cipher;
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | InvalidKeyException | InvalidAlgorithmParameterException ex) {
            throw new IllegalStateException(ex.getMessage());
        }
    }

    /// Produces an authenticated and encrypted token: the payload is AES-CBC
    /// encrypted, then MAC'd together with the window and IV (encrypt-then-MAC).
    ///
    /// @param clearText the payload to protect.
    /// @param validity  how long the token remains valid; embedded in the token
    ///                  and MAC-protected, so it is fixed at issuance.
    public String encryptThenAuthenticate(byte[] clearText, Duration validity) {
        require(validity != null && !validity.isZero() && !validity.isNegative(), "invalid validity duration");
        final var validityMs = validity.toMillis();
        require(validityMs > 0, "invalid validity duration");
        final var iv = randomBytes(ivLength);
        final var createdAt = clock.get();

        try {
            final var cipherText = initAesCbcPkcs7(iv, Cipher.ENCRYPT_MODE).doFinal(clearText);

            final var mac = initHmacSha256();
            mac.update(ENCRYPTED_TAG);
            mac.update(iv);
            mac.update(encodeWindow(createdAt, validityMs));
            final var computedHmac = mac.doFinal(cipherText);

            return String.format("%s.%s.%s.%s",
                    b64enc.encodeToString(iv),
                    b64enc.encodeToString(encodeWindow(createdAt, validityMs)),
                    b64enc.encodeToString(cipherText),
                    b64enc.encodeToString(computedHmac)
            );
        } catch (IllegalBlockSizeException | BadPaddingException ex) {
            throw new IllegalStateException(ex.getMessage());
        }
    }

    /// Verifies the HMAC and validity window, then decrypts an
    /// [ #encryptThenAuthenticate ] token. See [ #verifyAndDecode ] for the
    /// `attempts` / [SingleUse] contract. The validity window is read from the
    /// token (it is MAC-protected), so it cannot be reinterpreted here.
    public SingleUse<byte[]> authenticateThenDecrypt(String value, int attempts) {
        require(attempts >= 0, "attempts must be >= 0");
        TokenMalformed.enforce(value != null, "missing token");
        final var split = value.split("\\.", -1);
        TokenMalformed.enforce(split.length == 4, "invalid parts");

        final var iv = decodePart(split[0], "iv");
        final var windowBytes = decodePart(split[1], "window");
        final var cipherText = decodePart(split[2], "payload");
        final var receivedHmac = decodePart(split[3], "hmac");

        TokenMalformed.enforce(iv.length == ivLength, "invalid iv");
        final var window = decodeWindow(windowBytes);

        final var mac = initHmacSha256();
        mac.update(ENCRYPTED_TAG);
        mac.update(iv);
        mac.update(windowBytes);
        final var computedMessageHmac = mac.doFinal(cipherText);

        TokenMalformed.enforce(MessageDigest.isEqual(computedMessageHmac, receivedHmac), "tampering");

        final var now = clock.get();
        final var expiresAt = window.expiresAt();
        TokenExpired.enforce(expiresAt > now, "expired");

        final byte[] clearText;
        try {
            clearText = initAesCbcPkcs7(iv, Cipher.DECRYPT_MODE).doFinal(cipherText);
        } catch (IllegalBlockSizeException | BadPaddingException ex) {
            throw new TokenMalformed(ex.getMessage());
        }

        if (attempts == 0) {
            return new SingleUse<>(clearText, SingleUse.Usage.NONE);
        }
        // the HMAC itself, not its spelling, is the token identity
        final var messageId = b64enc.encodeToString(receivedHmac);
        TokenAlreadyUsed.enforce(this.consumedTokenStore.consume(messageId, expiresAt), "message already used");
        return new SingleUse<>(clearText, new SingleUse.Usage() {
            @Override
            public void recycle() {
                TokenDepleted.enforce(consumedTokenStore.recycle(messageId, attempts), "no attempts left");
            }

            @Override
            public void refund() {
                consumedTokenStore.refund(messageId);
            }
        });
    }

    /// Produces an authenticated (integrity-only) token. The payload is embedded
    /// in clear; use [ #encryptThenAuthenticate ] when confidentiality is needed.
    ///
    /// @param clearText the payload to protect.
    /// @param validity  how long the token remains valid; embedded in the token
    ///                  and MAC-protected, so it is fixed at issuance.
    public String authenticate(byte[] clearText, Duration validity) {
        require(validity != null && !validity.isZero() && !validity.isNegative(), "invalid validity duration");
        final var validityMs = validity.toMillis();
        require(validityMs > 0, "invalid validity duration");
        final var createdAt = clock.get();
        final var salt = randomBytes(saltLength);
        final var mac = initHmacSha256();
        mac.update(AUTHENTICATED_TAG);
        mac.update(salt);
        mac.update(encodeWindow(createdAt, validityMs));
        final var computedHmacValue = mac.doFinal(clearText);
        return String.format("%s.%s.%s.%s",
                b64enc.encodeToString(salt),
                b64enc.encodeToString(encodeWindow(createdAt, validityMs)),
                b64enc.encodeToString(clearText),
                b64enc.encodeToString(computedHmacValue)
        );
    }

    /// Verifies the HMAC and validity window of an authenticated token, optionally
    /// consuming it for replay protection, and returns the decoded payload. The
    /// validity window is read from the token (it is MAC-protected), so it cannot
    /// be reinterpreted here.
    ///
    /// @param authenticated the token produced by [ #authenticate ].
    /// @param attempts      single-use policy: `0` disables it (no consumption,
    ///                      [SingleUse#recycle] is a no-op); `1` enables strict
    ///                      single-use (one decode, `recycle` throws); `N` allows
    ///                      up to `N` decodes, with `recycle` re-enabling one more.
    /// @return the payload and a [SingleUse#recycle] action.
    public SingleUse<byte[]> verifyAndDecode(String authenticated, int attempts) {
        require(attempts >= 0, "attempts must be >= 0");
        TokenMalformed.enforce(authenticated != null, "missing token");
        final var split = authenticated.split("\\.", -1);
        TokenMalformed.enforce(split.length == 4, "invalid parts");

        final var salt = decodePart(split[0], "salt");
        final var windowBytes = decodePart(split[1], "window");
        final var clearText = decodePart(split[2], "payload");
        final var hmacValue = decodePart(split[3], "hmac");

        TokenMalformed.enforce(salt.length == saltLength, "invalid salt");
        final var window = decodeWindow(windowBytes);

        final var mac = initHmacSha256();
        mac.update(AUTHENTICATED_TAG);
        mac.update(salt);
        mac.update(windowBytes);
        final var computedHmacValue = mac.doFinal(clearText);

        TokenMalformed.enforce(MessageDigest.isEqual(computedHmacValue, hmacValue), "tampering");

        final var now = clock.get();
        final var expiresAt = window.expiresAt();
        TokenExpired.enforce(expiresAt > now, "expired");

        if (attempts == 0) {
            return new SingleUse<>(clearText, SingleUse.Usage.NONE);
        }
        // the HMAC itself, not its spelling, is the token identity
        final var messageId = b64enc.encodeToString(hmacValue);
        TokenAlreadyUsed.enforce(this.consumedTokenStore.consume(messageId, expiresAt), "message already used");
        return new SingleUse<>(clearText, new SingleUse.Usage() {
            @Override
            public void recycle() {
                TokenDepleted.enforce(consumedTokenStore.recycle(messageId, attempts), "no attempts left");
            }

            @Override
            public void refund() {
                consumedTokenStore.refund(messageId);
            }
        });
    }

    /// Decodes one wire part, rejecting non-canonical encodings (padding,
    /// non-zero trailing bits). The JDK decoder accepts both, so without this
    /// check one byte sequence could be spelled as several strings, and a
    /// single-use token decoded once per spelling by anything keyed on the
    /// string it was received as.
    private byte[] decodePart(String encoded, String part) {
        final byte[] bytes;
        try {
            bytes = b64dec.decode(encoded);
        } catch (IllegalArgumentException ex) {
            throw new TokenMalformed("malformed token encoding");
        }
        TokenMalformed.enforce(b64enc.encodeToString(bytes).equals(encoded), String.format("invalid %s encoding", part));
        return bytes;
    }

    /// Decodes the 16-byte window into a [Window].
    private static Window decodeWindow(byte[] windowBytes) {
        TokenMalformed.enforce(windowBytes.length == 16, "invalid window");
        final var buf = ByteBuffer.wrap(windowBytes);
        final long createdAt = buf.getLong();
        final long ttlMillis = buf.getLong();
        TokenMalformed.enforce(ttlMillis > 0, "invalid ttl");
        return new Window(createdAt, ttlMillis);
    }

    public enum KeyEncoding {
        URL_SAFE_BASE_64,
        BASE_64,
        HEX;

        public byte[] decode(String source) {
            switch (this) {
                case URL_SAFE_BASE_64:
                    return Base64.getUrlDecoder().decode(source);
                case BASE_64:
                    return Base64.getDecoder().decode(source);
                case HEX:
                    if (source.length() % 2 == 1) {
                        throw new IllegalArgumentException(String.format("Hex encoded value has an odd length: %s", source));
                    }
                    final byte[] bytes = new byte[source.length() / 2];
                    for (int i = 0; i != source.length() / 2; ++i) {
                        final char c1 = source.charAt(i * 2 + 0);
                        final char c2 = source.charAt(i * 2 + 1);
                        final int d1 = Character.digit(c1, 16);
                        final int d2 = Character.digit(c2, 16);
                        if (d1 == -1 || d2 == -1) {
                            throw new IllegalArgumentException(String.format("Invalid hex character found in string: '%s' or '%s'", c1, c2));
                        }
                        bytes[i] = (byte) ((d1 << 4) + d2);
                    }
                    return bytes;
                default:
                    throw new IllegalArgumentException(String.format("Unkown encoding: %s", this));
            }
        }
    }

}
