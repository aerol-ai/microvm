package ai.aerol.microvm;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.EllipticCurve;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A sealed env's box (aerolvm-envbox/1), byte for byte as the server's
 * pkg/envbox makes it, so the confidential guest opens what this SDK sends.
 * pkg/envbox/testdata holds the vectors the tests check it against.
 *
 * <pre>
 * box    = header | 12-byte nonce | AES-256-GCM(env, aad = header)
 * header = "aerolvm-envbox/1" | field(key ARN) | field(one-time key) |
 *          field(image) | field(profile) | field(owner) | field(command)
 * field  = 4-byte big-endian length | bytes
 * key    = HKDF-SHA256(ECDH(one-time key, env key), no salt, "aerolvm-envbox/1" | header)
 * </pre>
 *
 * Only JCA: ECDH, AES-GCM, HMAC and SHA-256 come from the JVM. Internal:
 * {@code MicroVMClient.create} is the only caller outside the tests.
 */
final class EnvBox {
    static final String VERSION = "aerolvm-envbox/1";
    static final int MAX_BOX = 64 << 10;
    static final int MAX_VARS = 1024;
    static final int NONCE_SIZE = 12;
    static final String PROFILE_SEALED = "sealed";
    static final String COMMAND_IMAGE = "image";
    static final String COMMAND_DOMAIN = "aerolvm-argv/1";

    private static final int SECRET_SIZE = 32;
    private static final int KEY_SIZE = 32;
    private static final int TAG_BITS = 128;
    private static final int MAX_KEY_ARN = 2048;
    private static final int MAX_PROFILE = 32;
    private static final int MAX_OWNER = 256;
    // A P-256 SubjectPublicKeyInfo in DER is these 26 bytes and then the
    // uncompressed point (04 | X | Y): 91 bytes, the one form KMS returns
    // and the header carries.
    private static final byte[] SPKI_PREFIX = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    private static final String PEM_BEGIN = "-----BEGIN PUBLIC KEY-----";
    private static final String PEM_END = "-----END PUBLIC KEY-----";
    private static final String NOT_SPKI = "the env key: not a SubjectPublicKeyInfo";
    private static final String NOT_P256 = "the env key: not a P-256 key (ECC_NIST_P256)";
    private static final String NOT_CANONICAL = "the env key: the key is not in its canonical encoding";
    private static final Pattern DIGEST = Pattern.compile("sha256:[0-9a-f]{64}");
    private static final Pattern PROFILE = Pattern.compile("[a-z][a-z0-9-]*");
    private static final byte[] HEX = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ECParameterSpec P256 = p256();

    private EnvBox() {
    }

    /** What a box is for: pkg/envbox Header. */
    static final class Header {
        final String keyArn;
        /** The one-time public key's SPKI; null until the seal makes the key. */
        final byte[] ephemeralKey;
        final String image;
        final String profile;
        final String owner;
        final String command;

        Header(String keyArn, String image, String profile, String owner, String command) {
            this(keyArn, null, image, profile, owner, command);
        }

        Header(String keyArn, byte[] ephemeralKey, String image, String profile, String owner, String command) {
            this.keyArn = keyArn;
            this.ephemeralKey = ephemeralKey;
            this.image = image;
            this.profile = profile;
            this.owner = owner;
            this.command = command;
        }

        /** Refuses a header the guest would refuse, in pkg/envbox's order and words. */
        void check() {
            if (keyArn == null || keyArn.isEmpty() || keyArn.length() > MAX_KEY_ARN || !word(keyArn)) {
                throw refuse("the env key's ARN is empty, too long or not plain text");
            }
            if (image == null || !DIGEST.matcher(image).matches()) {
                throw refuse("the image is not named by its digest (sha256:<64 hex>)");
            }
            if (profile == null || profile.length() > MAX_PROFILE || !PROFILE.matcher(profile).matches()) {
                throw refuse("the profile is not a profile name");
            }
            if (owner == null || owner.length() > MAX_OWNER || !word(owner)) {
                throw refuse("the owner is longer than " + MAX_OWNER + " characters, or not printable ASCII without spaces");
            }
            if (!COMMAND_IMAGE.equals(command) && (command == null || !DIGEST.matcher(command).matches())) {
                throw refuse("the command is neither \"" + COMMAND_IMAGE + "\" nor a sha256 digest");
            }
        }

        byte[] encode() {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.writeBytes(VERSION.getBytes(StandardCharsets.UTF_8));
            byte[][] fields = {utf8(keyArn), ephemeralKey, utf8(image), utf8(profile), utf8(owner), utf8(command)};
            for (byte[] f : fields) {
                writeU32(out, f.length);
                out.writeBytes(f);
            }
            return out.toByteArray();
        }
    }

    /**
     * Seals {@code plain} (from {@link #encodeEnv}) to {@code envKey} (a
     * checked SPKI) for {@code h}. Every call makes a new one-time key pair
     * and a new random nonce, so the AES key seals this one box only.
     */
    static byte[] seal(byte[] envKey, Header h, byte[] plain) {
        ECPublicKey pub = parsePublicKey(envKey);
        KeyPair eph;
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
            gen.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
            eph = gen.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        }
        byte[] nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        return seal((ECPrivateKey) eph.getPrivate(), (ECPublicKey) eph.getPublic(), nonce, pub, h, plain);
    }

    /**
     * Test hook only: {@link #seal} with the one-time key and the nonce
     * given, as the vectors need a fixed one-time key and nonce to make their
     * bytes. Two boxes sealed with one key and nonce break AES-GCM's secrecy,
     * so nothing but EnvBoxTest calls this: the class is package-private, and
     * no method in the package passes it caller input. Create seals through
     * {@link #seal}, which makes a fresh one-time key and nonce every call.
     * {@code ephScalar} is the private key (32 bytes, big-endian);
     * {@code ephPublic} is its public key's SPKI, as the JDK has no public
     * API that derives the point from a scalar.
     */
    static byte[] sealWith(byte[] ephScalar, byte[] ephPublic, byte[] nonce, byte[] envKey, Header h, byte[] plain) {
        ECPrivateKey eph;
        try {
            eph = (ECPrivateKey) KeyFactory.getInstance("EC")
                .generatePrivate(new ECPrivateKeySpec(new BigInteger(1, ephScalar), P256));
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        }
        return seal(eph, parsePublicKey(ephPublic), nonce, parsePublicKey(envKey), h, plain);
    }

    private static byte[] seal(ECPrivateKey eph, ECPublicKey ephPublic, byte[] nonce, ECPublicKey envKey, Header h, byte[] plain) {
        if (h.ephemeralKey != null) {
            throw refuse("the seal makes the one-time key; the header must not name one");
        }
        Header full = new Header(h.keyArn, spki(ephPublic.getW()), h.image, h.profile, h.owner, h.command);
        full.check();
        byte[] header = full.encode();
        byte[] z = ecdh(eph, envKey);
        byte[] key = key(z, header);
        Arrays.fill(z, (byte) 0);
        byte[] sealed;
        try {
            Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
            gcm.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
            gcm.updateAAD(header);
            sealed = gcm.doFinal(plain);
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        long size = (long) header.length + nonce.length + sealed.length;
        if (size > MAX_BOX) {
            throw refuse("the sealed env is " + size + " bytes, more than " + MAX_BOX);
        }
        byte[] box = new byte[(int) size];
        System.arraycopy(header, 0, box, 0, header.length);
        System.arraycopy(nonce, 0, box, header.length, nonce.length);
        System.arraycopy(sealed, 0, box, header.length + nonce.length, sealed.length);
        return box;
    }

    /** ECDH's shared secret Z: the 32-byte x coordinate, what KMS DeriveSharedSecret returns. */
    static byte[] ecdh(ECPrivateKey priv, ECPublicKey pub) {
        byte[] z;
        try {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(priv);
            agreement.doPhase(pub, true);
            z = agreement.generateSecret();
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        }
        if (z.length != SECRET_SIZE) {
            throw refuse("a shared secret of " + z.length + " bytes, not " + SECRET_SIZE);
        }
        return z;
    }

    /** The AES-256 key a box with {@code header} is sealed with, from Z. */
    static byte[] key(byte[] z, byte[] header) {
        if (z.length != SECRET_SIZE) {
            throw refuse("a shared secret of " + z.length + " bytes, not " + SECRET_SIZE);
        }
        byte[] version = VERSION.getBytes(StandardCharsets.UTF_8);
        byte[] info = new byte[version.length + header.length];
        System.arraycopy(version, 0, info, 0, version.length);
        System.arraycopy(header, 0, info, version.length, header.length);
        return hkdfSha256(z, info, KEY_SIZE);
    }

    /**
     * HKDF-SHA256 (RFC 5869) without a salt. The JDK has no HKDF before 24,
     * so it is the RFC's extract and expand on HmacSHA256. No salt means a
     * salt of HashLen zero bytes there, and HMAC pads a key with zeros anyway.
     */
    private static byte[] hkdfSha256(byte[] ikm, byte[] info, int length) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[mac.getMacLength()], "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            Arrays.fill(prk, (byte) 0);
            byte[] out = new byte[length];
            byte[] t = new byte[0];
            for (int i = 1, at = 0; at < length; i++) {
                mac.update(t);
                mac.update(info);
                mac.update((byte) i);
                t = mac.doFinal();
                int n = Math.min(t.length, length - at);
                System.arraycopy(t, 0, out, at, n);
                at += n;
            }
            Arrays.fill(t, (byte) 0);
            return out;
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        }
    }

    /** The box's digest, "sha256:<hex>": what the server records and the guest measures. */
    static String digest(byte[] box) {
        return "sha256:" + hex(sha256(box));
    }

    /**
     * The env's sealed form: Go's json.Encoder output for a
     * map[string]string with HTML escaping off and no newline. Names sort by
     * their UTF-8 bytes (String.compareTo is UTF-16 order, which differs past
     * U+FFFF). The checks run in pkg/envbox's order, and no refusal quotes a
     * name or a value.
     */
    static byte[] encodeEnv(Map<String, String> env) {
        int n = env == null ? 0 : env.size();
        if (n == 0 || n > MAX_VARS) {
            throw refuse("an env of " + n + " names, not 1 to " + MAX_VARS);
        }
        List<String[]> vars = new ArrayList<>(n);
        List<byte[]> names = new ArrayList<>(n);
        for (Map.Entry<String, String> e : env.entrySet()) {
            String name = e.getKey();
            String value = e.getValue();
            if (name == null || value == null) {
                throw refuse("a name or a value is null");
            }
            if (name.isEmpty() || name.indexOf('=') >= 0 || name.indexOf('\0') >= 0 || value.indexOf('\0') >= 0) {
                throw refuse("a name is empty or holds '=' or a NUL byte, or a value holds a NUL byte");
            }
            if (reserved(name)) {
                throw refuse("names that start with SB_ or AEROLVM_ are AerolVM's own");
            }
            // A Java string can hold a lone surrogate, which has no UTF-8.
            if (!wellFormed(name) || !wellFormed(value)) {
                throw refuse("a name or a value is not valid UTF-8");
            }
            vars.add(new String[] {name, value});
            names.add(name.getBytes(StandardCharsets.UTF_8));
        }
        Integer[] order = new Integer[vars.size()];
        for (int i = 0; i < order.length; i++) {
            order[i] = i;
        }
        Arrays.sort(order, (a, b) -> Arrays.compareUnsigned(names.get(a), names.get(b)));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write('{');
        for (int i = 0; i < order.length; i++) {
            if (i > 0) {
                out.write(',');
            }
            String[] v = vars.get(order[i]);
            writeJsonString(out, v[0]);
            out.write(':');
            writeJsonString(out, v[1]);
        }
        out.write('}');
        return out.toByteArray();
    }

    /** SB_ and AEROLVM_ names, in any case, are the guest agent's settings. */
    private static boolean reserved(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return upper.startsWith("SB_") || upper.startsWith("AEROLVM_");
    }

    private static boolean wellFormed(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    return false;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Go's string escaping with SetEscapeHTML(false): quote, backslash and
     * the C0 controls are escaped (\b \f \n \r \t, else \\u00XX in lowercase),
     * and so are U+2028 and U+2029. Everything else, '/', '<', '>', '&' and
     * DEL included, is plain UTF-8.
     */
    private static void writeJsonString(ByteArrayOutputStream out, String s) {
        out.write('"');
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            switch (cp) {
                case '"':
                case '\\':
                    out.write('\\');
                    out.write(cp);
                    break;
                case '\b':
                    writeAscii(out, "\\b");
                    break;
                case '\f':
                    writeAscii(out, "\\f");
                    break;
                case '\n':
                    writeAscii(out, "\\n");
                    break;
                case '\r':
                    writeAscii(out, "\\r");
                    break;
                case '\t':
                    writeAscii(out, "\\t");
                    break;
                case 0x2028:
                case 0x2029:
                    writeAscii(out, "\\u202");
                    out.write(HEX[cp & 0xf]);
                    break;
                default:
                    if (cp < 0x20) {
                        writeAscii(out, "\\u00");
                        out.write(HEX[cp >> 4]);
                        out.write(HEX[cp & 0xf]);
                    } else {
                        writeUtf8(out, cp);
                    }
            }
        }
        out.write('"');
    }

    private static void writeUtf8(ByteArrayOutputStream out, int cp) {
        if (cp < 0x80) {
            out.write(cp);
        } else if (cp < 0x800) {
            out.write(0xc0 | (cp >> 6));
            out.write(0x80 | (cp & 0x3f));
        } else if (cp < 0x10000) {
            out.write(0xe0 | (cp >> 12));
            out.write(0x80 | ((cp >> 6) & 0x3f));
            out.write(0x80 | (cp & 0x3f));
        } else {
            out.write(0xf0 | (cp >> 18));
            out.write(0x80 | ((cp >> 12) & 0x3f));
            out.write(0x80 | ((cp >> 6) & 0x3f));
            out.write(0x80 | (cp & 0x3f));
        }
    }

    /**
     * The env key's SPKI from what a caller passes: DER (it starts with
     * 0x30), a PEM "PUBLIC KEY" block, or base64 text as
     * {@code aws kms get-public-key --query PublicKey --output text} prints
     * it. The key must be P-256 in its canonical form.
     */
    static byte[] envKeyDer(byte[] input) {
        byte[] der;
        if (input.length > 0 && input[0] == 0x30) {
            der = input.clone();
        } else {
            String text = new String(input, StandardCharsets.UTF_8).trim();
            if (text.startsWith(PEM_BEGIN)) {
                if (!text.endsWith(PEM_END) || text.length() < PEM_BEGIN.length() + PEM_END.length()) {
                    throw refuse(NOT_SPKI);
                }
                text = text.substring(PEM_BEGIN.length(), text.length() - PEM_END.length());
            }
            der = base64(text);
        }
        parsePublicKey(der);
        return der;
    }

    private static byte[] base64(String text) {
        StringBuilder b = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                b.append(c);
            }
        }
        try {
            return Base64.getDecoder().decode(b.toString());
        } catch (IllegalArgumentException e) {
            throw refuse(NOT_SPKI);
        }
    }

    /**
     * pkg/envbox ParsePublicKey: a P-256 SubjectPublicKeyInfo in DER with an
     * uncompressed point on the curve, in its one canonical encoding.
     */
    static ECPublicKey parsePublicKey(byte[] spki) {
        PublicKey key;
        try {
            key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException | RuntimeException e) {
            throw refuse(NOT_SPKI);
        }
        if (!(key instanceof ECPublicKey) || !isP256(((ECPublicKey) key).getParams())) {
            throw refuse(NOT_P256);
        }
        ECPoint w = ((ECPublicKey) key).getW();
        // The JDK takes a point off the curve here; Go's parser does not.
        if (!onCurve(w)) {
            throw refuse(NOT_SPKI);
        }
        if (!Arrays.equals(spki(w), spki)) {
            throw refuse(NOT_CANONICAL);
        }
        return (ECPublicKey) key;
    }

    private static boolean isP256(ECParameterSpec p) {
        return p != null
            && p.getCurve().equals(P256.getCurve())
            && p.getGenerator().equals(P256.getGenerator())
            && p.getOrder().equals(P256.getOrder())
            && p.getCofactor() == P256.getCofactor();
    }

    private static boolean onCurve(ECPoint w) {
        if (w == null || ECPoint.POINT_INFINITY.equals(w)) {
            return false;
        }
        EllipticCurve curve = P256.getCurve();
        BigInteger p = ((ECFieldFp) curve.getField()).getP();
        BigInteger x = w.getAffineX();
        BigInteger y = w.getAffineY();
        if (x.signum() < 0 || y.signum() < 0 || x.compareTo(p) >= 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger left = y.multiply(y).mod(p);
        BigInteger right = x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        return left.equals(right);
    }

    /** A P-256 point's canonical SPKI: the 26-byte prefix, 04, X and Y. */
    static byte[] spki(ECPoint w) {
        byte[] out = new byte[SPKI_PREFIX.length + 1 + 64];
        System.arraycopy(SPKI_PREFIX, 0, out, 0, SPKI_PREFIX.length);
        out[SPKI_PREFIX.length] = 0x04;
        fixed32(w.getAffineX(), out, SPKI_PREFIX.length + 1);
        fixed32(w.getAffineY(), out, SPKI_PREFIX.length + 33);
        return out;
    }

    /** v, below p, as 32 big-endian bytes: toByteArray adds a sign byte or drops leading zeros. */
    private static void fixed32(BigInteger v, byte[] out, int at) {
        byte[] b = v.toByteArray();
        int from = Math.max(0, b.length - 32);
        int n = b.length - from;
        System.arraycopy(b, from, out, at + 32 - n, n);
    }

    /**
     * The header's image for a create: the digest after the first '@' of
     * the image. The guest checks its image drive against it, so a tag
     * cannot be sealed for.
     */
    static String imageDigest(String image) {
        String trimmed = image == null ? "" : image.trim();
        int at = trimmed.indexOf('@');
        String digest = at < 0 ? "" : trimmed.substring(at + 1);
        if (!DIGEST.matcher(digest).matches()) {
            throw refuse("the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it");
        }
        return digest;
    }

    /**
     * pkg/confidential CommandEncoding: "aerolvm-argv/1", the argument count,
     * then each argument's length and bytes, as 4-byte big-endian numbers.
     */
    static byte[] commandEncoding(List<String> argv) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(COMMAND_DOMAIN.getBytes(StandardCharsets.UTF_8));
        writeU32(out, argv.size());
        for (String arg : argv) {
            if (arg == null) {
                throw refuse("the container_command holds a null argument");
            }
            byte[] b = arg.getBytes(StandardCharsets.UTF_8);
            writeU32(out, b.length);
            out.writeBytes(b);
        }
        return out.toByteArray();
    }

    /** pkg/confidential CommandText: "image" for no command, else the sha256 of its encoding. */
    static String commandText(List<String> argv) {
        if (argv == null || argv.isEmpty()) {
            return COMMAND_IMAGE;
        }
        return "sha256:" + hex(sha256(commandEncoding(argv)));
    }

    static MicroVMSealedEnvException refuse(String reason) {
        return new MicroVMSealedEnvException("sealed env: " + reason);
    }

    private static MicroVMSealedEnvException crypto(GeneralSecurityException e) {
        return new MicroVMSealedEnvException("sealed env: the JVM's crypto failed: " + e.getMessage(), e);
    }

    /** Printable ASCII with no space: what a KMS key ARN holds and the guest takes for an owner. */
    private static boolean word(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x21 || c > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void writeU32(ByteArrayOutputStream out, int n) {
        out.write(n >>> 24);
        out.write(n >>> 16);
        out.write(n >>> 8);
        out.write(n);
    }

    private static void writeAscii(ByteArrayOutputStream out, String s) {
        out.writeBytes(s.getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] sha256(byte[] b) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(b);
        } catch (GeneralSecurityException e) {
            throw crypto(e);
        }
    }

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) {
            s.append((char) HEX[(x >> 4) & 0xf]).append((char) HEX[x & 0xf]);
        }
        return s.toString();
    }

    static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    private static ECParameterSpec p256() {
        try {
            AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
            params.init(new ECGenParameterSpec("secp256r1"));
            return params.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("this JVM has no P-256 (secp256r1)", e);
        }
    }
}
