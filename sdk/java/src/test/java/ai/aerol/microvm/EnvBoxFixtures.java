package ai.aerol.microvm;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Test-only: the shared fixtures under pkg/envbox/testdata and an opener for
 * boxes, which stands in for the guest (the env key's private half is in
 * vectors.json).
 */
final class EnvBoxFixtures {
    static final ObjectMapper JSON = new ObjectMapper();

    private EnvBoxFixtures() {
    }

    /**
     * The repo's root: the first folder above the test classes (or the
     * working folder) that holds pkg/envbox/testdata. Maven runs tests in
     * sdk/java, but an IDE may not.
     */
    static Path repoRoot() {
        for (Path start : new Path[] {classesFolder(), Paths.get("").toAbsolutePath()}) {
            for (Path p = start; p != null; p = p.getParent()) {
                if (Files.isDirectory(p.resolve("pkg/envbox/testdata"))) {
                    return p;
                }
            }
        }
        throw new IllegalStateException("no pkg/envbox/testdata above " + classesFolder() + " or the working folder");
    }

    private static Path classesFolder() {
        try {
            return Paths.get(EnvBoxFixtures.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (URISyntaxException | RuntimeException e) {
            return Paths.get("").toAbsolutePath();
        }
    }

    static JsonNode read(String relative) throws IOException {
        return JSON.readTree(repoRoot().resolve(relative).toFile());
    }

    static JsonNode vectors() throws IOException {
        return read("pkg/envbox/testdata/vectors.json");
    }

    static JsonNode goVectors() throws IOException {
        return read("pkg/envbox/testdata/go_vectors.json");
    }

    static Map<String, String> stringMap(JsonNode node) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonNode> e : node.properties()) {
            out.put(e.getKey(), e.getValue().asText());
        }
        return out;
    }

    static byte[] b64(String s) {
        return java.util.Base64.getDecoder().decode(s);
    }

    static byte[] hex(String s) {
        return EnvBox.unhex(s);
    }

    static ECPrivateKey privateKey(byte[] scalar) throws GeneralSecurityException {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec p256 = params.getParameterSpec(ECParameterSpec.class);
        return (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(new BigInteger(1, scalar), p256));
    }

    /** The env key's private half, from vectors.json. */
    static ECPrivateKey envPrivateKey() throws Exception {
        return privateKey(hex(vectors().get("env_key_private_key").asText()));
    }

    /** An opened box: its header's fields and the env. */
    static final class Opened {
        String keyArn;
        byte[] ephemeralKey;
        String image;
        String profile;
        String owner;
        String command;
        byte[] nonce;
        Map<String, String> env;
    }

    /** Opens a box as the guest does: header, ECDH with the env key, HKDF, AES-GCM with the header as AAD. */
    static Opened open(byte[] box, ECPrivateKey envKey) throws Exception {
        byte[] version = EnvBox.VERSION.getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(Arrays.copyOf(box, version.length), version)) {
            throw new IllegalArgumentException("not an " + EnvBox.VERSION + " box");
        }
        ByteBuffer in = ByteBuffer.wrap(box);
        in.position(version.length);
        byte[][] fields = new byte[6][];
        for (int i = 0; i < fields.length; i++) {
            fields[i] = new byte[in.getInt()];
            in.get(fields[i]);
        }
        int headerLength = in.position();
        byte[] header = Arrays.copyOf(box, headerLength);
        Opened o = new Opened();
        o.keyArn = new String(fields[0], StandardCharsets.UTF_8);
        o.ephemeralKey = fields[1];
        o.image = new String(fields[2], StandardCharsets.UTF_8);
        o.profile = new String(fields[3], StandardCharsets.UTF_8);
        o.owner = new String(fields[4], StandardCharsets.UTF_8);
        o.command = new String(fields[5], StandardCharsets.UTF_8);
        o.nonce = Arrays.copyOfRange(box, headerLength, headerLength + EnvBox.NONCE_SIZE);
        byte[] z = EnvBox.ecdh(envKey, EnvBox.parsePublicKey(o.ephemeralKey));
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        gcm.init(Cipher.DECRYPT_MODE, new SecretKeySpec(EnvBox.key(z, header), "AES"), new GCMParameterSpec(128, o.nonce));
        gcm.updateAAD(header);
        byte[] plain = gcm.doFinal(box, headerLength + EnvBox.NONCE_SIZE, box.length - headerLength - EnvBox.NONCE_SIZE);
        o.env = JSON.readValue(plain, new TypeReference<Map<String, String>>() { });
        return o;
    }
}
