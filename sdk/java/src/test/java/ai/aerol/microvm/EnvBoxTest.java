package ai.aerol.microvm;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPrivateKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The sealed-env box: byte for byte against pkg/envbox's vectors (one file
 * made in Python, one by Go's seal), the refusals pkg/envbox makes, and
 * fresh boxes that open.
 */
class EnvBoxTest {
    private static final String ARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    private static final String IMAGE = "sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac";

    private static byte[] envKey() throws Exception {
        return EnvBoxFixtures.b64(EnvBoxFixtures.vectors().get("env_key_public_key").asText());
    }

    private static void sameBytes(String what, byte[] want, byte[] got) {
        assertEquals(Base64.getEncoder().encodeToString(want), Base64.getEncoder().encodeToString(got), what);
    }

    @Test
    void theVectorsAreMadeByteForByte() throws Exception {
        int cases = 0;
        for (JsonNode file : new JsonNode[] {EnvBoxFixtures.vectors(), EnvBoxFixtures.goVectors()}) {
            byte[] envKey = EnvBoxFixtures.b64(file.get("env_key_public_key").asText());
            ECPrivateKey envPrivate = EnvBoxFixtures.privateKey(EnvBoxFixtures.hex(file.get("env_key_private_key").asText()));
            for (JsonNode c : file.get("cases")) {
                String name = c.get("name").asText();
                Map<String, String> env = EnvBoxFixtures.stringMap(c.get("env"));
                byte[] ephPrivate = EnvBoxFixtures.hex(c.get("ephemeral_private_key").asText());
                byte[] ephPublic = EnvBoxFixtures.b64(c.get("ephemeral_public_key").asText());
                byte[] nonce = EnvBoxFixtures.hex(c.get("nonce").asText());
                EnvBox.Header h = new EnvBox.Header(c.get("key_arn").asText(), c.get("image").asText(),
                    c.get("profile").asText(), c.get("owner").asText(), c.get("command").asText());
                if (c.has("argv")) {
                    List<String> argv = new ArrayList<>();
                    c.get("argv").forEach(a -> argv.add(a.asText()));
                    assertEquals(c.get("command").asText(), EnvBox.commandText(argv), name);
                }

                byte[] plain = EnvBox.encodeEnv(env);
                assertEquals(c.get("plaintext").asText(), new String(plain, StandardCharsets.UTF_8), name);
                sameBytes(name + ": plaintext bytes", c.get("plaintext").asText().getBytes(StandardCharsets.UTF_8), plain);

                byte[] header = new EnvBox.Header(h.keyArn, ephPublic, h.image, h.profile, h.owner, h.command).encode();
                sameBytes(name + ": header", EnvBoxFixtures.b64(c.get("header").asText()), header);

                byte[] z = EnvBox.ecdh(EnvBoxFixtures.privateKey(ephPrivate), EnvBox.parsePublicKey(envKey));
                assertEquals(c.get("shared_secret").asText(), EnvBox.hex(z), name);
                byte[] fromSecret = EnvBox.key(EnvBoxFixtures.hex(c.get("shared_secret").asText()), header);
                assertEquals(c.get("aes_key").asText(), EnvBox.hex(fromSecret), name);

                byte[] box = EnvBox.sealWith(ephPrivate, ephPublic, nonce, envKey, h, plain);
                sameBytes(name + ": box", EnvBoxFixtures.b64(c.get("box").asText()), box);
                assertEquals(c.get("digest").asText(), EnvBox.digest(box), name);

                EnvBoxFixtures.Opened opened = EnvBoxFixtures.open(box, envPrivate);
                assertEquals(env, opened.env, name);
                cases++;
            }
        }
        assertTrue(cases >= 5, "cases: " + cases);
    }

    @Test
    void theRefusedEnvsAreRefused() throws Exception {
        JsonNode refused = EnvBoxFixtures.goVectors().get("refused_envs");
        assertTrue(refused.size() > 0);
        for (JsonNode r : refused) {
            Map<String, String> env = EnvBoxFixtures.stringMap(r.get("env"));
            MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.encodeEnv(env), r.get("name").asText());
            assertTrue(err.getMessage().startsWith("sealed env: "), err.getMessage());
            assertTrue(err.getMessage().contains(r.get("want").asText()), r.get("name").asText() + ": " + err.getMessage());
        }
    }

    @Test
    void theRefusedKeysAreRefused() throws Exception {
        JsonNode refused = EnvBoxFixtures.goVectors().get("refused_keys");
        assertTrue(refused.size() > 0);
        for (JsonNode r : refused) {
            String name = r.get("name").asText();
            List<String> wantAny = new ArrayList<>();
            r.get("want_any").forEach(w -> wantAny.add(w.asText()));
            byte[] der = EnvBoxFixtures.b64(r.get("key").asText());
            // As DER bytes and as the base64 text get-public-key prints.
            for (Object input : new Object[] {der, r.get("key").asText()}) {
                byte[] bytes = input instanceof String ? ((String) input).getBytes(StandardCharsets.UTF_8) : (byte[]) input;
                MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.envKeyDer(bytes), name);
                assertTrue(err.getMessage().startsWith("sealed env: the env key: "), err.getMessage());
                assertTrue(wantAny.stream().anyMatch(err.getMessage()::contains), name + ": " + err.getMessage());
            }
        }
    }

    @Test
    void theCommandVectorsMatch() throws Exception {
        JsonNode vectors = EnvBoxFixtures.read("pkg/confidential/testdata/command_vectors.json").get("vectors");
        assertTrue(vectors.size() > 0);
        for (JsonNode v : vectors) {
            List<String> argv = new ArrayList<>();
            v.get("argv").forEach(a -> argv.add(a.asText()));
            assertEquals(v.get("cmd").asText(), EnvBox.commandText(argv), v.get("name").asText());
            if (v.has("encoding_hex")) {
                assertEquals(v.get("encoding_hex").asText(), EnvBox.hex(EnvBox.commandEncoding(argv)), v.get("name").asText());
            }
        }
        assertEquals("image", EnvBox.commandText(null));
    }

    @Test
    void theEnvKeyIsTakenAsDerPemOrBase64() throws Exception {
        byte[] der = envKey();
        String b64 = Base64.getEncoder().encodeToString(der);
        String pem = "-----BEGIN PUBLIC KEY-----\n" + b64.substring(0, 64) + "\n" + b64.substring(64) + "\n-----END PUBLIC KEY-----\n";
        String[] texts = {
            b64,
            "  " + b64 + "\n",
            b64.substring(0, 40) + "\n" + b64.substring(40),
            pem,
            pem.replace("\n", "\r\n"),
        };
        for (String text : texts) {
            assertArrayEquals(der, EnvBox.envKeyDer(text.getBytes(StandardCharsets.UTF_8)), text);
        }
        assertArrayEquals(der, EnvBox.envKeyDer(der));
        String[] bad = {
            "",
            "not base64!",
            "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n",
            "-----BEGIN RSA PUBLIC KEY-----\n" + b64 + "\n-----END RSA PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY----------END PUBLIC KEY-----",
        };
        for (String text : bad) {
            MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class,
                () -> EnvBox.envKeyDer(text.getBytes(StandardCharsets.UTF_8)), text);
            assertTrue(err.getMessage().contains("not a SubjectPublicKeyInfo"), err.getMessage());
        }
        // A point off the curve, in the canonical form otherwise.
        byte[] off = der.clone();
        off[off.length - 1] ^= 1;
        assertTrue(assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.envKeyDer(off)).getMessage()
            .contains("not a SubjectPublicKeyInfo"));
    }

    @Test
    void anEnvOfMoreThan1024NamesIsRefused() {
        Map<String, String> env = new HashMap<>();
        for (int i = 0; i < 1024; i++) {
            env.put("VAR_" + i, "v");
        }
        assertTrue(EnvBox.encodeEnv(env).length > 0);
        env.put("ONE_MORE", "v");
        MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.encodeEnv(env));
        assertEquals("sealed env: an env of 1025 names, not 1 to 1024", err.getMessage());
        assertEquals("sealed env: an env of 0 names, not 1 to 1024",
            assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.encodeEnv(null)).getMessage());
    }

    @Test
    void aBoxOverTheLimitIsRefused() throws Exception {
        byte[] plain = EnvBox.encodeEnv(Map.of("BIG", "x".repeat(EnvBox.MAX_BOX)));
        EnvBox.Header h = new EnvBox.Header(ARN, IMAGE, "sealed", "", "image");
        MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.seal(envKey(), h, plain));
        assertTrue(err.getMessage().startsWith("sealed env: the sealed env is "), err.getMessage());
        assertTrue(err.getMessage().endsWith("bytes, more than 65536"), err.getMessage());
    }

    @Test
    void aLoneSurrogateIsRefused() {
        String[][] envs = {
            {"A", "x\uD800"},
            {"A", "\uDC00x"},
            {"A", "\uDC00\uD800"},
            {"A\uD83D", "v"},
        };
        for (String[] e : envs) {
            MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.encodeEnv(Map.of(e[0], e[1])));
            assertEquals("sealed env: a name or a value is not valid UTF-8", err.getMessage());
        }
        // A whole pair is one character, written as UTF-8.
        assertEquals("{\"A\":\"😀\"}", new String(EnvBox.encodeEnv(Map.of("A", "😀")), StandardCharsets.UTF_8));
    }

    @Test
    void nullNamesAndValuesAreRefused() {
        Map<String, String> nullValue = new HashMap<>();
        nullValue.put("A", null);
        Map<String, String> nullName = new HashMap<>();
        nullName.put(null, "v");
        for (Map<String, String> env : List.of(nullValue, nullName)) {
            assertEquals("sealed env: a name or a value is null",
                assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.encodeEnv(env)).getMessage());
        }
    }

    @Test
    void theHeaderIsChecked() throws Exception {
        String digest = "sha256:" + "ab".repeat(32);
        Object[][] cases = {
            {new EnvBox.Header("", IMAGE, "sealed", "", "image"), "the env key's ARN is empty"},
            {new EnvBox.Header("arn with space", IMAGE, "sealed", "", "image"), "the env key's ARN is empty"},
            {new EnvBox.Header("a".repeat(2049), IMAGE, "sealed", "", "image"), "the env key's ARN is empty"},
            {new EnvBox.Header(ARN, "repo@" + IMAGE, "sealed", "", "image"), "the image is not named by its digest"},
            {new EnvBox.Header(ARN, IMAGE + "\n", "sealed", "", "image"), "the image is not named by its digest"},
            {new EnvBox.Header(ARN, IMAGE, "Sealed", "", "image"), "the profile is not a profile name"},
            {new EnvBox.Header(ARN, IMAGE, "s".repeat(33), "", "image"), "the profile is not a profile name"},
            {new EnvBox.Header(ARN, IMAGE, "sealed", "team acme", "image"), "the owner is longer than 256"},
            {new EnvBox.Header(ARN, IMAGE, "sealed", "o".repeat(257), "image"), "the owner is longer than 256"},
            {new EnvBox.Header(ARN, IMAGE, "sealed", "", "IMAGE"), "the command is neither \"image\" nor a sha256 digest"},
        };
        byte[] plain = EnvBox.encodeEnv(Map.of("A", "b"));
        for (Object[] c : cases) {
            MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class,
                () -> EnvBox.seal(envKey(), (EnvBox.Header) c[0], plain));
            assertTrue(err.getMessage().startsWith("sealed env: " + c[1]), err.getMessage());
        }
        // The edges that pass: a 256-character owner, a 2048-byte ARN, a command digest.
        EnvBox.seal(envKey(), new EnvBox.Header("a".repeat(2048), IMAGE, "sealed", "o".repeat(256), digest), plain);
    }

    @Test
    void theImageIsTheDigestAfterItsFirstAt() {
        assertEquals(IMAGE, EnvBox.imageDigest(" registry.example.com/team/app@" + IMAGE + " "));
        for (String image : new String[] {null, "", "alpine", "alpine:3.20", "repo@sha256:abc", "repo@" + IMAGE.toUpperCase(), "a@b@" + IMAGE}) {
            MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class, () -> EnvBox.imageDigest(image), String.valueOf(image));
            assertEquals("sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it", err.getMessage());
        }
    }

    @Test
    void twoSealsOfOneEnvDifferAndBothOpen() throws Exception {
        Map<String, String> env = Map.of("API_TOKEN", "canary-two-seals", "MODE", "prod");
        EnvBox.Header h = new EnvBox.Header(ARN, IMAGE, "sealed", "team:acme", "image");
        byte[] first = EnvBox.seal(envKey(), h, EnvBox.encodeEnv(env));
        byte[] second = EnvBox.seal(envKey(), h, EnvBox.encodeEnv(env));
        assertFalse(java.util.Arrays.equals(first, second));
        EnvBoxFixtures.Opened a = EnvBoxFixtures.open(first, EnvBoxFixtures.envPrivateKey());
        EnvBoxFixtures.Opened b = EnvBoxFixtures.open(second, EnvBoxFixtures.envPrivateKey());
        assertFalse(java.util.Arrays.equals(a.ephemeralKey, b.ephemeralKey), "a new one-time key each seal");
        assertFalse(java.util.Arrays.equals(a.nonce, b.nonce), "a new nonce each seal");
        for (EnvBoxFixtures.Opened o : List.of(a, b)) {
            assertEquals(env, o.env);
            assertEquals(ARN, o.keyArn);
            assertEquals(IMAGE, o.image);
            assertEquals("sealed", o.profile);
            assertEquals("team:acme", o.owner);
            assertEquals("image", o.command);
            assertEquals(91, o.ephemeralKey.length);
        }
    }
}
