package ai.aerol.microvm;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ai.aerol.microvm.internal.JsonSupport;
import ai.aerol.microvm.model.ConfidentialInfo;
import ai.aerol.microvm.model.ConfidentialOptions;
import ai.aerol.microvm.model.CreateOptions;
import ai.aerol.microvm.model.RetryConfig;
import com.fasterxml.jackson.core.util.DefaultIndenter;
import com.fasterxml.jackson.core.util.DefaultPrettyPrinter;
import com.fasterxml.jackson.core.util.Separators;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;

/**
 * Sealed env through the public create: the local refusals (no request at
 * all), GET /v1/confidential on every sealed create, the server's key and
 * format checked against the caller's pin, one box per call that the
 * retries resend, and the check of the sandbox that comes back.
 *
 * <p>{@code ENVBOX_WRITE_SDK_BOXES=1 mvn -B -ntp test} also writes
 * pkg/envbox/testdata/sdk/java.json, which pkg/envbox TestSDKBoxes opens
 * with Go's own Open and the server's create checks.
 */
class SealedEnvCreateTest {
    private static final String ARN = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";
    private static final String DIGEST = "sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac";
    private static final String IMAGE = "registry.example.com/team/app@" + DIGEST;
    private static final String ENV_KEY_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==";
    private static final String ENV_KEY_PEM = "-----BEGIN PUBLIC KEY-----\n"
        + "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYD\n"
        + "k12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ==\n"
        + "-----END PUBLIC KEY-----\n";
    private static final String CANARY = "canary-sdk-java";

    /** One request the fake server saw. */
    private static final class Seen {
        final String line;
        final byte[] body;
        final String idempotencyKey;

        Seen(String line, byte[] body, String idempotencyKey) {
            this.line = line;
            this.body = body;
            this.idempotencyKey = idempotencyKey;
        }

        JsonNode json() throws IOException {
            return EnvBoxFixtures.JSON.readTree(body);
        }
    }

    private static final class Reply {
        final int status;
        final Object body;

        Reply(int status, Object body) {
            this.status = status;
            this.body = body;
        }
    }

    private static HttpServer start(List<Seen> seen, BiFunction<String, byte[], Reply> answer) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                byte[] raw = exchange.getRequestBody().readAllBytes();
                String line = exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath();
                seen.add(new Seen(line, raw, exchange.getRequestHeaders().getFirst(MicroVMClient.IDEMPOTENCY_KEY_HEADER)));
                Reply reply = answer.apply(line, raw);
                byte[] out = reply.body instanceof String
                    ? ((String) reply.body).getBytes(StandardCharsets.UTF_8)
                    : EnvBoxFixtures.JSON.writeValueAsBytes(reply.body);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(reply.status, out.length);
                exchange.getResponseBody().write(out);
            } finally {
                exchange.close();
            }
        });
        server.start();
        return server;
    }

    private static MicroVMClient clientFor(HttpServer server) {
        return new MicroVMClient(new MicroVMConfig()
            .setApiUrl("http://127.0.0.1:" + server.getAddress().getPort())
            .setPatToken("pat-token")
            .setRetry(new RetryConfig().setMaxRetries(2).setBaseDelayMs(1).setMaxDelayMs(1)));
    }

    private static Map<String, Object> info(String owner, String publicKey, String alg) {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("available", true);
        info.put("profiles", List.of("sealed"));
        if (publicKey != null) {
            info.put("env_key", Map.of("key_arn", ARN, "public_key", publicKey, "alg", alg));
        }
        info.put("owner", owner);
        return info;
    }

    /** The sealed_env the create body carries. */
    private static byte[] boxOf(byte[] body) throws IOException {
        return Base64.getDecoder().decode(EnvBoxFixtures.JSON.readTree(body).get("confidential").get("sealed_env").asText());
    }

    /** The usual create answer, with the digest of the box it got (or what {@code confidential} says). */
    private static Reply created(byte[] body, Map<String, Object> confidential) {
        Map<String, Object> sandbox = new LinkedHashMap<>();
        sandbox.put("id", "sb-sealed");
        sandbox.put("image", IMAGE);
        sandbox.put("status", "started");
        sandbox.put("runtime", "firecracker-nitro");
        if (confidential == null) {
            try {
                confidential = Map.of("profile", "sealed", "sealed_env", true, "env_digest", EnvBox.digest(boxOf(body)));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        sandbox.put("confidential", confidential);
        return new Reply(201, sandbox);
    }

    /** A server with the env key from vectors.json that makes what it is asked. */
    private static BiFunction<String, byte[], Reply> sealingServer(String owner) {
        return (line, body) -> line.equals("GET /v1/confidential")
            ? new Reply(200, info(owner, ENV_KEY_B64, EnvBox.VERSION))
            : line.startsWith("DELETE ") ? new Reply(200, Map.of()) : created(body, null);
    }

    private static List<String> lines(List<Seen> seen) {
        List<String> out = new ArrayList<>();
        for (Seen s : seen) {
            out.add(s.line);
        }
        return out;
    }

    private static CreateOptions sealedCreate(Map<String, String> env) {
        return new CreateOptions()
            .setImage(IMAGE)
            .setConfidential(new ConfidentialOptions().setEnv(env).setEnvKey(ENV_KEY_B64));
    }

    private static void noCanary(String message) {
        assertFalse(message.contains(CANARY), message);
        assertFalse(message.contains("API_TOKEN"), message);
    }

    /** One scenario every SDK runs, in this order, with these names (pkg/envbox sdk_boxes_test.go). */
    private static final class Scenario {
        final String name;
        final String owner;
        final CreateOptions options;
        final Map<String, String> env;

        Scenario(String name, String owner, CreateOptions options, Map<String, String> env) {
            this.name = name;
            this.owner = owner;
            this.options = options;
            this.env = env;
        }
    }

    private static List<Scenario> scenarios() {
        Map<String, String> team = new LinkedHashMap<>();
        team.put("API_TOKEN", CANARY);
        team.put("MODE", "prod");
        Map<String, String> operator = new LinkedHashMap<>();
        operator.put("DB_URL", "postgres://u:p@db/x?a=1&b=<2>");
        operator.put("MULTI", "line one\nline\ttwo \"quoted\" back\\slash");
        operator.put("UNICODE", "café ☃ 😀");
        operator.put("SEP", "a\u2028b");
        operator.put("EMPTY", "");
        return List.of(
            new Scenario("the image's own command, a team's sandbox, the env key as base64 DER", "team:acme",
                new CreateOptions().setImage(IMAGE)
                    .setConfidential(new ConfidentialOptions().setEnv(team).setEnvKey(ENV_KEY_B64)),
                team),
            new Scenario("a container_command, an operator's sandbox, the env key as PEM", "",
                new CreateOptions().setImage(IMAGE)
                    .setContainerCommand(List.of("/http-echo", "-text=awake", "-listen=:8080"))
                    .setConfidential(new ConfidentialOptions().setProfile("sealed").setEnv(operator).setEnvKey(ENV_KEY_PEM)),
                operator));
    }

    /**
     * Test B: the two scenarios through create. The body carries the box and
     * no plain env; the box opens to the env and names this create. With
     * ENVBOX_WRITE_SDK_BOXES=1 the bodies go to pkg/envbox/testdata/sdk/java.json.
     */
    @Test
    void theScenariosSealWhatTheGuestOpens() throws Exception {
        List<Map<String, Object>> creates = new ArrayList<>();
        for (Scenario s : scenarios()) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            HttpServer server = start(seen, sealingServer(s.owner));
            try {
                Sandbox sandbox = clientFor(server).create(s.options);
                assertTrue(sandbox.confidential.isSealedEnv(), s.name);
                assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes"), lines(seen), s.name);
                Seen post = seen.get(1);
                assertEquals(sandbox.confidential.getEnvDigest(), EnvBox.digest(boxOf(post.body)), s.name);
                checkRequest(s, post.body);
                Map<String, Object> create = new LinkedHashMap<>();
                create.put("name", s.name);
                create.put("owner", s.owner);
                create.put("key_arn", ARN);
                create.put("env", s.env);
                create.put("request", post.json());
                creates.add(create);
            } finally {
                server.stop(0);
            }
        }

        Path file = EnvBoxFixtures.repoRoot().resolve("pkg/envbox/testdata/sdk/java.json");
        if ("1".equals(System.getenv("ENVBOX_WRITE_SDK_BOXES"))) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("comment", "Boxes made by sdk/java's create path against a fake server (SealedEnvCreateTest.java). "
                + "pkg/envbox TestSDKBoxes and cmd/aerolvm-guest-init TestEnvBoxSDKBoxes open them. "
                + "Rewrite: ENVBOX_WRITE_SDK_BOXES=1 mvn -B -ntp test (in sdk/java).");
            out.put("sdk", "java");
            out.put("creates", creates);
            DefaultIndenter indent = new DefaultIndenter("  ", "\n");
            DefaultPrettyPrinter pretty = new DefaultPrettyPrinter(
                    Separators.createDefaultInstance().withObjectFieldValueSpacing(Separators.Spacing.AFTER))
                .withObjectIndenter(indent)
                .withArrayIndenter(indent);
            byte[] json = EnvBoxFixtures.JSON.writer(pretty).writeValueAsBytes(out);
            Files.createDirectories(file.getParent());
            Files.write(file, (new String(json, StandardCharsets.UTF_8) + "\n").getBytes(StandardCharsets.UTF_8));
        }
        if (!Files.exists(file)) {
            return;
        }
        // The committed file: the scenarios by name, and boxes that open.
        JsonNode committed = EnvBoxFixtures.JSON.readTree(file.toFile());
        assertEquals("java", committed.get("sdk").asText());
        List<Scenario> want = scenarios();
        assertEquals(want.size(), committed.get("creates").size());
        for (int i = 0; i < want.size(); i++) {
            JsonNode c = committed.get("creates").get(i);
            assertEquals(want.get(i).name, c.get("name").asText());
            assertEquals(want.get(i).env, EnvBoxFixtures.stringMap(c.get("env")));
            checkRequest(want.get(i), EnvBoxFixtures.JSON.writeValueAsBytes(c.get("request")));
        }
    }

    /** The body has no plain env, profile sealed, and a box that opens to the env and names this create. */
    private static void checkRequest(Scenario s, byte[] body) throws Exception {
        JsonNode req = EnvBoxFixtures.JSON.readTree(body);
        String text = new String(body, StandardCharsets.UTF_8);
        for (String value : s.env.values()) {
            if (value.length() >= 6) {
                assertFalse(text.contains(value), s.name + ": a plain value in the body");
            }
        }
        assertTrue(!req.has("env") || req.get("env").isNull() || req.get("env").size() == 0, s.name);
        assertEquals("firecracker-nitro", req.get("runtime").asText(), s.name);
        JsonNode conf = req.get("confidential");
        assertEquals("sealed", conf.get("profile").asText(), s.name);
        assertFalse(conf.has("env") || conf.has("env_key") || conf.has("envKey"), s.name);
        EnvBoxFixtures.Opened opened = EnvBoxFixtures.open(boxOf(body), EnvBoxFixtures.envPrivateKey());
        assertEquals(s.env, opened.env, s.name);
        assertEquals(ARN, opened.keyArn, s.name);
        assertEquals(s.owner, opened.owner, s.name);
        assertEquals(DIGEST, opened.image, s.name);
        assertEquals("sealed", opened.profile, s.name);
        assertEquals(EnvBox.commandText(s.options.containerCommand), opened.command, s.name);
    }

    @Test
    void everySealedCreateAsksTheServerAndKeepsTheCallersOptions() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, sealingServer("team:acme"));
        try {
            MicroVMClient client = clientFor(server);
            Map<String, String> env = new LinkedHashMap<>(Map.of("API_TOKEN", CANARY));
            ConfidentialOptions confidential = new ConfidentialOptions().setEnv(env).setEnvKey(ENV_KEY_B64);
            CreateOptions options = new CreateOptions().setImage(IMAGE).setConfidential(confidential);
            client.create(options);
            client.create(options);
            assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes", "GET /v1/confidential", "POST /v1/sandboxes"),
                lines(seen));
            // Each call seals anew: another one-time key, so other bytes.
            assertFalse(java.util.Arrays.equals(boxOf(seen.get(1).body), boxOf(seen.get(3).body)));
            assertNull(options.runtime);
            assertSame(confidential, options.confidential);
            assertNull(confidential.getProfile());
            assertEquals(Map.of("API_TOKEN", CANARY), confidential.getEnv());
            assertArrayEquals(ENV_KEY_B64.getBytes(StandardCharsets.UTF_8), confidential.getEnvKey());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void confidentialInfoNamesTheEnvKeyAndOwner() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, sealingServer("team:acme"));
        try {
            ConfidentialInfo info = clientFor(server).confidentialInfo();
            assertEquals("team:acme", info.getOwner());
            assertEquals(ARN, info.getEnvKey().getKeyArn());
            assertEquals(ENV_KEY_B64, info.getEnvKey().getPublicKey());
            assertEquals("aerolvm-envbox/1", info.getEnvKey().getAlg());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theServerAnswerStopsTheCreateBeforeThePost() throws Exception {
        // Another valid P-256 key: one of go_vectors.json's one-time keys.
        String otherKey = EnvBoxFixtures.goVectors().get("cases").get(0).get("ephemeral_public_key").asText();
        Object[][] cases = {
            // name, GET answer, wanted error class, wanted message part
            {"an old server", new Reply(404, "404 page not found"), MicroVMConfidentialUnsupportedException.class,
                "does not support confidential sandboxes"},
            {"no env key", new Reply(200, info("team:acme", null, null)), MicroVMConfidentialUnavailableException.class,
                "no node opens a sealed env now: GET /v1/confidential names no env key"},
            {"another key", new Reply(200, info("team:acme", otherKey, EnvBox.VERSION)), MicroVMSealedEnvException.class,
                "sealed env: the server's env key (" + ARN + ") is not the key in confidential.envKey"},
            {"a key that is not base64", new Reply(200, info("team:acme", "%%%", EnvBox.VERSION)), MicroVMSealedEnvException.class,
                "is not the key in confidential.envKey"},
            {"another format", new Reply(200, info("team:acme", ENV_KEY_B64, "aerolvm-envbox/2")), MicroVMSealedEnvException.class,
                "sealed env: the server's env key is for aerolvm-envbox/2; this SDK seals aerolvm-envbox/1 only: upgrade the SDK"},
            {"an owner the guest cannot take", new Reply(200, info("team acme", ENV_KEY_B64, EnvBox.VERSION)), MicroVMSealedEnvException.class,
                "sealed env: the owner is longer than 256 characters, or not printable ASCII without spaces"},
        };
        for (Object[] c : cases) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            HttpServer server = start(seen, (line, body) -> (Reply) c[1]);
            try {
                @SuppressWarnings("unchecked")
                Class<? extends Throwable> type = (Class<? extends Throwable>) c[2];
                Throwable err = assertThrows(type,
                    () -> clientFor(server).create(sealedCreate(Map.of("API_TOKEN", CANARY))), (String) c[0]);
                assertTrue(err.getMessage().contains((String) c[3]), c[0] + ": " + err.getMessage());
                noCanary(err.getMessage());
                assertEquals(List.of("GET /v1/confidential"), lines(seen), (String) c[0]);
                if (err instanceof MicroVMConfidentialUnavailableException) {
                    MicroVMConfidentialUnavailableException u = (MicroVMConfidentialUnavailableException) err;
                    assertEquals(409, u.getStatusCode());
                    assertEquals("confidential_unavailable", u.getCode());
                }
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void aLocalRefusalSendsNothing() throws Exception {
        String p384 = null;
        for (JsonNode r : EnvBoxFixtures.goVectors().get("refused_keys")) {
            if (r.get("name").asText().equals("P-384")) {
                p384 = r.get("key").asText();
            }
        }
        assertTrue(p384 != null);
        Map<String, String> env = Map.of("API_TOKEN", CANARY);
        Object[][] cases = {
            {"env without envKey", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnv(env)),
                "sealed env: confidential.env needs confidential.envKey: the env key's public key, as aws kms get-public-key prints it"},
            {"envKey without env", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnvKey(ENV_KEY_B64)),
                "sealed env: confidential.envKey without confidential.env: there is no env to seal"},
            {"an empty env", sealedCreate(Map.of()), "sealed env: an env of 0 names, not 1 to 1024"},
            {"a reserved name", sealedCreate(Map.of("SB_" + CANARY, CANARY)), "sealed env: names that start with SB_ or AEROLVM_ are AerolVM's own"},
            {"the open profile", sealedCreate(env).setConfidential(new ConfidentialOptions().setProfile("open").setEnv(env).setEnvKey(ENV_KEY_B64)),
                "sealed env: a sealed env needs the \"sealed\" profile"},
            {"plain env too", sealedCreate(env).setEnv(Map.of("API_TOKEN", CANARY)),
                "sealed env: plain env on a confidential create would reach the host in the clear; put it in confidential.env, which the SDK seals"},
            {"an image by tag", sealedCreate(env).setImage("registry.example.com/team/app:latest"),
                "sealed env: the image must be named by its digest (repo@sha256:<64 hex>) to seal env for it"},
            {"no image", sealedCreate(env).setImage(null), "sealed env: the image must be named by its digest"},
            {"a bad key", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnv(env).setEnvKey("not a key")),
                "sealed env: the env key: not a SubjectPublicKeyInfo"},
            {"a P-384 key", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnv(env).setEnvKey(p384)),
                "sealed env: the env key: not a P-256 key (ECC_NIST_P256)"},
            {"a null argument", sealedCreate(env).setContainerCommand(java.util.Arrays.asList("/bin/app", null)),
                "sealed env: the container_command holds a null argument"},
        };
        for (Object[] c : cases) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            HttpServer server = start(seen, sealingServer("team:acme"));
            try {
                MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class,
                    () -> clientFor(server).create((CreateOptions) c[1]), (String) c[0]);
                assertInstanceOf(MicroVMException.class, err);
                assertTrue(err.getMessage().startsWith((String) c[2]), c[0] + ": " + err.getMessage());
                noCanary(err.getMessage());
                assertEquals(List.of(), lines(seen), (String) c[0]);
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void aRetryResendsTheSameBoxAndKey() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        int[] posts = {0};
        BiFunction<String, byte[], Reply> sealing = sealingServer("team:acme");
        HttpServer server = start(seen, (line, body) -> line.equals("POST /v1/sandboxes") && posts[0]++ == 0
            ? new Reply(503, Map.of("error", "overloaded", "code", "overloaded"))
            : sealing.apply(line, body));
        try {
            Sandbox sandbox = clientFor(server).create(sealedCreate(Map.of("API_TOKEN", CANARY)));
            assertEquals("sb-sealed", sandbox.id);
            assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes", "POST /v1/sandboxes"), lines(seen));
            assertArrayEquals(seen.get(1).body, seen.get(2).body);
            assertTrue(seen.get(1).idempotencyKey != null && !seen.get(1).idempotencyKey.isEmpty());
            assertEquals(seen.get(1).idempotencyKey, seen.get(2).idempotencyKey);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aSandboxWithoutTheBoxIsDeletedAndRefused() throws Exception {
        Map<String, Object> noSealedEnv = new LinkedHashMap<>();
        noSealedEnv.put("profile", "sealed");
        Map<String, Object> sealedFalse = new LinkedHashMap<>(noSealedEnv);
        sealedFalse.put("sealed_env", false);
        Map<String, Object> otherDigest = new LinkedHashMap<>(noSealedEnv);
        otherDigest.put("sealed_env", true);
        otherDigest.put("env_digest", "sha256:" + "00".repeat(32));
        Map<String, Object> noDigest = new LinkedHashMap<>(noSealedEnv);
        noDigest.put("sealed_env", true);
        Map<String, Object> emptyDigest = new LinkedHashMap<>(noDigest);
        emptyDigest.put("env_digest", "");
        // A server that keeps the box always names its digest, so an answer
        // without one fails as an answer with another one does.
        Object[][] cases = {
            {"no sealed_env", noSealedEnv, "sandbox sb-sealed came back without its sealed env"},
            {"sealed_env false", sealedFalse, "sandbox sb-sealed came back without its sealed env"},
            {"another digest", otherDigest, "sandbox sb-sealed came back with another sealed env"},
            {"no digest", noDigest, "sandbox sb-sealed came back without its sealed env's digest"},
            {"an empty digest", emptyDigest, "sandbox sb-sealed came back without its sealed env's digest"},
        };
        for (Object[] c : cases) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            BiFunction<String, byte[], Reply> sealing = sealingServer("team:acme");
            @SuppressWarnings("unchecked")
            Map<String, Object> confidential = (Map<String, Object>) c[1];
            HttpServer server = start(seen, (line, body) -> line.equals("POST /v1/sandboxes")
                ? created(body, confidential)
                : sealing.apply(line, body));
            try {
                MicroVMConfidentialUnsupportedException err = assertThrows(MicroVMConfidentialUnsupportedException.class,
                    () -> clientFor(server).create(sealedCreate(Map.of("API_TOKEN", CANARY))), (String) c[0]);
                assertEquals("sb-sealed", err.getSandboxId());
                assertTrue(err.getMessage().contains((String) c[2]), err.getMessage());
                assertTrue(err.getMessage().endsWith("It was deleted."), err.getMessage());
                noCanary(err.getMessage());
                assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes", "DELETE /v1/sandboxes/sb-sealed"),
                    lines(seen), (String) c[0]);
            } finally {
                server.stop(0);
            }
        }
    }

    /**
     * Under the caller's own idempotency key the answer may be a replay of a
     * sandbox an earlier call made, and it does not say which. So a sandbox
     * that comes back wrong is left alone, for any reason, and the error
     * names it and says it was not deleted. getOrCreate's create sends the
     * caller's key too, and mints one when there is none, as create does.
     */
    @Test
    void aSandboxUnderTheCallersKeyIsRefusedButNotDeleted() throws Exception {
        Map<String, Object> noDigest = new LinkedHashMap<>();
        noDigest.put("profile", "sealed");
        noDigest.put("sealed_env", true);
        Map<String, Object> otherDigest = new LinkedHashMap<>(noDigest);
        otherDigest.put("env_digest", "sha256:" + "00".repeat(32));
        Map<String, Object> noSealedEnv = Map.of("profile", "sealed");
        Map<String, Object> openProfile = Map.of("profile", "open");
        Object[][] cases = {
            // name, create answer's confidential, wanted reason, through getOrCreate
            {"no sealed env", noSealedEnv, "came back without its sealed env", false},
            {"no digest", noDigest, "came back without its sealed env's digest", false},
            {"another digest", otherDigest, "came back with another sealed env", false},
            {"another profile", openProfile, "came back with profile \"open\", not \"sealed\"", false},
            {"getOrCreate, no digest", noDigest, "came back without its sealed env's digest", true},
        };
        for (Object[] c : cases) {
            String name = (String) c[0];
            @SuppressWarnings("unchecked")
            Map<String, Object> confidential = (Map<String, Object>) c[1];
            boolean viaGetOrCreate = (Boolean) c[3];
            for (String callerKey : new String[] {"order-42", null}) {
                List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
                BiFunction<String, byte[], Reply> sealing = sealingServer("team:acme");
                HttpServer server = start(seen, (line, body) -> line.equals("GET /v1/sandboxes")
                    ? new Reply(200, "[]")
                    : line.equals("POST /v1/sandboxes") ? created(body, confidential) : sealing.apply(line, body));
                try {
                    MicroVMClient client = clientFor(server);
                    CreateOptions options = sealedCreate(Map.of("API_TOKEN", CANARY)).setIdempotencyKey(callerKey);
                    MicroVMConfidentialUnsupportedException err = assertThrows(MicroVMConfidentialUnsupportedException.class,
                        () -> {
                            if (viaGetOrCreate) {
                                client.getOrCreate("app", options);
                            } else {
                                client.create(options);
                            }
                        }, name);
                    assertEquals("sb-sealed", err.getSandboxId(), name);
                    assertTrue(err.getMessage().contains("sandbox sb-sealed " + c[2]), name + ": " + err.getMessage());
                    noCanary(err.getMessage());
                    List<String> want = new ArrayList<>();
                    if (viaGetOrCreate) {
                        want.add("GET /v1/sandboxes");
                    }
                    want.add("GET /v1/confidential");
                    want.add("POST /v1/sandboxes");
                    Seen post = seen.get(want.size() - 1);
                    if (callerKey == null) {
                        // A key the SDK minted: the sandbox is this call's, so it is deleted.
                        assertTrue(post.idempotencyKey.matches("[0-9a-f]{32}"), post.idempotencyKey);
                        assertTrue(err.getMessage().endsWith("It was deleted."), name + ": " + err.getMessage());
                        want.add("DELETE /v1/sandboxes/sb-sealed");
                        assertEquals(want, lines(seen), name);
                        continue;
                    }
                    assertEquals(callerKey, post.idempotencyKey, name);
                    assertNull(err.getCause(), name);
                    assertTrue(err.getMessage().endsWith("It was not deleted: this create used your own idempotency key, "
                        + "so an earlier call may have made it; check it, and delete it if it should not run."),
                        name + ": " + err.getMessage());
                    assertEquals(want, lines(seen), name + ": no DELETE under the caller's key");
                } finally {
                    server.stop(0);
                }
            }
        }
    }

    /**
     * getOrCreate runs create's local sealed-env checks before its name
     * lookup, so a sealed env the SDK would refuse fails before any request,
     * even when a sandbox with the name exists.
     */
    @Test
    void getOrCreateRefusesABadSealedEnvBeforeTheLookup() throws Exception {
        Map<String, String> env = Map.of("API_TOKEN", CANARY);
        Object[][] cases = {
            {"env without envKey", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnv(env)),
                "sealed env: confidential.env needs confidential.envKey"},
            {"envKey without env", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnvKey(ENV_KEY_B64)),
                "sealed env: confidential.envKey without confidential.env"},
            {"an image by tag", sealedCreate(env).setImage("registry.example.com/team/app:latest"),
                "sealed env: the image must be named by its digest"},
            {"plain env too", sealedCreate(env).setEnv(Map.of("API_TOKEN", CANARY)),
                "sealed env: plain env on a confidential create would reach the host in the clear"},
            {"a bad key", new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions().setEnv(env).setEnvKey("not a key")),
                "sealed env: the env key: not a SubjectPublicKeyInfo"},
        };
        for (Object[] c : cases) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            // The name exists: without the check first, getOrCreate would return it.
            HttpServer server = start(seen, (line, body) -> new Reply(200,
                List.of(Map.of("id", "sb-app", "name", "app", "image", IMAGE, "status", "started"))));
            try {
                MicroVMSealedEnvException err = assertThrows(MicroVMSealedEnvException.class,
                    () -> clientFor(server).getOrCreate("app", (CreateOptions) c[1]), (String) c[0]);
                assertTrue(err.getMessage().startsWith((String) c[2]), c[0] + ": " + err.getMessage());
                noCanary(err.getMessage());
                assertEquals(List.of(), lines(seen), (String) c[0]);
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void theEnvAndTheEnvKeyAreNeverSerialized() {
        ConfidentialOptions confidential = new ConfidentialOptions()
            .setProfile("sealed").setEnv(Map.of("API_TOKEN", CANARY)).setEnvKey(ENV_KEY_B64);
        assertEquals("{\"profile\":\"sealed\"}", JsonSupport.write(confidential));
        String create = JsonSupport.write(new CreateOptions().setImage(IMAGE).setConfidential(confidential));
        noCanary(create);
        assertFalse(create.contains(ENV_KEY_B64.substring(0, 24)), create);
        noCanary(confidential.toString());
    }

    @Test
    void getOrCreateSealsToo() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        BiFunction<String, byte[], Reply> sealing = sealingServer("team:acme");
        HttpServer server = start(seen, (line, body) -> line.equals("GET /v1/sandboxes")
            ? new Reply(200, "[]")
            : sealing.apply(line, body));
        try {
            Map<String, String> env = Map.of("API_TOKEN", CANARY);
            GetOrCreateResult result = clientFor(server).getOrCreate("app", sealedCreate(env));
            assertTrue(result.isCreated());
            assertEquals(List.of("GET /v1/sandboxes", "GET /v1/confidential", "POST /v1/sandboxes"), lines(seen));
            JsonNode body = seen.get(2).json();
            assertEquals("app", body.get("name").asText());
            assertFalse(new String(seen.get(2).body, StandardCharsets.UTF_8).contains(CANARY));
            assertEquals(env, EnvBoxFixtures.open(boxOf(seen.get(2).body), EnvBoxFixtures.envPrivateKey()).env);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aConfidentialCreateWithoutEnvSendsNoBox() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, (line, body) -> line.equals("GET /v1/confidential")
            ? new Reply(200, info("team:acme", ENV_KEY_B64, EnvBox.VERSION))
            : new Reply(201, Map.of("id", "sb-plain", "image", IMAGE, "status", "started",
                "confidential", Map.of("profile", "sealed"))));
        try {
            MicroVMClient client = clientFor(server);
            // Plain env still goes as it did: the server is the one that refuses it.
            client.create(new CreateOptions().setImage(IMAGE).setEnv(Map.of("A", "b"))
                .setConfidential(new ConfidentialOptions().setProfile("sealed")));
            client.create(new CreateOptions().setImage(IMAGE).setConfidential(new ConfidentialOptions()));
            assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes", "POST /v1/sandboxes"), lines(seen));
            JsonNode first = seen.get(1).json();
            assertEquals("b", first.get("env").get("A").asText());
            assertEquals("{\"profile\":\"sealed\"}", first.get("confidential").toString());
            assertEquals("{}", seen.get(2).json().get("confidential").toString());
        } finally {
            server.stop(0);
        }
    }
}
