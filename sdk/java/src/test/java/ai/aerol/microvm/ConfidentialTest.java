package ai.aerol.microvm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ai.aerol.microvm.internal.JsonSupport;
import ai.aerol.microvm.model.ConfidentialInfo;
import ai.aerol.microvm.model.ConfidentialOptions;
import ai.aerol.microvm.model.CreateOptions;
import ai.aerol.microvm.model.IdentityOptions;
import ai.aerol.microvm.model.RetryConfig;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** Confidential sandboxes: the create option, the one-time support check, confidentialInfo and the typed 409. */
class ConfidentialTest {
    private static final String DIGEST_IMAGE =
        "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /** One request the fake server saw: "METHOD /path" and its JSON body (null when none). */
    private static final class Seen {
        final String line;
        final Map<String, Object> body;

        Seen(String line, Map<String, Object> body) {
            this.line = line;
            this.body = body;
        }
    }

    /** A status and a JSON body to answer with. */
    private static final class Reply {
        final int status;
        final Object body;

        Reply(int status, Object body) {
            this.status = status;
            this.body = body;
        }
    }

    private static HttpServer start(List<Seen> seen, Function<String, Reply> answer) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                handle(exchange, seen, answer);
            } finally {
                exchange.close();
            }
        });
        server.start();
        return server;
    }

    @SuppressWarnings("unchecked")
    private static void handle(HttpExchange exchange, List<Seen> seen, Function<String, Reply> answer) throws IOException {
        byte[] raw = exchange.getRequestBody().readAllBytes();
        Map<String, Object> body = raw.length == 0 ? null : (Map<String, Object>) JsonSupport.read(raw, Map.class);
        String line = exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath();
        seen.add(new Seen(line, body));
        Reply reply = answer.apply(line);
        byte[] out = reply.body instanceof String
            ? ((String) reply.body).getBytes(StandardCharsets.UTF_8)
            : JsonSupport.writeBytes(reply.body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(reply.status, out.length);
        exchange.getResponseBody().write(out);
    }

    private static MicroVMClient clientFor(HttpServer server) {
        String url = "http://127.0.0.1:" + server.getAddress().getPort();
        return new MicroVMClient(new MicroVMConfig().setApiUrl(url).setPatToken("pat-token"));
    }

    private static Map<String, Object> sandbox(String profile) {
        Map<String, Object> sandbox = new LinkedHashMap<>();
        sandbox.put("id", "sb-conf");
        sandbox.put("image", DIGEST_IMAGE);
        sandbox.put("status", "started");
        sandbox.put("runtime", "firecracker-nitro");
        if (profile != null) {
            sandbox.put("confidential", Map.of("profile", profile));
        }
        return sandbox;
    }

    private static List<String> lines(List<Seen> seen) {
        List<String> out = new ArrayList<>();
        for (Seen s : seen) {
            out.add(s.line);
        }
        return out;
    }

    @Test
    void confidentialInfoReadsTheRoute() throws Exception {
        String[] replies = {
            "{\"available\":true,\"profiles\":[\"open\",\"sealed\"]}",
            "{\"available\":false,\"profiles\":null}",
            "{}",
        };
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        int[] next = {0};
        HttpServer server = start(seen, line -> new Reply(200, replies[next[0]++]));
        try {
            MicroVMClient client = clientFor(server);
            ConfidentialInfo first = client.confidentialInfo();
            assertTrue(first.available);
            assertEquals(List.of("open", "sealed"), first.profiles);
            for (int i = 0; i < 2; i++) {
                ConfidentialInfo none = client.confidentialInfo();
                assertFalse(none.available);
                assertEquals(List.of(), none.profiles);
            }
            assertEquals(List.of("GET /v1/confidential", "GET /v1/confidential", "GET /v1/confidential"), lines(seen));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createChecksTheServerOnceAndKeepsTheCallersOptions() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        boolean[] plain = {true};
        HttpServer server = start(seen, line -> line.equals("GET /v1/confidential")
            ? new Reply(200, Map.of("available", true, "profiles", List.of("sealed")))
            : new Reply(200, sandbox(plain[0] ? null : "sealed")));
        try {
            MicroVMClient client = clientFor(server);
            Sandbox first = client.create(new CreateOptions().setImage("alpine"));
            assertNull(first.confidential);
            plain[0] = false;

            CreateOptions options = new CreateOptions()
                .setImage(DIGEST_IMAGE)
                .setIdentity(new IdentityOptions().setRoleTag("confidential"))
                .setConfidential(new ConfidentialOptions().setProfile("sealed"));
            Sandbox sandbox = client.create(options);
            assertEquals("sealed", sandbox.confidential.profile);
            assertEquals("sealed", sandbox.toData().confidential.profile);
            assertNull(options.runtime, "the caller's options are not changed");

            client.create(new CreateOptions()
                .setImage(DIGEST_IMAGE)
                .setRuntime("firecracker-nitro")
                .setConfidential(new ConfidentialOptions()));

            assertEquals(
                List.of("POST /v1/sandboxes", "GET /v1/confidential", "POST /v1/sandboxes", "POST /v1/sandboxes"),
                lines(seen));
            assertFalse(seen.get(0).body.containsKey("confidential"));
            assertFalse(seen.get(0).body.containsKey("runtime"));
            assertEquals(Map.of("profile", "sealed"), seen.get(2).body.get("confidential"));
            assertEquals("firecracker-nitro", seen.get(2).body.get("runtime"));
            // The copy that names the runtime keeps every other option.
            assertEquals(Map.of("role_tag", "confidential"), seen.get(2).body.get("identity"));
            assertEquals(Map.of(), seen.get(3).body.get("confidential"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createOnAnOldServerIsNotSent() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, line -> new Reply(404, "404 page not found"));
        try {
            MicroVMClient client = clientFor(server);
            for (int i = 0; i < 2; i++) {
                MicroVMConfidentialUnsupportedException err = assertThrows(
                    MicroVMConfidentialUnsupportedException.class,
                    () -> client.create(new CreateOptions().setImage(DIGEST_IMAGE).setConfidential(new ConfidentialOptions())));
                assertTrue(err.getMessage().contains("does not support confidential sandboxes"));
            }
            // A "no" is not kept, so each call asks; nothing was created.
            assertEquals(List.of("GET /v1/confidential", "GET /v1/confidential"), lines(seen));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aFailedCheckIsThrownAsItIs() throws Exception {
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, line -> new Reply(403, Map.of("error", "forbidden")));
        try {
            MicroVMAuthException err = assertThrows(
                MicroVMAuthException.class,
                () -> clientFor(server).create(new CreateOptions().setImage(DIGEST_IMAGE).setConfidential(new ConfidentialOptions())));
            assertEquals(403, err.getStatusCode());
            assertEquals(1, seen.size());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void unavailableIsATypedConflict() throws Exception {
        String message = "confidential_unavailable: no node runs confidential sandboxes with the \"open\" profile";
        List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = start(seen, line -> line.equals("GET /v1/confidential")
            ? new Reply(200, Map.of("available", true, "profiles", List.of("sealed")))
            : new Reply(409, Map.of("error", message, "code", "confidential_unavailable")));
        try {
            MicroVMConfidentialUnavailableException err = assertThrows(
                MicroVMConfidentialUnavailableException.class,
                () -> clientFor(server).create(new CreateOptions()
                    .setImage(DIGEST_IMAGE)
                    .setConfidential(new ConfidentialOptions().setProfile("open"))));
            assertInstanceOf(MicroVMConflictException.class, err);
            assertEquals("confidential_unavailable", err.getCode());
            assertEquals(409, err.getStatusCode());
            assertEquals(message, err.getMessage());
        } finally {
            server.stop(0);
        }
        // Another 409 stays a plain conflict.
        MicroVMApiException other = MicroVMApiException.forStatus(409, "confidential_refused", "refused", null);
        assertInstanceOf(MicroVMConflictException.class, other);
        assertFalse(other instanceof MicroVMConfidentialUnavailableException);
    }

    /**
     * Behind a load balancer the check can reach an upgraded server while the
     * create reaches an older one that drops the option. A sandbox that comes
     * back without confidential, or with another profile, is deleted and the
     * create fails with the unsupported error naming it.
     */
    @Test
    void anOrdinarySandboxIsDeletedAndRefused() throws Exception {
        String[][] cases = {
            // name, asked profile, returned profile, wanted message part (null: the create works)
            {"present", "sealed", "sealed", null},
            {"present, any profile", null, "open", null},
            {"present, profile case", " Sealed ", "sealed", null},
            {"missing", null, null, "sandbox sb-conf came back without confidential"},
            {"other profile", "sealed", "open", "sandbox sb-conf came back with profile \"open\", not \"sealed\""},
        };
        for (String[] c : cases) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            HttpServer server = start(seen, line -> line.equals("GET /v1/confidential")
                ? new Reply(200, Map.of("available", true, "profiles", List.of("sealed")))
                : line.startsWith("DELETE ") ? new Reply(200, Map.of()) : new Reply(201, sandbox(c[2])));
            try {
                CreateOptions options = new CreateOptions()
                    .setImage(DIGEST_IMAGE)
                    .setConfidential(new ConfidentialOptions().setProfile(c[1]));
                if (c[3] == null) {
                    assertEquals("sb-conf", clientFor(server).create(options).id, c[0]);
                    assertEquals(List.of("GET /v1/confidential", "POST /v1/sandboxes"), lines(seen), c[0]);
                    continue;
                }
                MicroVMConfidentialUnsupportedException err = assertThrows(
                    MicroVMConfidentialUnsupportedException.class, () -> clientFor(server).create(options), c[0]);
                assertEquals("sb-conf", err.getSandboxId(), c[0]);
                assertNull(err.getCause(), c[0]);
                assertTrue(err.getMessage().contains(c[3]), err.getMessage());
                assertTrue(err.getMessage().endsWith("It was deleted."), err.getMessage());
                assertEquals(
                    List.of("GET /v1/confidential", "POST /v1/sandboxes", "DELETE /v1/sandboxes/sb-conf"), lines(seen), c[0]);
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void aFailedDeleteIsStillRefusedAndNamesTheSandbox() throws Exception {
        for (int deleteStatus : new int[] {500, 404}) {
            List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
            HttpServer server = start(seen, line -> line.equals("GET /v1/confidential")
                ? new Reply(200, Map.of("available", true, "profiles", List.of("sealed")))
                : line.startsWith("DELETE ")
                    ? new Reply(deleteStatus, Map.of("error", "disk on fire"))
                    : new Reply(201, sandbox(null)));
            try {
                String url = "http://127.0.0.1:" + server.getAddress().getPort();
                MicroVMClient client = new MicroVMClient(new MicroVMConfig()
                    .setApiUrl(url)
                    .setPatToken("pat-token")
                    .setRetry(new RetryConfig().setMaxRetries(1).setBaseDelayMs(1).setMaxDelayMs(1)));
                MicroVMConfidentialUnsupportedException err = assertThrows(
                    MicroVMConfidentialUnsupportedException.class,
                    () -> client.create(new CreateOptions().setImage(DIGEST_IMAGE).setConfidential(new ConfidentialOptions())));
                assertEquals("sb-conf", err.getSandboxId());
                assertTrue(err.getMessage().contains("sandbox sb-conf came back without confidential"), err.getMessage());
                assertTrue(lines(seen).contains("DELETE /v1/sandboxes/sb-conf"), lines(seen).toString());
                if (deleteStatus == 404) {
                    // Gone already: that counts as deleted.
                    assertNull(err.getCause());
                    assertTrue(err.getMessage().endsWith("It was deleted."), err.getMessage());
                    continue;
                }
                assertInstanceOf(MicroVMApiException.class, err.getCause());
                assertEquals(500, ((MicroVMApiException) err.getCause()).getStatusCode());
                assertTrue(err.getMessage().contains("Deleting it failed ("), err.getMessage());
                assertTrue(err.getMessage().contains("disk on fire"), err.getMessage());
                assertTrue(err.getMessage().endsWith("delete it yourself."), err.getMessage());
            } finally {
                server.stop(0);
            }
        }
    }
}
