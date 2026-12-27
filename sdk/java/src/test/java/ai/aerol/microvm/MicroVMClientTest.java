package ai.aerol.microvm;

import java.io.EOFException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NoRouteToHostException;
import java.net.ServerSocket;
import java.net.SocketException;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ai.aerol.microvm.internal.JsonSupport;
import ai.aerol.microvm.internal.StreamingWebSocket;
import ai.aerol.microvm.internal.StreamingWebSocketListener;
import ai.aerol.microvm.internal.WebSocketConnector;
import ai.aerol.microvm.model.CreateSnapshotOptions;
import ai.aerol.microvm.model.AuditOptions;
import ai.aerol.microvm.model.EgressProfile;
import ai.aerol.microvm.model.EgressProfileList;
import ai.aerol.microvm.model.EgressProfileOptions;
import ai.aerol.microvm.model.EgressInject;
import ai.aerol.microvm.model.EgressRule;
import ai.aerol.microvm.model.ListEgressProfilesOptions;
import ai.aerol.microvm.model.WarmPool;
import ai.aerol.microvm.model.WarmPoolOptions;
import ai.aerol.microvm.model.ListSnapshotsOptions;
import ai.aerol.microvm.model.NetworkLearned;
import ai.aerol.microvm.model.NetworkPolicy;
import ai.aerol.microvm.model.NetworkPolicyCheckOptions;
import ai.aerol.microvm.model.NetworkPolicyOptions;
import ai.aerol.microvm.model.NetworkPolicyCheckResult;
import ai.aerol.microvm.model.AuditPage;
import ai.aerol.microvm.model.CreateOptions;
import ai.aerol.microvm.model.CreateSessionOptions;
import ai.aerol.microvm.model.CreateSandboxTokenOptions;
import ai.aerol.microvm.model.CustomDomain;
import ai.aerol.microvm.model.ExposeResult;
import ai.aerol.microvm.model.ExposeOptions;
import ai.aerol.microvm.model.RevokeSandboxTokensResult;
import ai.aerol.microvm.model.SandboxToken;
import ai.aerol.microvm.model.CustomDomainDnsRecords;
import ai.aerol.microvm.model.CustomDomainStatus;
import ai.aerol.microvm.model.DnsRecord;
import ai.aerol.microvm.model.IngressTarget;
import ai.aerol.microvm.model.ExecExitInfo;
import ai.aerol.microvm.model.ExecRequest;
import ai.aerol.microvm.model.ExecResult;
import ai.aerol.microvm.model.ExecStreamOptions;
import ai.aerol.microvm.model.Failover;
import ai.aerol.microvm.model.PlacementRule;
import ai.aerol.microvm.model.TeamQuota;
import ai.aerol.microvm.model.TeamQuotaOptions;
import ai.aerol.microvm.model.GpuOptions;
import ai.aerol.microvm.model.Lifecycle;
import ai.aerol.microvm.model.MountSpec;
import ai.aerol.microvm.model.MountSpecRedacted;
import ai.aerol.microvm.model.PlatformVolumeMount;
import ai.aerol.microvm.model.NetworkUsage;
import ai.aerol.microvm.model.RegisterSnapshotOptions;
import ai.aerol.microvm.model.RetryConfig;
import ai.aerol.microvm.model.SandboxData;
import ai.aerol.microvm.model.StatusReason;
import ai.aerol.microvm.model.SandboxSnapshot;
import ai.aerol.microvm.model.Session;
import ai.aerol.microvm.model.SnapshotList;
import ai.aerol.microvm.model.CreateTemplateOptions;
import ai.aerol.microvm.model.CreateWasmModuleOptions;
import ai.aerol.microvm.model.SessionAttachOptions;
import ai.aerol.microvm.model.SetNetworkLimitsOptions;
import ai.aerol.microvm.model.Template;
import ai.aerol.microvm.model.TemplateStatus;
import ai.aerol.microvm.model.WasmModule;
import ai.aerol.microvm.model.WasmModuleStatus;

class MicroVMClientTest {
    // 421: an owner answered for a sandbox it doesn't hold (connection
    // coalescing or a stale route). The server closes the connection, so the
    // retry reconnects and the ingress re-routes it.
    @Test
    void getRetries421MisdirectedRequest() throws Exception {
        java.util.concurrent.atomic.AtomicInteger hits = new java.util.concurrent.atomic.AtomicInteger();
        HttpServer server = startServer(exchange -> {
            if (hits.incrementAndGet() == 1) {
                writeJson(exchange, 421, mapOf("error", "misdirected request; reconnect"));
                return;
            }
            writeJson(exchange, 200, mapOf(
                "id", "sb-421",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "https://sb-421.example.com",
                "cpu", 1,
                "memory_mb", 512,
                "disk_gb", 10,
                "created_at", "2026-05-07T10:00:00Z",
                "updated_at", "2026-05-07T10:00:00Z"
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = client.get("sb-421");
            assertEquals("sb-421", sandbox.id);
            assertEquals(2, hits.get());
        } finally {
            server.stop(0);
        }
    }

    // ER4: a call that sends a newer option first checks the agent lists it
    // and fails closed against an older toolboxd. The list is cached per
    // sandbox and refetched on a miss.
    @Test
    void requireToolboxFeaturesFailsClosedOnAnOlderAgent() throws Exception {
        java.util.concurrent.atomic.AtomicInteger hits = new java.util.concurrent.atomic.AtomicInteger();
        AtomicReference<String> path = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            path.set(exchange.getRequestURI().getPath());
            if (!exchange.getRequestURI().getPath().equals("/v1/sandboxes/sb-1/toolbox/version")) {
                writeJson(exchange, 404, mapOf("error", "sandbox not found"));
                return;
            }
            if (hits.incrementAndGet() <= 2) {
                writeJson(exchange, 200, mapOf("version", "0.6.12", "features", List.of("files.create_only")));
            } else {
                writeJson(exchange, 200, mapOf("version", "0.6.0"));
            }
        });
        try {
            MicroVMClient client = clientFor(server);
            client.requireToolboxFeatures("sb-1");
            assertEquals(0, hits.get());
            client.requireToolboxFeatures("sb-1", "files.create_only");
            client.requireToolboxFeatures("sb-1", "files.create_only");
            assertEquals(1, hits.get());
            assertEquals("/v1/sandboxes/sb-1/toolbox/version", path.get());

            MicroVMUnsupportedFeatureException missing = org.junit.jupiter.api.Assertions.assertThrows(
                MicroVMUnsupportedFeatureException.class,
                () -> client.requireToolboxFeatures("sb-1", "files.create_only", "exec.max_output_bytes"));
            assertEquals(2, hits.get());
            assertEquals("sb-1", missing.getSandboxId());
            assertEquals(List.of("exec.max_output_bytes"), missing.getFeatures());
            assertEquals("0.6.12", missing.getAgentVersion());
            assertTrue(missing.getMessage().contains("toolboxd 0.6.12"));

            MicroVMUnsupportedFeatureException old = org.junit.jupiter.api.Assertions.assertThrows(
                MicroVMUnsupportedFeatureException.class,
                () -> client.requireToolboxFeatures("sb-1", "exec.max_output_bytes"));
            assertEquals("0.6.0", old.getAgentVersion());
            assertTrue(new MicroVMUnsupportedFeatureException("sb-1", List.of("a", "b"), "")
                .getMessage().contains("runs an older toolboxd, which does not support a, b;"));
            MicroVMUnsupportedFeatureException wasm = new MicroVMUnsupportedFeatureException("sb-w", List.of("files.verbs"), "v9", "wasm");
            assertEquals("wasm", wasm.getRuntime());
            assertEquals("sandbox sb-w is a WebAssembly sandbox, which does not support files.verbs", wasm.getMessage());

            // A failed /version call is thrown as is, not as unsupported.
            MicroVMApiException notFound = org.junit.jupiter.api.Assertions.assertThrows(
                MicroVMApiException.class,
                () -> client.requireToolboxFeatures("sb-missing", "files.create_only"));
            assertEquals(404, notFound.getStatusCode());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createWithImageBuildsThenCreatesSandbox() throws Exception {
        AtomicReference<Map<String, Object>> buildPayload = new AtomicReference<>();
        AtomicReference<Map<String, Object>> createPayload = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("POST".equals(method) && "/v1/images/build".equals(path)) {
                buildPayload.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("image", "aerolvm-build/abc123:latest"));
                return;
            }
            if ("POST".equals(method) && "/v1/sandboxes".equals(path)) {
                createPayload.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "id", "sb-from-image",
                    "image", "aerolvm-build/abc123:latest",
                    "status", "started",
                    "public_url", "https://sb-from-image.example.com",
                    "cpu", 2,
                    "memory_mb", 2048,
                    "disk_gb", 20,
                    "os_user", "root",
                    "network_block_all", false,
                    "toolbox_enabled", true,
                    "exposed_ports", List.of(),
                    "created_at", "2026-05-07T10:00:00Z",
                    "updated_at", "2026-05-07T10:00:00Z",
                    "last_active_at", "2026-05-07T10:00:00Z"
                ));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = client.createWithImage(
                Image.base("ubuntu:22.04").runCommands("apt-get update", "apt-get install -y curl"),
                new CreateOptions()
            );

            assertEquals(
                mapOf("dockerfile_content", "FROM ubuntu:22.04\nRUN apt-get update\nRUN apt-get install -y curl\n"),
                buildPayload.get()
            );
            assertEquals("aerolvm-build/abc123:latest", createPayload.get().get("image"));
            assertEquals("sb-from-image", sandbox.id);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void buildImageMaps404ToActionableError() throws Exception {
        HttpServer server = startServer(exchange -> {
            writeResponse(exchange, 404, "text/plain", "404 page not found\n".getBytes(StandardCharsets.UTF_8));
        });

        try {
            MicroVMClient client = clientFor(server);
            MicroVMException error = assertThrows(MicroVMException.class, () -> client.buildImage(Image.base("alpine")));
            assertTrue(error.getMessage().contains("does not support Image builds"));
            assertTrue(error.getMessage().contains("string image reference"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void buildImageWithPushForwardsPushOptionsAndReturnsPushedRef() throws Exception {
        AtomicReference<Map<String, Object>> seenBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("POST".equals(method) && "/v1/images/build".equals(path)) {
                seenBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "image", "aerolvm-build/abc123:latest",
                    "pushed", "ghcr.io/x/y:v1"
                ));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);
            ai.aerol.microvm.model.BuildImageResult result = client.buildImage(
                Image.base("alpine"),
                new ai.aerol.microvm.model.BuildImageOptions().setPush(
                    new ai.aerol.microvm.model.BuildImagePushOptions()
                        .setRegistry("ghcr.io/x/y")
                        .setTag("v1")
                        .setServer("ghcr.io")
                        .setUsername("u")
                        .setPassword("p")
                )
            );

            assertEquals("aerolvm-build/abc123:latest", result.image);
            assertEquals("ghcr.io/x/y:v1", result.pushed);

            Map<String, Object> body = seenBody.get();
            assertEquals("FROM alpine\n", body.get("dockerfile_content"));
            Map<?, ?> push = (Map<?, ?>) body.get("push");
            assertNotNull(push);
            assertEquals("ghcr.io/x/y", push.get("registry"));
            assertEquals("v1", push.get("tag"));
            assertEquals("ghcr.io", push.get("server"));
            assertEquals("u", push.get("username"));
            assertEquals("p", push.get("password"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void cloneGenerationReadsTokenViaToolboxProxy() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenMethod = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenMethod.set(exchange.getRequestMethod());
            seenPath.set(exchange.getRequestURI().getPath());
            writeJson(exchange, 200, mapOf(
                "generation", "2d0d8c69",
                "resumed_at", 1700000000000000000L
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            ai.aerol.microvm.model.CloneGeneration gen = client.cloneGeneration("sb-clone");

            assertEquals("GET", seenMethod.get());
            assertEquals("/v1/sandboxes/sb-clone/toolbox/clone-generation", seenPath.get());
            assertEquals("2d0d8c69", gen.generation);
            assertEquals(1700000000000000000L, gen.resumedAt);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void buildImageWithPushRejectsMissingCredentialsClientSide() throws Exception {
        // No HTTP server: validation must throw before any wire call. If a
        // request leaks out, the HttpClient will fail with a connect error
        // and the test will surface that instead of the expected message.
        HttpServer server = startServer(exchange -> {
            throw new AssertionError("must not call daemon: " + exchange.getRequestURI());
        });

        try {
            MicroVMClient client = clientFor(server);

            MicroVMException missingRegistry = assertThrows(MicroVMException.class, () -> client.buildImage(
                Image.base("alpine"),
                new ai.aerol.microvm.model.BuildImageOptions().setPush(
                    new ai.aerol.microvm.model.BuildImagePushOptions()
                        .setUsername("u").setPassword("p")
                )
            ));
            assertTrue(missingRegistry.getMessage().contains("registry"));

            MicroVMException missingUser = assertThrows(MicroVMException.class, () -> client.buildImage(
                Image.base("alpine"),
                new ai.aerol.microvm.model.BuildImageOptions().setPush(
                    new ai.aerol.microvm.model.BuildImagePushOptions()
                        .setRegistry("ghcr.io/x/y").setPassword("p")
                )
            ));
            assertTrue(missingUser.getMessage().contains("username"));

            MicroVMException missingPass = assertThrows(MicroVMException.class, () -> client.buildImage(
                Image.base("alpine"),
                new ai.aerol.microvm.model.BuildImageOptions().setPush(
                    new ai.aerol.microvm.model.BuildImagePushOptions()
                        .setRegistry("ghcr.io/x/y").setUsername("u")
                )
            ));
            assertTrue(missingPass.getMessage().contains("password"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void newClientUsesEnvironmentConfig() throws Exception {
        AtomicReference<String> authorization = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            writeResponse(exchange, 200, "application/json", "[]".getBytes(StandardCharsets.UTF_8));
        });

        try {
            String apiUrl = serverUrl(server);
            Map<String, String> environment = Map.of(
                "SB_PAT_TOKEN", "env-pat",
                "SB_API_URL", apiUrl
            );
            MicroVMClient client = new MicroVMClient(new MicroVMConfig(), HttpClient.newHttpClient(), new FakeWebSocketConnector(), environment::get);

            assertEquals(apiUrl, client.getApiUrl());
            client.list();
            assertEquals("Bearer env-pat", authorization.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void getAndListIncludeEnvQuery() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenQuery = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenPath.set(exchange.getRequestURI().getPath());
            seenQuery.set(exchange.getRequestURI().getRawQuery());
            if (exchange.getRequestURI().getPath().endsWith("/sandboxes")) {
                writeResponse(exchange, 200, "application/json", "[]".getBytes(StandardCharsets.UTF_8));
                return;
            }
            writeJson(exchange, 200, mapOf("id", "sb-1"));
        });
        try {
            MicroVMClient client = clientFor(server);
            client.get("sb-1", true);
            assertEquals("/v1/sandboxes/sb-1", seenPath.get());
            assertEquals("include_env=true", seenQuery.get());

            Map<String, String> tags = new HashMap<>();
            tags.put("team", "a");
            client.list(tags, true);
            assertEquals("/v1/sandboxes", seenPath.get());
            assertTrue(seenQuery.get().contains("include_env=true"));
            assertTrue(seenQuery.get().contains("tag.team=a"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createMapsRequestAndResponseShapes() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/sandboxes", exchange.getRequestURI().getPath());
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-create",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "https://sb-create.example.com",
                "container_id", "container-sb-create",
                "container_ip", "10.0.0.10",
                "cpu", 2,
                "memory_mb", 2048,
                "disk_gb", 20,
                "os_user", "root",
                "env", mapOf("KEY", "VALUE"),
                "network_block_all", true,
                "toolbox_enabled", true,
                "ssh_public_key", "ssh-ed25519 AAAA sandbox",
                "ssh_private_key", "PRIVATE",
                "exposed_ports", List.of(),
                "created_at", "2026-05-07T10:00:00Z",
                "updated_at", "2026-05-07T10:00:00Z",
                "last_active_at", "2026-05-07T10:00:00Z",
                "lifecycle", mapOf(
                    "stop_if_idle_for", 3_600_000_000_000L,
                    "destroy_at_age", 86_400_000_000_000L
                ),
                "failover", mapOf("policy", "recreate")
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = client.create(
                new CreateOptions()
                    .setImage("ubuntu:22.04")
                    .setMemoryMb(2048)
                    .setNetworkBlockAll(true)
                    .setNetworkAllowOut(List.of("1.1.1.0/24", "8.8.8.8/32"))
                    .setAllowPublicTraffic(false)
                    .setMaskRequestHost("localhost")
                    .setMounts(List.of(
                        new MountSpec()
                            .setType("s3")
                            .setTarget("/workspace")
                            .setSource("s3://bucket/prefix")
                    ))
                    .setPlatformVolumes(List.of(
                        new PlatformVolumeMount().setName("data").setPath("/workspace"),
                        new PlatformVolumeMount().setName("cache").setPath("/cache").setReadOnly(true),
                        new PlatformVolumeMount().setName("scratch").setPath("/scratch").setDeleteWithSandbox(true)
                    ))
                    .setLifecycle(new Lifecycle()
                        .setStopIfIdleFor(3_600_000_000_000L)
                        .setDestroyAtAge(86_400_000_000_000L))
                    .setFailover(new Failover().setPolicy("recreate"))
            );

            assertEquals("sb-create", sandbox.id);
            assertEquals("PRIVATE", sandbox.sshPrivateKey);
            assertEquals("ssh-ed25519 AAAA sandbox", sandbox.sshPublicKey);
            assertEquals(2048, sandbox.memoryMb);
            assertEquals(3_600_000_000_000L, sandbox.lifecycle.stopIfIdleFor);
            assertEquals(86_400_000_000_000L, sandbox.lifecycle.destroyAtAge);
            assertNotNull(sandbox.failover);
            assertEquals("recreate", sandbox.failover.policy);

            Map<String, Object> payload = requestBody.get();
            assertEquals("ubuntu:22.04", payload.get("image"));
            assertEquals(2048, ((Number) payload.get("memory_mb")).intValue());
            assertEquals(Boolean.TRUE, payload.get("network_block_all"));
            assertEquals(List.of("1.1.1.0/24", "8.8.8.8/32"), payload.get("network_allow_out"));
            assertEquals(Boolean.FALSE, payload.get("allow_public_traffic"));
            assertEquals("localhost", payload.get("mask_request_host"));
            Map<String, Object> lifecycle = castMap(payload.get("lifecycle"));
            assertEquals(3_600_000_000_000L, ((Number) lifecycle.get("stop_if_idle_for")).longValue());
            assertEquals(86_400_000_000_000L, ((Number) lifecycle.get("destroy_at_age")).longValue());
            Map<String, Object> failover = castMap(payload.get("failover"));
            assertEquals("recreate", failover.get("policy"));
            List<?> platformVolumes = (List<?>) payload.get("platform_volumes");
            assertEquals(3, platformVolumes.size());
            Map<String, Object> firstVolume = castMap(platformVolumes.get(0));
            assertEquals("data", firstVolume.get("name"));
            assertEquals("/workspace", firstVolume.get("path"));
            assertNull(firstVolume.get("read_only"));
            assertFalse(firstVolume.containsKey("delete_with_sandbox"));
            Map<String, Object> secondVolume = castMap(platformVolumes.get(1));
            assertEquals(Boolean.TRUE, secondVolume.get("read_only"));
            Map<String, Object> thirdVolume = castMap(platformVolumes.get(2));
            assertEquals(Boolean.TRUE, thirdVolume.get("delete_with_sandbox"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createOmitsAllowPublicTrafficWhenUnset() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-private-default",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "",
                "cpu", 1,
                "memory_mb", 1024,
                "disk_gb", 10,
                "os_user", "root",
                "network_block_all", false,
                "toolbox_enabled", true,
                "exposed_ports", List.of(),
                "created_at", "2026-05-24T10:00:00Z",
                "updated_at", "2026-05-24T10:00:00Z",
                "last_active_at", "2026-05-24T10:00:00Z"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            client.create(new CreateOptions().setImage("ubuntu:22.04"));
            assertNull(requestBody.get().get("allow_public_traffic"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createSendsPlacementRule() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-placed",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "",
                "cpu", 1,
                "memory_mb", 1024,
                "disk_gb", 10,
                "os_user", "root",
                "network_block_all", false,
                "toolbox_enabled", true,
                "exposed_ports", List.of(),
                "created_at", "2026-11-06T10:00:00Z",
                "updated_at", "2026-11-06T10:00:00Z",
                "last_active_at", "2026-11-06T10:00:00Z"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            client.create(new CreateOptions()
                .setImage("ubuntu:22.04")
                .setPlacement(new PlacementRule().setZone("eu-west-1a").setLabels(Map.of("tier", "pci"))));
            Map<String, Object> placement = castMap(requestBody.get().get("placement"));
            assertEquals("eu-west-1a", placement.get("zone"));
            assertEquals(Map.of("tier", "pci"), placement.get("labels"));

            // A zone alone sends no labels key, and no rule sends no placement.
            client.create(new CreateOptions().setImage("ubuntu:22.04").setPlacement(new PlacementRule().setZone("eu-west-1a")));
            assertEquals(Map.of("zone", "eu-west-1a"), requestBody.get().get("placement"));
            client.create(new CreateOptions().setImage("ubuntu:22.04"));
            assertNull(requestBody.get().get("placement"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createRoundTripsServerlessLifecycleFlag() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-serverless",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "https://sb-serverless.example.com",
                "cpu", 1,
                "memory_mb", 1024,
                "disk_gb", 10,
                "os_user", "root",
                "network_block_all", false,
                "toolbox_enabled", true,
                "exposed_ports", List.of(),
                "created_at", "2026-05-24T10:00:00Z",
                "updated_at", "2026-05-24T10:00:00Z",
                "last_active_at", "2026-05-24T10:00:00Z",
                "lifecycle", mapOf(
                    "stop_if_idle_for", 300_000_000_000L,
                    "serverless", true
                )
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = client.create(
                new CreateOptions()
                    .setImage("ubuntu:22.04")
                    .setLifecycle(new Lifecycle()
                        .setStopIfIdleFor(300_000_000_000L)
                        .setServerless(Boolean.TRUE))
            );

            Map<String, Object> payload = requestBody.get();
            Map<String, Object> lifecycle = castMap(payload.get("lifecycle"));
            assertEquals(Boolean.TRUE, lifecycle.get("serverless"));
            assertEquals(300_000_000_000L, ((Number) lifecycle.get("stop_if_idle_for")).longValue());
            assertEquals(Boolean.TRUE, sandbox.lifecycle.serverless);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createRoundTripsRestartOnFailure() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-restart",
                "image", "ubuntu:22.04",
                "status", "started",
                "lifecycle", mapOf("restart_on_failure", true)
            ));
        });

        try {
            Sandbox sandbox = clientFor(server).create(
                new CreateOptions()
                    .setImage("ubuntu:22.04")
                    .setLifecycle(new Lifecycle().setRestartOnFailure(Boolean.TRUE))
            );
            Map<String, Object> lifecycle = castMap(requestBody.get().get("lifecycle"));
            assertEquals(Map.of("restart_on_failure", Boolean.TRUE), lifecycle);
            assertEquals(Boolean.TRUE, sandbox.lifecycle.restartOnFailure);
            assertEquals(Boolean.TRUE, sandbox.lifecycle.copy().restartOnFailure, "copy keeps the flag");

            Lifecycle exit = new Lifecycle().setDestroyAfterExitFor(60_000_000_000L);
            Map<String, Object> wire = castMap(JsonSupport.read(JsonSupport.writeBytes(exit), Map.class));
            assertEquals(60_000_000_000L, ((Number) wire.get("destroy_after_exit_for")).longValue());
            assertEquals(Long.valueOf(60_000_000_000L), exit.copy().destroyAfterExitFor);

            Lifecycle at = new Lifecycle().setDestroyAt(java.time.Instant.parse("2026-11-06T18:00:00Z"));
            Map<String, Object> atWire = castMap(JsonSupport.read(JsonSupport.writeBytes(at), Map.class));
            assertEquals("2026-11-06T18:00:00Z", atWire.get("destroy_at"));
            assertEquals(at.destroyAt, at.copy().destroyAt);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createSnapshotMapsRequestAndResponseShapes() throws Exception {
        List<Map<String, Object>> requestBodies = new ArrayList<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/sandboxes/sb-1/snapshot", exchange.getRequestURI().getPath());
            Map<String, Object> request = castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class));
            requestBodies.add(request);
            String name = String.valueOf(request.get("name"));
            writeJson(exchange, 200, mapOf(
                "name", name,
                "image", name,
                "image_id", "sha256:snap-1",
                "source_sandbox_id", "sb-1",
                "created_at", "2026-05-14T10:00:00Z"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            SandboxSnapshot snapshot = client.createSnapshot("sb-1", "snapshots/demo:v1");
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";
            SandboxSnapshot sandboxSnapshot = sandbox.createSnapshot("snapshots/from-sandbox:v1");

            assertEquals(2, requestBodies.size());
            assertEquals("snapshots/demo:v1", requestBodies.get(0).get("name"));
            assertEquals("snapshots/from-sandbox:v1", requestBodies.get(1).get("name"));
            assertEquals("snapshots/demo:v1", snapshot.name);
            assertEquals("sha256:snap-1", snapshot.imageId);
            assertEquals("sb-1", snapshot.sourceSandboxId);
            assertEquals("snapshots/from-sandbox:v1", sandboxSnapshot.name);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createSnapshotSendsAllowPauseOnlyWhenSet() throws Exception {
        List<Map<String, Object>> requestBodies = new ArrayList<>();
        HttpServer server = startServer(exchange -> {
            Map<String, Object> request = castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class));
            requestBodies.add(request);
            writeJson(exchange, 200, mapOf(
                "name", "snap",
                "image", "aerolvm-snapshot/abc:latest",
                "source_sandbox_id", "sb-1",
                "created_at", "2026-11-04T10:00:00Z"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            client.createSnapshot("sb-1", "snap", new CreateSnapshotOptions().setAllowPause(false));
            client.createSnapshot("sb-1", "snap", new CreateSnapshotOptions().setAllowPause(true));
            client.createSnapshot("sb-1", "snap", new CreateSnapshotOptions());
            client.createSnapshot("sb-1", "snap", null);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";
            sandbox.createSnapshot("snap", new CreateSnapshotOptions().setAllowPause(false));

            assertEquals(5, requestBodies.size());
            assertEquals(Boolean.FALSE, requestBodies.get(0).get("allow_pause"));
            assertEquals(Boolean.TRUE, requestBodies.get(1).get("allow_pause"));
            assertFalse(requestBodies.get(2).containsKey("allow_pause"));
            assertFalse(requestBodies.get(3).containsKey("allow_pause"));
            assertEquals(Boolean.FALSE, requestBodies.get(4).get("allow_pause"));
            assertEquals("snap", requestBodies.get(4).get("name"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void registerSnapshotMapsRequestAndResponseShapes() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/snapshots", exchange.getRequestURI().getPath());
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 201, mapOf(
                "name", "py-base",
                "image", "python:3.12-slim",
                "image_id", "sha256:snap-2",
                "source_sandbox_id", "",
                "created_at", "2026-05-15T10:00:00Z",
                "region_id", "us",
                "cpu", 2.0,
                "gpu", 1.0,
                "memory_mb", 4096,
                "disk_gb", 10
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            SandboxSnapshot snapshot = client.registerSnapshot(
                new RegisterSnapshotOptions()
                    .setName("py-base")
                    .setImage("python:3.12-slim")
                    .setRegionId("us")
                    .setCpu(2.0)
                    .setGpu(1.0)
                    .setMemoryMb(4096)
                    .setDiskGb(10)
            );

            Map<String, Object> payload = requestBody.get();
            assertEquals("py-base", payload.get("name"));
            assertEquals("python:3.12-slim", payload.get("image"));
            assertEquals("us", payload.get("region_id"));
            assertEquals(2.0, ((Number) payload.get("cpu")).doubleValue());
            assertEquals(1.0, ((Number) payload.get("gpu")).doubleValue());
            assertEquals(4096, ((Number) payload.get("memory_mb")).intValue());
            assertEquals(10, ((Number) payload.get("disk_gb")).intValue());
            assertEquals("sha256:snap-2", snapshot.imageId);
            assertEquals("us", snapshot.regionId);
            assertEquals(2.0, snapshot.cpu);
            assertEquals(1.0, snapshot.gpu);
            assertEquals(4096, snapshot.memoryMb);
            assertEquals(10, snapshot.diskGb);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void registerSnapshotFromImageSendsDockerfilePath() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/snapshots", exchange.getRequestURI().getPath());
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 201, mapOf(
                "name", "built",
                "image", "snapshots/built:resolved",
                "image_id", "sha256:snap-3",
                "source_sandbox_id", "",
                "created_at", "2026-05-15T10:00:00Z",
                "entrypoint", List.of("/bin/sh", "-c", "echo hi")
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            SandboxSnapshot snapshot = client.registerSnapshotFromImage(
                "built",
                Image.base("debian:bookworm-slim").runCommands("apt-get update"),
                new RegisterSnapshotOptions().setEntrypoint(List.of("/bin/sh", "-c", "echo hi"))
            );

            Map<String, Object> payload = requestBody.get();
            assertEquals("built", payload.get("name"));
            assertTrue(payload.containsKey("dockerfile_content"));
            assertTrue(String.valueOf(payload.get("dockerfile_content")).contains("FROM debian:bookworm-slim"));
            assertTrue(String.valueOf(payload.get("dockerfile_content")).contains("RUN apt-get update"));
            assertEquals(false, payload.containsKey("image"));
            assertEquals(List.of("/bin/sh", "-c", "echo hi"), payload.get("entrypoint"));
            assertEquals("snapshots/built:resolved", snapshot.image);
            assertEquals(List.of("/bin/sh", "-c", "echo hi"), snapshot.entrypoint);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void registerSnapshotValidatesInputBeforeSending() throws Exception {
        HttpServer server = startServer(exchange -> {
            throw new AssertionError("validation should fail before the request fires; got " + exchange.getRequestMethod() + " " + exchange.getRequestURI());
        });

        try {
            MicroVMClient client = clientFor(server);

            MicroVMException missingName = assertThrows(MicroVMException.class, () -> client.registerSnapshot(
                new RegisterSnapshotOptions().setImage("alpine")
            ));
            assertTrue(missingName.getMessage().contains("name is required"));

            MicroVMException missingPayload = assertThrows(MicroVMException.class, () -> client.registerSnapshot(
                new RegisterSnapshotOptions().setName("x")
            ));
            assertTrue(missingPayload.getMessage().contains("image or dockerfile_content is required"));

            MicroVMException bothSet = assertThrows(MicroVMException.class, () -> client.registerSnapshot(
                new RegisterSnapshotOptions().setName("x").setImage("alpine").setDockerfileContent("FROM busybox")
            ));
            assertTrue(bothSet.getMessage().contains("mutually exclusive"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void snapshotSurfaceMethodsHitV1PathsAndParse() throws Exception {
        List<String> seen = new ArrayList<>();
        AtomicReference<String> listQuery = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            seen.add(method + " " + path);
            if ("DELETE".equals(method) && "/v1/snapshots/py-base".equals(path)) {
                writeResponse(exchange, 204, "application/json", new byte[0]);
                return;
            }
            if ("GET".equals(method) && "/v1/snapshots/py-base".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "name", "py-base",
                    "image", "python:3.12",
                    "image_id", "sha256:snap",
                    "source_sandbox_id", "",
                    "created_at", "2026-05-15T10:00:00Z"
                ));
                return;
            }
            if ("GET".equals(method) && "/v1/snapshots".equals(path)) {
                listQuery.set(exchange.getRequestURI().getRawQuery());
                writeJson(exchange, 200, mapOf(
                    "snapshots", List.of(mapOf(
                        "name", "py-base",
                        "image", "python:3.12",
                        "source_sandbox_id", "",
                        "created_at", "2026-05-15T10:00:00Z"
                    )),
                    "has_more", true,
                    "partial", true
                ));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);

            SandboxSnapshot snapshot = client.getSnapshot("py-base");
            assertEquals("py-base", snapshot.name);
            assertEquals("python:3.12", snapshot.image);
            assertEquals("sha256:snap", snapshot.imageId);

            SnapshotList page = client.listSnapshots(new ListSnapshotsOptions().setLimit(1).setStartingAfter("cursor"));
            assertEquals("limit=1&starting_after=cursor", listQuery.get());
            assertTrue(page.hasMore);
            assertTrue(page.partial);
            assertEquals(1, page.snapshots.size());
            assertEquals("py-base", page.snapshots.get(0).name);

            client.deleteSnapshot("py-base");

            assertTrue(seen.contains("GET /v1/snapshots/py-base"));
            assertTrue(seen.contains("GET /v1/snapshots"));
            assertTrue(seen.contains("DELETE /v1/snapshots/py-base"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void listSnapshotsMapsNullSnapshotsToEmptyList() throws Exception {
        AtomicReference<String> listQuery = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("GET", exchange.getRequestMethod());
            assertEquals("/v1/snapshots", exchange.getRequestURI().getPath());
            listQuery.set(exchange.getRequestURI().getRawQuery());
            writeJson(exchange, 200, mapOf("snapshots", null, "has_more", false));
        });

        try {
            MicroVMClient client = clientFor(server);
            SnapshotList page = client.listSnapshots();
            assertNull(listQuery.get());
            assertTrue(page.snapshots.isEmpty());
            assertFalse(page.hasMore);
            // The response has no `partial` field; absent reads as false.
            assertFalse(page.partial);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void sandboxSessionMethodsAndMountsMapApiShapes() throws Exception {
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("GET".equals(method) && "/v1/sandboxes/sb-1/mounts".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "mounts", List.of(mapOf(
                        "type", "s3",
                        "target", "/workspace",
                        "source", "s3://bucket/prefix",
                        "options", mapOf("region", "us-east-1"),
                        "read_only", true,
                        "has_credentials", true
                    ))
                ));
                return;
            }
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/sessions".equals(path)) {
                Map<String, Object> request = castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class));
                writeJson(exchange, 200, mapOf(
                    "id", "ses-1",
                    "name", request.get("name"),
                    "argv", List.of("sh", "-c", request.get("command")),
                    "workdir", request.get("workdir"),
                    "pty", true,
                    "status", "running",
                    "exit_code", 0,
                    "created_at", "2026-05-07T10:05:00Z",
                    "started_at", "2026-05-07T10:05:01Z",
                    "recording", true,
                    "bytes", 0,
                    "attached", 1
                ));
                return;
            }
            if ("GET".equals(method) && "/v1/sandboxes/sb-1/sessions".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "sessions", List.of(mapOf(
                        "id", "ses-1",
                        "name", "default",
                        "argv", List.of("bash"),
                        "pty", true,
                        "status", "running",
                        "exit_code", 0,
                        "created_at", "2026-05-07T10:05:00Z",
                        "started_at", "2026-05-07T10:05:01Z",
                        "recording", true,
                        "bytes", 12,
                        "attached", 1
                    ))
                ));
                return;
            }
            if ("GET".equals(method) && "/v1/sandboxes/sb-1/sessions/ses-1".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "id", "ses-1",
                    "name", "default",
                    "argv", List.of("bash"),
                    "workdir", "/workspace",
                    "pty", true,
                    "status", "running",
                    "exit_code", 0,
                    "created_at", "2026-05-07T10:05:00Z",
                    "started_at", "2026-05-07T10:05:01Z",
                    "recording", true,
                    "bytes", 99,
                    "attached", 2
                ));
                return;
            }
            if ("POST".equals(method) && path.endsWith("/signal")) {
                writeResponse(exchange, 204, "application/json", new byte[0]);
                return;
            }
            if ("POST".equals(method) && path.endsWith("/resize")) {
                writeResponse(exchange, 204, "application/json", new byte[0]);
                return;
            }
            if ("DELETE".equals(method) && path.endsWith("/sessions/ses-1")) {
                writeResponse(exchange, 204, "application/json", new byte[0]);
                return;
            }
            if ("GET".equals(method) && path.endsWith("/log")) {
                writeResponse(exchange, 200, "application/octet-stream", "session log".getBytes(StandardCharsets.UTF_8));
                return;
            }
            if ("GET".equals(method) && path.endsWith("/recording")) {
                writeResponse(exchange, 200, "application/octet-stream", "{\"version\":2}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";

            List<MountSpecRedacted> mounts = client.mounts("sb-1");
            Session created = sandbox.createSession(
                new CreateSessionOptions()
                    .setName("default")
                    .setCommand("bash")
                    .setWorkDir("/workspace")
                    .setPty(true)
                    .setCols(120)
                    .setRows(40)
            );
            List<Session> sessions = sandbox.listSessions();
            Session session = sandbox.getSession("ses-1");
            sandbox.signalSession("ses-1", "INT");
            sandbox.resizeSession("ses-1", 120, 40);
            sandbox.deleteSession("ses-1");
            byte[] log = sandbox.sessionLog("ses-1");
            byte[] recording = sandbox.sessionRecording("ses-1");

            assertEquals(1, mounts.size());
            assertEquals("s3", mounts.get(0).type);
            assertTrue(mounts.get(0).hasCredentials);
            assertEquals("ses-1", created.id);
            assertEquals("/workspace", created.workDir);
            assertEquals(1, sessions.size());
            assertEquals("ses-1", session.id);
            assertEquals(99, session.bytes);
            assertArrayEquals("session log".getBytes(StandardCharsets.UTF_8), log);
            assertArrayEquals("{\"version\":2}".getBytes(StandardCharsets.UTF_8), recording);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void networkUsageAndLimitsMapApiShapes() throws Exception {
        AtomicReference<Map<String, Object>> patchBody = new AtomicReference<>();
        AtomicReference<String> patchMethod = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("GET".equals(method) && "/v1/sandboxes/sb-1/network/usage".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "sandbox_id", "sb-1",
                    "bytes_in", 1024,
                    "bytes_out", 2048,
                    "bytes_in_limit", 1048576,
                    "bytes_out_limit", 0,
                    "quota_exceeded", false,
                    "last_sampled_at", "2026-05-15T10:00:00Z"
                ));
                return;
            }
            if ("PATCH".equals(method) && "/v1/sandboxes/sb-1/network/limits".equals(path)) {
                patchMethod.set(method);
                patchBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "sandbox_id", "sb-1",
                    "bytes_in", 0,
                    "bytes_out", 0,
                    "bytes_in_limit", 4096,
                    "bytes_out_limit", 0,
                    "quota_exceeded", false,
                    "last_sampled_at", "2026-05-15T10:00:00Z"
                ));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);
            NetworkUsage usage = client.getNetworkUsage("sb-1");
            assertEquals("sb-1", usage.sandboxId);
            assertEquals(1024, usage.bytesIn);
            assertEquals(0, usage.bytesOutLimit);

            NetworkUsage updated = client.setNetworkLimits(
                "sb-1",
                new SetNetworkLimitsOptions().setNetworkBytesInLimit(4096L)
            );
            assertEquals(4096, updated.bytesInLimit);
            assertEquals("PATCH", patchMethod.get());
            assertEquals(4096, ((Number) patchBody.get().get("network_bytes_in_limit")).longValue());
            assertEquals(1, patchBody.get().size(), "unset fields should not be serialized");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void checkNetworkPolicyPostsAndMaps() throws Exception {
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            if ("POST".equals(exchange.getRequestMethod()) && "/v1/network/policy/check".equals(exchange.getRequestURI().getPath())) {
                body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("allowed", true, "matched_rule", "*.github.com", "default_verdict", "deny"));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + exchange.getRequestURI());
        });
        try {
            NetworkPolicyCheckResult res = clientFor(server).checkNetworkPolicy(
                new NetworkPolicyCheckOptions().setNetworkAllowOut(List.of("*.github.com")).setDestination("api.github.com"));
            assertTrue(res.allowed);
            assertEquals("*.github.com", res.matchedRule);
            assertEquals("deny", res.defaultVerdict);
            assertEquals(List.of("*.github.com"), body.get().get("network_allow_out"));
            assertEquals("api.github.com", body.get().get("destination"));
            assertTrue(!body.get().containsKey("network_block_all"), "unset fields are not sent");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void getReadsStatusReasonAndExitCode() throws Exception {
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("/v1/sandboxes/sb-crash".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-crash", "image", "alpine", "status", "stopped",
                    "status_reason", "crashed", "exit_code", 3));
                return;
            }
            if ("/v1/sandboxes/sb-done".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-done", "image", "alpine", "status", "started",
                    "status_reason", "program_exited", "exit_code", 0));
                return;
            }
            if ("/v1/sandboxes/sb-conv".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-conv", "image", "alpine", "status", "stopped",
                    "status_reason", "format_conversion"));
                return;
            }
            writeJson(exchange, 200, mapOf("id", "sb-plain", "image", "alpine", "status", "started"));
        });
        try {
            Sandbox crashed = clientFor(server).get("sb-crash");
            assertEquals(StatusReason.CRASHED, crashed.statusReason);
            assertEquals(Integer.valueOf(3), crashed.exitCode);
            Sandbox done = clientFor(server).get("sb-done");
            assertEquals(StatusReason.PROGRAM_EXITED, done.statusReason);
            assertEquals(Integer.valueOf(0), done.exitCode, "exit code 0 is a real exit");
            Sandbox plain = clientFor(server).get("sb-plain");
            assertNull(plain.statusReason);
            assertNull(plain.exitCode);
            assertEquals(Integer.valueOf(3), crashed.toData().exitCode, "copy keeps the exit code");
            // A drain stopped it to boot it again in another snapshot format.
            Sandbox converting = clientFor(server).get("sb-conv");
            assertEquals(StatusReason.FORMAT_CONVERSION, converting.statusReason);
            assertNull(converting.exitCode);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void getReadsBackendAndWarm() throws Exception {
        HttpServer server = startServer(exchange -> {
            if ("/v1/sandboxes/sb-vm".equals(exchange.getRequestURI().getPath())) {
                writeJson(exchange, 200, mapOf("id", "sb-vm", "image", "alpine", "status", "started",
                    "runtime", "firecracker", "backend", "kvm", "warm", "snapshot"));
                return;
            }
            writeJson(exchange, 200, mapOf("id", "sb-old", "image", "alpine", "status", "started", "runtime", "docker"));
        });
        try {
            Sandbox vm = clientFor(server).get("sb-vm");
            assertEquals("kvm", vm.backend);
            assertEquals("snapshot", vm.warm);
            assertEquals("kvm", vm.toData().backend, "copy keeps the backend");
            assertEquals("snapshot", vm.toData().warm, "copy keeps warm");
            Sandbox old = clientFor(server).get("sb-old");
            assertNull(old.backend, "absent backend stays null");
            assertNull(old.warm, "absent warm stays null");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void setNetworkPolicyPutsWholePolicyAndUpdatesSandbox() throws Exception {
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("GET".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started", "network_block_all", true));
                return;
            }
            if ("PUT".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1/network/policy".equals(path)) {
                body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "network_block_all", false,
                    "network_allow_out", List.of("pypi.org"),
                    "network_deny_out", List.of(),
                    "egress_status", "active"));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + path);
        });
        try {
            Sandbox sandbox = clientFor(server).get("sb-1");
            NetworkPolicy policy = sandbox.setNetworkPolicy(new NetworkPolicyOptions().setNetworkAllowOut(List.of("pypi.org")));
            assertEquals(false, body.get().get("network_block_all"));
            assertEquals(List.of("pypi.org"), body.get().get("network_allow_out"));
            assertEquals(List.of(), body.get().get("network_deny_out"));
            assertEquals(List.of(), body.get().get("egress_profiles"));
            assertEquals(List.of("pypi.org"), policy.networkAllowOut);
            assertEquals("active", policy.egressStatus);
            assertTrue(!sandbox.networkBlockAll);
            assertEquals("active", sandbox.egressStatus);

            clientFor(server).setNetworkPolicy("sb-1", null);
            assertEquals(List.of(), body.get().get("network_allow_out"), "null options mean open egress");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void egressRulesOnCreateAndPolicy() throws Exception {
        AtomicReference<Map<String, Object>> createBody = new AtomicReference<>();
        AtomicReference<Map<String, Object>> policyBody = new AtomicReference<>();
        Map<String, Object> wireRule = mapOf("host", "api.github.com", "ports", List.of(443), "methods", List.of("GET"), "paths", List.of("/repos/acme/**"), "inspect", true);
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("POST".equals(exchange.getRequestMethod()) && "/v1/sandboxes".equals(path)) {
                createBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started", "network_egress_rules", List.of(wireRule)));
                return;
            }
            if ("PUT".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1/network/policy".equals(path)) {
                policyBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "network_block_all", false,
                    "network_allow_out", List.of("api.github.com"),
                    "network_deny_out", List.of(),
                    "network_egress_rules", List.of(wireRule)));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + path);
        });
        try {
            EgressRule rule = new EgressRule()
                .setHost("api.github.com")
                .setInspect(true)
                .setMethods(List.of("GET"))
                .setPaths(List.of("/repos/acme/**"));
            Map<String, Object> sentRule = mapOf("host", "api.github.com", "methods", List.of("GET"), "paths", List.of("/repos/acme/**"), "inspect", true);
            Sandbox sandbox = clientFor(server).create(new CreateOptions()
                .setImage("alpine")
                .setNetworkAllowOut(List.of("api.github.com"))
                .setNetworkEgressRules(List.of(rule)));
            assertEquals(List.of(sentRule), createBody.get().get("network_egress_rules"));
            assertEquals(List.of(443), sandbox.networkEgressRules.get(0).ports);
            assertTrue(sandbox.networkEgressRules.get(0).inspect);

            NetworkPolicy policy = sandbox.setNetworkPolicy(new NetworkPolicyOptions()
                .setNetworkAllowOut(List.of("api.github.com"))
                .setNetworkEgressRules(List.of(new EgressRule().setHost("api.github.com"))));
            assertEquals(List.of(mapOf("host", "api.github.com")), policyBody.get().get("network_egress_rules"));
            assertEquals("/repos/acme/**", policy.networkEgressRules.get(0).paths.get(0));
            assertEquals(policy.networkEgressRules, sandbox.networkEgressRules);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void egressRuleInjectGoesOutAsSecretRef() throws Exception {
        AtomicReference<Map<String, Object>> createBody = new AtomicReference<>();
        AtomicReference<Map<String, Object>> policyBody = new AtomicReference<>();
        Map<String, Object> wireInject = mapOf("header", "Authorization", "secret_ref", "env:GITHUB_TOKEN");
        Map<String, Object> wireRule = mapOf("host", "api.github.com", "paths", List.of("/repos/**"), "inspect", true, "inject", wireInject);
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("POST".equals(exchange.getRequestMethod()) && "/v1/sandboxes".equals(path)) {
                createBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started", "network_egress_rules", List.of(wireRule)));
                return;
            }
            if ("PUT".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1/network/policy".equals(path)) {
                policyBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "network_block_all", false,
                    "network_allow_out", List.of("api.github.com"),
                    "network_deny_out", List.of(),
                    "network_egress_rules", List.of(wireRule)));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + path);
        });
        try {
            EgressRule rule = new EgressRule()
                .setHost("api.github.com")
                .setInspect(true)
                .setPaths(List.of("/repos/**"))
                .setInject(new EgressInject().setHeader("Authorization").setSecretRef("env:GITHUB_TOKEN"));
            Sandbox sandbox = clientFor(server).create(new CreateOptions()
                .setImage("alpine")
                .setEnv(Map.of("GITHUB_TOKEN", "Bearer ghp_x"))
                .setNetworkAllowOut(List.of("api.github.com"))
                .setNetworkEgressRules(List.of(rule)));
            assertEquals(List.of(wireRule), createBody.get().get("network_egress_rules"));
            assertEquals("Authorization", sandbox.networkEgressRules.get(0).inject.header);
            assertEquals("env:GITHUB_TOKEN", sandbox.networkEgressRules.get(0).inject.secretRef);

            // A rule without inject sends no inject key.
            NetworkPolicy policy = sandbox.setNetworkPolicy(new NetworkPolicyOptions()
                .setNetworkAllowOut(List.of("api.github.com"))
                .setNetworkEgressRules(List.of(rule, new EgressRule().setHost("api.github.com"))));
            assertEquals(List.of(wireRule, mapOf("host", "api.github.com")), policyBody.get().get("network_egress_rules"));
            assertEquals("env:GITHUB_TOKEN", policy.networkEgressRules.get(0).inject.secretRef);
            assertEquals("env:GITHUB_TOKEN", sandbox.networkEgressRules.get(0).inject.secretRef);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void egressRuleBinariesGoOutAndComeBack() throws Exception {
        AtomicReference<Map<String, Object>> createBody = new AtomicReference<>();
        AtomicReference<Map<String, Object>> policyBody = new AtomicReference<>();
        Map<String, Object> wireGit = mapOf("host", "github.com", "ports", List.of(22), "binaries", List.of("/usr/bin/git"));
        Map<String, Object> wirePip = mapOf("host", "pypi.org", "ports", List.of(443), "binaries", List.of("/usr/local/bin/pip"));
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("POST".equals(exchange.getRequestMethod()) && "/v1/sandboxes".equals(path)) {
                createBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started", "network_egress_rules", List.of(wireGit, wirePip)));
                return;
            }
            if ("PUT".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1/network/policy".equals(path)) {
                policyBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf(
                    "network_block_all", false,
                    "network_allow_out", List.of("github.com:22", "pypi.org"),
                    "network_deny_out", List.of(),
                    "network_egress_rules", List.of(wireGit, wirePip)));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + path);
        });
        try {
            EgressRule git = new EgressRule()
                .setHost("github.com")
                .setPorts(List.of(22))
                .setBinaries(List.of("/usr/bin/git"));
            EgressRule pip = new EgressRule()
                .setHost("pypi.org")
                .setPorts(List.of(443))
                .setBinaries(List.of("/usr/local/bin/pip"));
            Sandbox sandbox = clientFor(server).create(new CreateOptions()
                .setImage("alpine")
                .setNetworkAllowOut(List.of("github.com:22", "pypi.org"))
                .setNetworkEgressRules(List.of(git, pip)));
            assertEquals(List.of(wireGit, wirePip), createBody.get().get("network_egress_rules"));
            assertEquals(List.of("/usr/bin/git"), sandbox.networkEgressRules.get(0).binaries);
            assertEquals(List.of(22), sandbox.networkEgressRules.get(0).ports);

            // A rule without binaries sends no binaries key.
            NetworkPolicy policy = sandbox.setNetworkPolicy(new NetworkPolicyOptions()
                .setNetworkAllowOut(List.of("github.com:22", "pypi.org"))
                .setNetworkEgressRules(List.of(git, new EgressRule().setHost("pypi.org").setBinaries(null))));
            assertEquals(List.of(wireGit, mapOf("host", "pypi.org")), policyBody.get().get("network_egress_rules"));
            assertEquals(List.of("/usr/local/bin/pip"), policy.networkEgressRules.get(1).binaries);
            assertEquals(List.of("/usr/local/bin/pip"), sandbox.networkEgressRules.get(1).binaries);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void networkLearnedMapsNulls() throws Exception {
        HttpServer server = startServer(exchange -> {
            if ("/v1/sandboxes/sb-1/network/learned".equals(exchange.getRequestURI().getPath())) {
                writeJson(exchange, 200, mapOf(
                    "mode", "learn",
                    "truncated", true,
                    "entries", List.of(mapOf("host", "pypi.org", "ports", null, "hits", 2)),
                    "cidrs", null,
                    "suggested_allow_out", null,
                    "suggested_profile", mapOf("allow_out", List.of("x.example"), "description", "d")));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestURI());
        });
        try {
            NetworkLearned learned = clientFor(server).getNetworkLearned("sb-1");
            assertEquals("learn", learned.mode);
            assertTrue(learned.truncated);
            assertEquals("pypi.org", learned.entries.get(0).host);
            assertTrue(learned.entries.get(0).ports.isEmpty());
            assertTrue(learned.cidrs.isEmpty());
            assertTrue(learned.suggestedAllowOut.isEmpty());
            assertEquals(List.of("x.example"), learned.suggestedProfile.allowOut);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void egressProfileCrudMapsWireShape() throws Exception {
        AtomicReference<String> lastQuery = new AtomicReference<>();
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("DELETE".equals(method) && "/v1/egress-profiles/python".equals(path)) {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("GET".equals(method) && "/v1/egress-profiles".equals(path)) {
                lastQuery.set(exchange.getRequestURI().getRawQuery());
                writeJson(exchange, 200, mapOf("profiles", null, "next_cursor", "z"));
                return;
            }
            if ("/v1/egress-profiles/python".equals(path)) {
                if ("PUT".equals(method)) {
                    body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                }
                writeJson(exchange, 200, mapOf("name", "python", "allow_out", List.of("pypi.org"), "description", "pip", "generation", 2));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });
        try {
            MicroVMClient client = clientFor(server);
            EgressProfile profile = client.putEgressProfile("python", new EgressProfileOptions().setAllowOut(List.of("pypi.org")).setDescription("pip"));
            assertEquals(2, profile.generation);
            assertEquals(List.of("pypi.org"), body.get().get("allow_out"));
            assertEquals("pip", body.get().get("description"));
            assertEquals("pip", client.getEgressProfile("python").description);
            EgressProfileList page = client.listEgressProfiles(new ListEgressProfilesOptions().setCursor("a").setLimit(5));
            assertEquals("cursor=a&limit=5", lastQuery.get());
            assertTrue(page.profiles.isEmpty());
            assertEquals("z", page.nextCursor);
            assertTrue(client.listEgressProfiles().profiles.isEmpty());
            client.deleteEgressProfile("python");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void warmPoolCrudKeepsImageSlashesAndMapsStatus() throws Exception {
        List<String> seen = new java.util.ArrayList<>();
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        Map<String, Object> status = mapOf("ready", 3, "target", 4, "outdated", 1, "servers", List.of(
            mapOf("node_id", "n1", "ready", 2, "target", 2, "outdated", 1),
            mapOf("node_id", "n2", "ready", 1, "target", 2, "stale", true)));
        HttpServer server = startServer(exchange -> {
            String rawPath = exchange.getRequestURI().getRawPath();
            String method = exchange.getRequestMethod();
            seen.add(method + " " + rawPath);
            if ("DELETE".equals(method)) {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("GET".equals(method) && "/v1/warm-pools".equals(rawPath)) {
                writeJson(exchange, 200, mapOf("pools", seen.size() < 4 ? List.of(mapOf("image", "python:3.12", "depth", 2, "status", status)) : null));
                return;
            }
            if ("PUT".equals(method) && rawPath.endsWith("/demand%3A1")) {
                body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("image", "demand:1", "depth", 0, "min_depth", 1, "max_depth", 4, "generation", 1));
                return;
            }
            if ("PUT".equals(method)) {
                body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("image", "ghcr.io/acme/agent:1", "depth", 2, "generation", 1, "created_at", "c", "updated_at", "u"));
                return;
            }
            writeJson(exchange, 200, mapOf("image", "ghcr.io/acme/agent:1", "depth", 2, "generation", 1, "status", status));
        });
        try {
            MicroVMClient client = clientFor(server);
            WarmPool put = client.putWarmPool("ghcr.io/acme/agent:1", new WarmPoolOptions().setDepth(2));
            assertEquals(2, put.depth);
            assertEquals(1, put.generation);
            assertEquals("c", put.createdAt);
            assertEquals(null, put.status);
            assertEquals(2, ((Number) body.get().get("depth")).intValue());
            WarmPool got = client.getWarmPool("ghcr.io/acme/agent:1");
            assertEquals(3, got.status.ready);
            assertEquals(4, got.status.target);
            assertEquals("n2", got.status.servers.get(1).nodeId);
            assertEquals(1, got.status.outdated);
            assertEquals(1, got.status.servers.get(0).outdated);
            assertTrue(got.status.servers.get(1).stale);
            assertEquals(1, client.listWarmPools().size());
            assertTrue(client.listWarmPools().isEmpty());
            client.deleteWarmPool("odd name/img:1");
            assertEquals(List.of(
                "PUT /v1/warm-pools/ghcr.io/acme/agent%3A1",
                "GET /v1/warm-pools/ghcr.io/acme/agent%3A1",
                "GET /v1/warm-pools",
                "GET /v1/warm-pools",
                "DELETE /v1/warm-pools/odd%20name/img%3A1"), seen);
            WarmPool demand = client.putWarmPool("demand:1", new WarmPoolOptions().setMinDepth(1).setMaxDepth(4));
            assertEquals(1, ((Number) body.get().get("min_depth")).intValue());
            assertEquals(4, ((Number) body.get().get("max_depth")).intValue());
            assertEquals(1, demand.minDepth);
            assertEquals(4, demand.maxDepth);
            assertEquals(WarmPoolOptions.REPLACE_NOW, demand.onImageChange);
            assertTrue(!body.get().containsKey("on_image_change"));
            client.putWarmPool("demand:1", new WarmPoolOptions().setDepth(1).setOnImageChange(WarmPoolOptions.REPLACE_AS_USED));
            assertEquals("replace_as_used", body.get().get("on_image_change"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void teamQuotaCallsMapWireShape() throws Exception {
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        AtomicReference<String> deleted = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if (!"/v1/teams/risk/quota".equals(path)) {
                throw new AssertionError("unexpected request: " + method + " " + path);
            }
            if ("DELETE".equals(method)) {
                deleted.set(path);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if ("PUT".equals(method)) {
                body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            }
            writeJson(exchange, 200, mapOf("team", "risk", "max_sandboxes", 3, "max_cpu", 4.0, "generation", 1,
                "usage", mapOf("sandboxes", 2, "cpu", 1.5, "memory_mb", 1024)));
        });
        try {
            MicroVMClient client = clientFor(server);
            TeamQuota quota = client.putTeamQuota("risk", new TeamQuotaOptions().setMaxSandboxes(3).setMaxCpu(4.0));
            assertEquals(Map.of("max_sandboxes", 3, "max_cpu", 4.0), body.get());
            assertEquals(3, quota.maxSandboxes);
            assertEquals(2, quota.usage.sandboxes);
            assertEquals(1024, client.getTeamQuota("risk").usage.memoryMb);
            client.deleteTeamQuota("risk");
            assertEquals("/v1/teams/risk/quota", deleted.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void auditSendsFiltersAndMapsPage() throws Exception {
        AtomicReference<String> query = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("GET".equals(exchange.getRequestMethod()) && "/v1/sandboxes/sb-1/audit".equals(path)) {
                query.set(exchange.getRequestURI().getRawQuery());
                if (exchange.getRequestURI().getRawQuery() == null) {
                    writeJson(exchange, 200, mapOf("events", null));
                    return;
                }
                writeJson(exchange, 200, mapOf(
                    "events", List.of(mapOf(
                        "time", "2026-10-06T10:00:00Z",
                        "kind", "egress",
                        "result", "failure",
                        "reason", "host_not_allowed",
                        "destination", "evil.example:443",
                        "event_id", "ae-1"
                    )),
                    "coverage", mapOf("answered", List.of("n1"), "missing", List.of(), "removed", List.of("n0"),
                        "hint", "only in the audit export", "partial", true),
                    "next_cursor", "c2"
                ));
                return;
            }
            throw new AssertionError("unexpected request: " + exchange.getRequestMethod() + " " + path);
        });
        try {
            MicroVMClient client = clientFor(server);
            AuditPage page = client.getAudit("sb-1", new AuditOptions().setKind("egress").setLimit(50).setCursor("c1").setIncarnationId("inc-1").setCaller("system:*"));
            assertEquals("kind=egress&limit=50&cursor=c1&incarnation_id=inc-1&caller=system%3A*", query.get());
            assertEquals("host_not_allowed", page.events.get(0).reason);
            assertEquals("ae-1", page.events.get(0).eventId);
            assertEquals(List.of("n1"), page.coverage.answered);
            assertEquals(List.of("n0"), page.coverage.removed);
            assertEquals("only in the audit export", page.coverage.hint);
            assertTrue(page.coverage.partial);
            assertEquals("c2", page.nextCursor);

            AuditPage empty = client.getAudit("sb-1");
            assertTrue(empty.events.isEmpty());
            assertTrue(!empty.coverage.partial);
            assertTrue(empty.coverage.removed.isEmpty());
            assertEquals(null, empty.coverage.hint);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void execHealthAndUploadMapApiShapes() throws Exception {
        AtomicReference<String> multipartBody = new AtomicReference<>();
        AtomicReference<String> multipartContentType = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/toolbox/process/execute".equals(path)) {
                Map<String, Object> request = castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class));
                assertEquals("echo ok", request.get("command"));
                assertEquals("/workspace", request.get("workdir"));
                assertEquals(2, ((Number) request.get("timeout_seconds")).intValue());
                writeJson(exchange, 200, mapOf(
                    "stdout", "ok",
                    "stderr", "",
                    "exit_code", 0,
                    "duration_ms", 5
                ));
                return;
            }
            if ("GET".equals(method) && "/health".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "status", "ok",
                    "sandboxes", 1,
                    "docker", "ok",
                    "caddy", "ok",
                    "ssh_gateway", "disabled",
                    "version", "dev"
                ));
                return;
            }
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/toolbox/files/upload".equals(path)) {
                multipartContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
                multipartBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                writeResponse(exchange, 201, "application/json", new byte[0]);
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);

            ExecResult result = client.exec(
                "sb-1",
                new ExecRequest()
                    .setCommand("echo ok")
                    .setWorkDir("/workspace")
                    .setTimeoutSeconds(2)
            );
            client.uploadFile("sb-1", "/workspace/file.txt", "hello".getBytes(StandardCharsets.UTF_8));

            assertEquals(0, result.exitCode);
            assertEquals(5, result.durationMs);
            assertEquals("disabled", client.health().sshGateway);
            assertNotNull(multipartContentType.get());
            assertTrue(multipartContentType.get().startsWith("multipart/form-data; boundary="));
            assertTrue(multipartBody.get().contains("name=\"path\""));
            assertTrue(multipartBody.get().contains("/workspace/file.txt"));
            assertTrue(multipartBody.get().contains("hello"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void sandboxExecAcceptsPlainCommandString() throws Exception {
        List<Map<String, Object>> execBodies = new java.util.ArrayList<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("POST".equals(method) && "/v1/sandboxes".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started"));
                return;
            }
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/toolbox/process/execute".equals(path)) {
                execBodies.add(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 200, mapOf("stdout", "hello\n", "stderr", "", "exit_code", 0, "duration_ms", 3));
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            Sandbox sandbox = clientFor(server).create(new CreateOptions().setImage("alpine"));

            ExecResult result = sandbox.exec("echo hello");

            assertEquals("hello\n", result.stdout);
            assertEquals(0, result.exitCode);
            assertEquals(List.of(mapOf("command", "echo hello")), execBodies);
        } finally {
            server.stop(0);
        }
    }

    // Re-sending exec after the server may have received it runs the command
    // again (the Rust SDK ran a 40 s command four times). The server reads the
    // body and drops the connection unanswered, which is how a response
    // timeout or a mid-run reset looks from the client.
    @Test
    void execIsNotResentOnceTheServerMayHaveReceivedIt() throws Exception {
        AtomicInteger execHits = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("GET".equals(method) && "/v1/sandboxes/sb-1".equals(path)) {
                writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started"));
                return;
            }
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/toolbox/process/execute".equals(path)) {
                execHits.incrementAndGet();
                exchange.getRequestBody().readAllBytes();
                // Returning without a response makes the exchange close the
                // connection.
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            ScriptedHttpClient http = new ScriptedHttpClient();
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), http);

            MicroVMException clientError = assertThrows(
                MicroVMException.class,
                () -> client.exec("sb-1", new ExecRequest().setCommand("sleep 40"))
            );
            assertTrue(clientError.getMessage().contains("not retried"), clientError.getMessage());
            assertEquals(1, execHits.get());
            assertEquals(1, http.sends.get());

            Sandbox sandbox = client.get("sb-1");
            assertThrows(MicroVMException.class, () -> sandbox.exec("sleep 40"));
            assertEquals(2, execHits.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void execRetriesConnectionRefused() throws Exception {
        ScriptedHttpClient http = new ScriptedHttpClient();
        MicroVMClient client = clientFor("http://127.0.0.1:" + closedPort(), fastRetry(), http);

        MicroVMException error = assertThrows(
            MicroVMException.class,
            () -> client.exec("sb-1", new ExecRequest().setCommand("true"))
        );

        assertEquals(4, http.sends.get());
        assertTrue(error.getCause() instanceof ConnectException, String.valueOf(error.getCause()));
    }

    @Test
    void execRetriesConnectTimeoutThenRunsOnce() throws Exception {
        AtomicInteger execHits = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            execHits.incrementAndGet();
            writeJson(exchange, 200, mapOf("stdout", "ok\n", "stderr", "", "exit_code", 0, "duration_ms", 1));
        });

        try {
            ScriptedHttpClient http = new ScriptedHttpClient(new HttpConnectTimeoutException("HTTP connect timed out"));
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), http);

            ExecResult result = client.exec("sb-1", new ExecRequest().setCommand("echo ok"));

            assertEquals("ok\n", result.stdout);
            assertEquals(2, http.sends.get());
            assertEquals(1, execHits.get());
        } finally {
            server.stop(0);
        }
    }

    // 429 and 503 mean the daemon refused before running anything. 421, 502
    // and 504 can come from an ingress whose upstream already ran the command.
    @Test
    void execRetriesOnlyStatusesThatProveTheCommandDidNotRun() throws Exception {
        AtomicInteger execHits = new AtomicInteger();
        AtomicInteger firstStatus = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            if (execHits.incrementAndGet() == 1) {
                writeJson(exchange, firstStatus.get(), mapOf("error", "status " + firstStatus.get()));
                return;
            }
            writeJson(exchange, 200, mapOf("stdout", "", "stderr", "", "exit_code", 0, "duration_ms", 1));
        });

        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            Map<Integer, Integer> expectedHits = new LinkedHashMap<>();
            expectedHits.put(429, 2);
            expectedHits.put(503, 2);
            expectedHits.put(421, 1);
            expectedHits.put(502, 1);
            expectedHits.put(504, 1);

            for (Map.Entry<Integer, Integer> entry : expectedHits.entrySet()) {
                execHits.set(0);
                firstStatus.set(entry.getKey());
                if (entry.getValue() == 1) {
                    MicroVMException error = assertThrows(
                        MicroVMException.class,
                        () -> client.exec("sb-1", new ExecRequest().setCommand("true"))
                    );
                    assertEquals("status " + entry.getKey(), error.getMessage());
                } else {
                    assertEquals(0, client.exec("sb-1", new ExecRequest().setCommand("true")).exitCode);
                }
                assertEquals(entry.getValue().intValue(), execHits.get(), "status " + entry.getKey());
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void unsentOnlyRetryModeRetriesOnlyConnectPhaseFailures() {
        Map<IOException, Boolean> cases = new LinkedHashMap<>();
        cases.put(new ConnectException("Connection refused"), true);
        cases.put(new HttpConnectTimeoutException("HTTP connect timed out"), true);
        cases.put(new UnknownHostException("sandbox.invalid"), true);
        cases.put(new NoRouteToHostException("No route to host"), true);
        cases.put(new HttpTimeoutException("request timed out"), false);
        cases.put(new SocketException("Connection reset"), false);
        cases.put(new SocketException("Broken pipe"), false);
        cases.put(new EOFException("EOF reached while reading"), false);
        cases.put(new IOException("HTTP/1.1 header parser received no bytes"), false);

        for (Map.Entry<IOException, Boolean> entry : cases.entrySet()) {
            assertEquals(entry.getValue(), MicroVMClient.RetryMode.UNSENT_ONLY.retriesTransportFailure(entry.getKey()), entry.getKey().toString());
            assertTrue(MicroVMClient.RetryMode.IDEMPOTENT.retriesTransportFailure(entry.getKey()), entry.getKey().toString());
        }
    }

    // Scripted rather than a dropped socket: java.net.http re-sends a GET once
    // by itself after an unanswered close, which would hide the SDK's retry.
    @Test
    void getStillRetriesAmbiguousTransportFailures() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            hits.incrementAndGet();
            writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started"));
        });

        try {
            ScriptedHttpClient http = new ScriptedHttpClient(
                new SocketException("Connection reset"),
                new HttpTimeoutException("request timed out")
            );
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), http);

            Sandbox sandbox = client.get("sb-1");

            assertEquals("sb-1", sandbox.id);
            assertEquals(3, http.sends.get());
            assertEquals(1, hits.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createSendsGpusAndTemplateIdInWireShape() throws Exception {
        List<Map<String, Object>> bodies = new ArrayList<>();
        HttpServer server = startServer(exchange -> {
            bodies.add(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf("id", "sb-1", "image", "alpine", "status", "started"));
        });

        try {
            MicroVMClient client = clientFor(server);
            client.create(new CreateOptions()
                .setImage("python:3.12")
                .setRuntime("firecracker")
                .setTemplateId("tpl-1")
                .setGpus(new GpuOptions().setVendor("nvidia").setCount(2).setDeviceIds(List.of("0", "1"))));
            client.create(new CreateOptions().setImage("alpine").setGpus(new GpuOptions().setVendor("amd")));
            client.create(new CreateOptions().setImage("alpine"));

            assertEquals("tpl-1", bodies.get(0).get("template_id"));
            assertEquals(mapOf("vendor", "nvidia", "count", 2, "device_ids", List.of("0", "1")), bodies.get(0).get("gpus"));
            assertEquals(mapOf("vendor", "amd"), bodies.get(1).get("gpus"));
            assertFalse(bodies.get(1).containsKey("template_id"));
            assertEquals(mapOf("image", "alpine"), bodies.get(2));
        } finally {
            server.stop(0);
        }
    }

    // createWithImage rebuilds the options around the built tag; every field
    // it forgets to copy is silently dropped from the create.
    @Test
    void createWithImageForwardsEveryCreateField() throws Exception {
        AtomicReference<Map<String, Object>> createBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            if ("/v1/images/build".equals(path)) {
                writeJson(exchange, 200, mapOf("image", "aerolvm-build/abc123:latest"));
                return;
            }
            createBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf("id", "sb-1", "image", "aerolvm-build/abc123:latest", "status", "started"));
        });

        try {
            CreateOptions options = new CreateOptions()
                .setEgressProfiles(List.of("pypi"))
                .setNetworkEgressMode("enforce")
                .setNetworkEgressRules(List.of(new EgressRule().setHost("api.github.com")))
                .setPlatformVolumes(List.of(new PlatformVolumeMount().setName("data").setPath("/workspace")))
                .setRuntime("firecracker")
                .setTemplateId("tpl-1")
                .setGpus(new GpuOptions().setVendor("nvidia"));
            options.name = "web";
            options.tags = Map.of("team", "a");
            clientFor(server).createWithImage(Image.base("alpine"), options);

            Map<String, Object> body = createBody.get();
            assertEquals("aerolvm-build/abc123:latest", body.get("image"));
            assertEquals("web", body.get("name"));
            assertEquals(mapOf("team", "a"), body.get("tags"));
            assertEquals(List.of("pypi"), body.get("egress_profiles"));
            assertEquals("enforce", body.get("network_egress_mode"));
            assertEquals(List.of(mapOf("host", "api.github.com")), body.get("network_egress_rules"));
            assertEquals(List.of(mapOf("name", "data", "path", "/workspace")), body.get("platform_volumes"));
            assertEquals("tpl-1", body.get("template_id"));
            assertEquals(mapOf("vendor", "nvidia"), body.get("gpus"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void execStreamUsesWebSocketProtocolAndCallbacks() {
        FakeWebSocketConnector connector = new FakeWebSocketConnector();
        MicroVMClient client = new MicroVMClient(
            new MicroVMConfig().setApiUrl("https://api.example.com").setPatToken("pat-token"),
            HttpClient.newHttpClient(),
            connector,
            name -> null
        );

        List<byte[]> stdout = new ArrayList<>();
        List<byte[]> stderr = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        ExecStreamHandle handle = client.execStream(
            "sb-stream",
            new ExecStreamOptions()
                .setCommand("bash")
                .setTty(true)
                .setCols(120)
                .setRows(40)
                .setOnStdout(stdout::add)
                .setOnStderr(stderr::add)
                .setOnError(errors::add)
        );

        assertEquals(URI.create("wss://api.example.com/v1/sandboxes/sb-stream/toolbox/process/exec/stream"), connector.uri);
        assertEquals("Bearer pat-token", connector.authorizationHeader);
        assertEquals(1, connector.socket.sentTexts.size());

        handle.write("pwd\n");
        handle.resize(120, 40);
        handle.signal("INT");

        connector.emitBinary(new byte[] {1, 'h', 'i'});
        connector.emitBinary(new byte[] {2, 'o', 'k'});
        connector.emitText("{\"type\":\"exit\",\"code\":0}");

        ExecExitInfo exit = handle.waitForExit();
        assertEquals(0, exit.code);
        assertEquals("hi", new String(stdout.get(0), StandardCharsets.UTF_8));
        assertEquals("ok", new String(stderr.get(0), StandardCharsets.UTF_8));
        assertTrue(errors.isEmpty());
        assertEquals("pwd\n", new String(connector.socket.sentBinary.get(0), StandardCharsets.UTF_8));
        assertTrue(connector.socket.sentTexts.get(1).contains("\"type\":\"resize\""));
        assertTrue(connector.socket.sentTexts.get(2).contains("\"type\":\"signal\""));
    }

    @Test
    void attachSessionUsesInitialResizeAndExitCallback() {
        FakeWebSocketConnector connector = new FakeWebSocketConnector();
        MicroVMClient client = new MicroVMClient(
            new MicroVMConfig().setApiUrl("https://api.example.com").setPatToken("pat-token"),
            HttpClient.newHttpClient(),
            connector,
            name -> null
        );

        List<byte[]> stdout = new ArrayList<>();
        AtomicReference<ExecExitInfo> exitSeen = new AtomicReference<>();

        SessionAttachHandle handle = client.attachSession(
            "sb-1",
            "ses-1",
            new SessionAttachOptions()
                .setCols(120)
                .setRows(40)
                .setOnStdout(stdout::add)
                .setOnExit(exitSeen::set)
        );

        assertEquals(URI.create("wss://api.example.com/v1/sandboxes/sb-1/sessions/ses-1/attach"), connector.uri);
        assertEquals(1, connector.socket.sentTexts.size());
        assertTrue(connector.socket.sentTexts.get(0).contains("\"type\":\"resize\""));

        handle.write("echo attached\n");
        handle.signal("TERM");
        connector.emitBinary(new byte[] {1, 'o', 'k'});
        connector.emitText("{\"type\":\"exit\",\"code\":0,\"signal\":\"TERM\"}");

        ExecExitInfo exit = handle.waitForExit();
        assertEquals(0, exit.code);
        assertEquals("TERM", exit.signal);
        assertEquals("ok", new String(stdout.get(0), StandardCharsets.UTF_8));
        assertNotNull(exitSeen.get());
        assertEquals("TERM", exitSeen.get().signal);
    }

    @Test
    void requiresPatTokenWhenConfigAndEnvironmentAreEmpty() {
        MicroVMException error = assertThrows(
            MicroVMException.class,
            () -> new MicroVMClient(new MicroVMConfig(), HttpClient.newHttpClient(), new FakeWebSocketConnector(), name -> null)
        );
        assertTrue(error.getMessage().contains("PAT token is required"));
        assertTrue(error.getMessage().contains("SB_API_TOKEN"));
    }

    // SB_API_TOKEN is an alias of SB_PAT_TOKEN, which wins when both are set;
    // the team header comes from the option, then SB_TEAM, and is absent with
    // neither.
    @Test
    void resolvesTokenAliasAndTeamFromOptionsAndEnvironment() throws Exception {
        AtomicReference<String> authorization = new AtomicReference<>();
        AtomicReference<List<String>> team = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            team.set(exchange.getRequestHeaders().get(MicroVMClient.TEAM_HEADER));
            writeJson(exchange, 200, mapOf("principal", mapOf("kind", "operator", "id", "operator"), "role", "admin"));
        });
        try {
            String apiUrl = serverUrl(server);
            Object[][] cases = {
                // name, option token, option team, env, want auth, want team (null = no header)
                {"SB_PAT_TOKEN only", null, null, Map.of("SB_PAT_TOKEN", "pat"), "Bearer pat", null},
                {"SB_API_TOKEN alias", null, null, Map.of("SB_API_TOKEN", "avm_alias"), "Bearer avm_alias", null},
                {"SB_PAT_TOKEN beats the alias", null, null, Map.of("SB_PAT_TOKEN", "pat", "SB_API_TOKEN", "avm_alias"), "Bearer pat", null},
                {"blank SB_PAT_TOKEN falls through", null, null, Map.of("SB_PAT_TOKEN", " ", "SB_API_TOKEN", "avm_alias"), "Bearer avm_alias", null},
                {"option beats both", "opt", null, Map.of("SB_PAT_TOKEN", "pat", "SB_API_TOKEN", "avm_alias"), "Bearer opt", null},
                {"SB_TEAM sends the header", null, null, Map.of("SB_API_TOKEN", "avm_alias", "SB_TEAM", " payments "), "Bearer avm_alias", "payments"},
                {"team option beats SB_TEAM", null, "ml", Map.of("SB_PAT_TOKEN", "pat", "SB_TEAM", "payments"), "Bearer pat", "ml"},
                {"blank SB_TEAM sends nothing", null, null, Map.of("SB_PAT_TOKEN", "pat", "SB_TEAM", "  "), "Bearer pat", null},
            };
            for (Object[] tc : cases) {
                @SuppressWarnings("unchecked")
                Map<String, String> env = (Map<String, String>) tc[3];
                MicroVMClient client = new MicroVMClient(
                    new MicroVMConfig().setApiUrl(apiUrl).setPatToken((String) tc[1]).setTeam((String) tc[2]),
                    HttpClient.newHttpClient(),
                    new FakeWebSocketConnector(),
                    env::get
                );
                client.whoami();
                assertEquals(tc[4], authorization.get(), (String) tc[0]);
                if (tc[5] == null) {
                    assertNull(team.get(), (String) tc[0]);
                    assertNull(client.getTeam(), (String) tc[0]);
                } else {
                    assertEquals(List.of(tc[5]), team.get(), (String) tc[0]);
                    assertEquals(tc[5], client.getTeam(), (String) tc[0]);
                }
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void whoamiMapsTheIdentity() throws Exception {
        HttpServer server = startServer(exchange -> {
            assertEquals("GET", exchange.getRequestMethod());
            assertEquals("/v1/whoami", exchange.getRequestURI().getPath());
            writeJson(exchange, 200, mapOf(
                "principal", mapOf("kind", "token", "id", "tok_abc123def456", "name", "ci"),
                "role", "runner",
                "team", "payments",
                "expires_at", "2027-01-02T03:04:05Z",
                "created_at", "2026-10-04T03:04:05Z"
            ));
        });
        try {
            ai.aerol.microvm.model.WhoAmI who = clientFor(server).whoami();
            assertEquals("token", who.principal.kind);
            assertEquals("tok_abc123def456", who.principal.id);
            assertEquals("ci", who.principal.name);
            assertEquals("runner", who.role);
            assertEquals("payments", who.team);
            assertEquals("2027-01-02T03:04:05Z", who.expiresAt);
            assertEquals("2026-10-04T03:04:05Z", who.createdAt);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void tokensCreateListRevokeSendTheTeamOnEveryCall() throws Exception {
        List<String> requests = java.util.Collections.synchronizedList(new ArrayList<>());
        AtomicReference<Map<String, Object>> createBody = new AtomicReference<>();
        Map<String, Object> stored = mapOf(
            "id", "tok_abc123def456",
            "name", "ci",
            "role", "runner",
            "team", "payments",
            "created_by", "operator",
            "created_at", "2026-10-17T09:00:00Z",
            "expires_at", "2027-01-02T03:04:05Z",
            "expired", false
        );
        HttpServer server = startServer(exchange -> {
            String route = exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath();
            requests.add(route + " team=" + exchange.getRequestHeaders().getFirst(MicroVMClient.TEAM_HEADER));
            if (route.equals("POST /v1/tokens")) {
                createBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                Map<String, Object> created = new HashMap<>(stored);
                created.put("token", "avm_secret");
                writeJson(exchange, 201, created);
            } else if (route.equals("GET /v1/tokens")) {
                Map<String, Object> expired = new HashMap<>(stored);
                expired.put("expired", true);
                writeJson(exchange, 200, mapOf("tokens", List.of(expired)));
            } else if (route.startsWith("DELETE /v1/tokens/")) {
                exchange.sendResponseHeaders(204, -1);
            } else {
                writeJson(exchange, 404, mapOf("error", "unexpected " + route));
            }
        });
        try {
            MicroVMClient client = new MicroVMClient(
                new MicroVMConfig().setApiUrl(serverUrl(server)).setPatToken("avm_admin").setTeam("ops"),
                HttpClient.newHttpClient(),
                new FakeWebSocketConnector(),
                name -> null
            );

            ai.aerol.microvm.model.CreatedApiToken created = client.tokens().create(
                new ai.aerol.microvm.model.CreateApiTokenOptions().setName("ci").setRole("runner").setTeam("payments").setExpiresIn("90d")
            );
            assertEquals("avm_secret", created.token);
            assertEquals("tok_abc123def456", created.id);
            assertEquals("operator", created.createdBy);
            assertEquals(mapOf("name", "ci", "role", "runner", "team", "payments", "expires_in", "90d"), createBody.get());

            ai.aerol.microvm.model.ApiTokenList list = client.tokens().list();
            assertEquals(1, list.tokens.size());
            assertTrue(list.tokens.get(0).expired);

            // A repeat revoke is another 204; the id stays one escaped path segment.
            client.tokens().revoke("tok_abc123def456");
            client.tokens().revoke(" tok_abc123def456 ");
            client.tokens().revoke("../sandboxes");
            MicroVMException blank = assertThrows(MicroVMException.class, () -> client.tokens().revoke("  "));
            assertTrue(blank.getMessage().contains("token id is required"));

            assertEquals(List.of(
                "POST /v1/tokens team=ops",
                "GET /v1/tokens team=ops",
                "DELETE /v1/tokens/tok_abc123def456 team=ops",
                "DELETE /v1/tokens/tok_abc123def456 team=ops",
                "DELETE /v1/tokens/..%2Fsandboxes team=ops"
            ), requests);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void tokensListNormalizesNullAndRefusalKeepsTheServerMessage() throws Exception {
        HttpServer server = startServer(exchange -> {
            if ("GET".equals(exchange.getRequestMethod())) {
                writeResponse(exchange, 200, "application/json", "{\"tokens\":null}".getBytes(StandardCharsets.UTF_8));
                return;
            }
            writeJson(exchange, 403, mapOf(
                "error", "role viewer on team payments cannot token.write",
                "required_permission", "token.write",
                "role", "viewer"
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            assertTrue(client.tokens().list().tokens.isEmpty());
            MicroVMException refused = assertThrows(MicroVMException.class, () -> client.tokens().create(null));
            assertEquals("role viewer on team payments cannot token.write", refused.getMessage());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void runtimesListReadsEveryFieldTheServerSends() throws Exception {
        List<String> requests = new ArrayList<>();
        // Three rows as GET /v1/runtimes sends them: a VM with a backend and
        // a fleet admin's node count, a WASM row with limits and no
        // backend, as a tenant sees it (no nodes), and a Nitro VM with a
        // memory floor.
        String body = "{\"runtimes\":["
            + "{\"name\":\"firecracker\",\"isolation\":\"hardware-vm\",\"backend\":\"kvm\","
            + "\"features\":{\"snapshots\":true,\"pause\":true,\"moves\":\"memory\",\"warm_pool\":\"snapshot\",\"confidential\":false},"
            + "\"available\":true,\"nodes\":3},"
            + "{\"name\":\"wasm\",\"isolation\":\"wasm\","
            + "\"features\":{\"snapshots\":false,\"pause\":false,\"moves\":\"memory\",\"warm_pool\":\"parked\",\"confidential\":false},"
            + "\"limits\":{\"max_checkpoint_memory_mb\":1024},\"available\":false,\"future_field\":\"ignored\"},"
            + "{\"name\":\"firecracker-nitro\",\"isolation\":\"hardware-vm\",\"backend\":\"nitro\","
            + "\"features\":{\"snapshots\":false,\"pause\":false,\"moves\":\"none\",\"warm_pool\":\"parked\",\"confidential\":false},"
            + "\"limits\":{\"min_memory_mb\":256},\"available\":true,"
            + "\"free\":[{\"pool\":\"nitro\",\"nodes\":2,\"cpu\":6.5,\"memory_mb\":8192,\"nitro_vcpus\":0,\"nitro_memory_mb\":4096},"
            + "{\"nodes\":1,\"cpu\":1,\"memory_mb\":512}]}"
            + "]}";
        HttpServer server = startServer(exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath()
                + " team=" + exchange.getRequestHeaders().getFirst(MicroVMClient.TEAM_HEADER));
            writeResponse(exchange, 200, "application/json", body.getBytes(StandardCharsets.UTF_8));
        });
        try {
            MicroVMClient client = new MicroVMClient(
                new MicroVMConfig().setApiUrl(serverUrl(server)).setPatToken("pat").setTeam("payments"),
                HttpClient.newHttpClient(),
                new FakeWebSocketConnector(),
                name -> null
            );
            List<ai.aerol.microvm.model.RuntimeInfo> runtimes = client.runtimes().list();
            assertEquals(List.of("GET /v1/runtimes team=payments"), requests);
            assertEquals(3, runtimes.size());

            ai.aerol.microvm.model.RuntimeInfo fc = runtimes.get(0);
            assertEquals("firecracker", fc.name);
            assertEquals("hardware-vm", fc.isolation);
            assertEquals("kvm", fc.backend);
            assertTrue(fc.features.snapshots);
            assertTrue(fc.features.pause);
            assertEquals("memory", fc.features.moves);
            assertEquals("snapshot", fc.features.warmPool);
            assertFalse(fc.features.confidential);
            assertNull(fc.limits);
            assertTrue(fc.available);
            assertEquals(Integer.valueOf(3), fc.nodes);

            ai.aerol.microvm.model.RuntimeInfo wasm = runtimes.get(1);
            assertEquals("wasm", wasm.name);
            assertNull(wasm.backend);
            assertEquals("parked", wasm.features.warmPool);
            assertEquals(Integer.valueOf(1024), wasm.limits.maxCheckpointMemoryMb);
            assertNull(wasm.limits.minMemoryMb);
            assertFalse(wasm.available);
            assertNull(wasm.nodes);

            ai.aerol.microvm.model.RuntimeInfo nitro = runtimes.get(2);
            assertEquals("nitro", nitro.backend);
            assertEquals("parked", nitro.features.warmPool);
            assertEquals(Integer.valueOf(256), nitro.limits.minMemoryMb);
            assertNull(nitro.limits.maxCheckpointMemoryMb);
            assertEquals(2, nitro.free.size());
            assertEquals("nitro", nitro.free.get(0).pool);
            assertEquals(2, nitro.free.get(0).nodes);
            assertEquals(6.5, nitro.free.get(0).cpu, 0.0);
            assertEquals(8192L, nitro.free.get(0).memoryMb);
            assertEquals(Integer.valueOf(0), nitro.free.get(0).nitroVcpus);
            assertEquals(Long.valueOf(4096), nitro.free.get(0).nitroMemoryMb);
            assertNull(nitro.free.get(1).pool);
            assertNull(nitro.free.get(1).nitroVcpus);
            assertNull(wasm.free);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void runtimesListNormalizesNullListsAndFeatures() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            String[] replies = {
                "{\"runtimes\":null}",
                "{}",
                "{\"runtimes\":[null,{\"name\":\"docker\",\"isolation\":\"container\",\"features\":null,\"available\":true}]}",
            };
            String reply = replies[Math.min(calls.getAndIncrement(), replies.length - 1)];
            writeResponse(exchange, 200, "application/json", reply.getBytes(StandardCharsets.UTF_8));
        });
        try {
            MicroVMClient client = clientFor(server);
            assertTrue(client.runtimes().list().isEmpty());
            assertTrue(client.runtimes().list().isEmpty());
            List<ai.aerol.microvm.model.RuntimeInfo> runtimes = client.runtimes().list();
            assertEquals(1, runtimes.size());
            assertEquals("docker", runtimes.get(0).name);
            assertNotNull(runtimes.get(0).features);
            assertFalse(runtimes.get(0).features.snapshots);
            assertNull(runtimes.get(0).features.moves);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void webSocketHandshakesCarryTheTeam() {
        FakeWebSocketConnector withTeam = new FakeWebSocketConnector();
        new MicroVMClient(
            new MicroVMConfig().setApiUrl("https://api.example.com").setPatToken("pat").setTeam("payments"),
            HttpClient.newHttpClient(),
            withTeam,
            name -> null
        ).execStream("sb-1", new ExecStreamOptions().setCommand("true"));
        assertEquals(Map.of("Authorization", "Bearer pat", MicroVMClient.TEAM_HEADER, "payments"), withTeam.headers);

        FakeWebSocketConnector attach = new FakeWebSocketConnector();
        new MicroVMClient(
            new MicroVMConfig().setApiUrl("https://api.example.com").setPatToken("pat").setTeam("payments"),
            HttpClient.newHttpClient(),
            attach,
            name -> null
        ).attachSession("sb-1", "ses-1", new SessionAttachOptions());
        assertEquals("payments", attach.headers.get(MicroVMClient.TEAM_HEADER));

        FakeWebSocketConnector noTeam = new FakeWebSocketConnector();
        new MicroVMClient(
            new MicroVMConfig().setApiUrl("https://api.example.com").setPatToken("pat"),
            HttpClient.newHttpClient(),
            noTeam,
            name -> null
        ).execStream("sb-1", new ExecStreamOptions().setCommand("true"));
        assertEquals(Map.of("Authorization", "Bearer pat"), noTeam.headers);
    }

    // Mirrors pkg/api/v1/list_filter_test.go: tag-filter list calls must
    // emit every pair under the `tag.` prefix the server's parseTagFilter
    // keys on. If this drifts (e.g. someone switches to `tags[user_id]`),
    // the server silently returns the full list and breaks multi-tenant
    // scoping.
    @Test
    void listWithTagsRendersTagDotPrefix() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenQuery = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenPath.set(exchange.getRequestURI().getPath());
            seenQuery.set(exchange.getRequestURI().getRawQuery());
            writeJson(exchange, 200, List.of());
        });

        try {
            MicroVMClient client = clientFor(server);
            Map<String, String> tags = new java.util.LinkedHashMap<>();
            tags.put("user_id", "alice");
            tags.put("project_id", "p1");
            client.list(tags);
            assertEquals("/v1/sandboxes", seenPath.get());
            String q = seenQuery.get();
            assertNotNull(q, "expected a query string");
            assertTrue(q.contains("tag.user_id=alice"), "missing tag.user_id=alice: " + q);
            assertTrue(q.contains("tag.project_id=p1"), "missing tag.project_id=p1: " + q);
        } finally {
            server.stop(0);
        }
    }

    // Names are unique per owner and looked up with ?name=. getByName must
    // trust the reply only when it holds at most one sandbox carrying that
    // name: an old server ignores the filter and returns a normal list page.
    @Test
    void getByNameSendsNameQueryAndVerifiesReply() throws Exception {
        Map<String, Object> agent = new java.util.LinkedHashMap<>();
        agent.put("id", "sb-1");
        agent.put("name", "agent");
        agent.put("tags", mapOf("team", "x"));
        Map<String, List<Object>> replies = new HashMap<>();
        replies.put("agent", List.of(agent));
        replies.put("missing", List.of());
        replies.put("old", List.of(mapOf("id", "sb-1", "name", "a"), mapOf("id", "sb-2", "name", "b")));
        replies.put("mismatch", List.of(mapOf("id", "sb-3", "name", "someone-else")));
        List<String> queries = new ArrayList<>();
        HttpServer server = startServer(exchange -> {
            String q = exchange.getRequestURI().getQuery();
            queries.add(q);
            writeJson(exchange, 200, replies.get(q.substring("name=".length())));
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox found = client.getByName(" agent ").orElseThrow();
            assertEquals("sb-1", found.toData().id);
            assertEquals("agent", found.toData().name);
            assertEquals("x", found.toData().tags.get("team"));
            assertEquals("name=agent", queries.get(0));
            assertTrue(client.getByName("missing").isEmpty());
            for (String name : List.of("old", "mismatch")) {
                MicroVMException err = assertThrows(MicroVMException.class, () -> client.getByName(name));
                assertTrue(err.getMessage().contains("does not support sandbox name lookup"), err.getMessage());
            }
            assertThrows(IllegalArgumentException.class, () -> client.getByName("  "));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createOptionsSerializeNameAndTags() throws Exception {
        CreateOptions options = new CreateOptions();
        options.image = "alpine";
        String plain = JsonSupport.write(options);
        assertTrue(!plain.contains("\"name\""), plain);
        options.name = "agent";
        options.tags = Map.of("a", "b");
        String json = JsonSupport.write(options);
        assertTrue(json.contains("\"name\":\"agent\""), json);
        assertTrue(json.contains("\"tags\":{\"a\":\"b\"}"), json);
    }

    // Empty filters should use the canonical collection URL without a stray
    // query delimiter.
    @Test
    void listWithoutTagsOmitsQueryString() throws Exception {
        AtomicReference<String> seenQuery = new AtomicReference<>();
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            seenQuery.set(exchange.getRequestURI().getRawQuery());
            calls.incrementAndGet();
            writeJson(exchange, 200, List.of());
        });

        try {
            MicroVMClient client = clientFor(server);
            client.list();
            assertEquals(null, seenQuery.get());
            client.list(java.util.Collections.emptyMap());
            assertEquals(null, seenQuery.get());
            client.list(null);
            assertEquals(null, seenQuery.get());
            assertEquals(3, calls.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void listErrorsOnPartialClusterCoverage() throws Exception {
        HttpServer server = startServer(exchange -> {
            exchange.getResponseHeaders().set("X-Cluster-List-Partial", "true");
            exchange.getResponseHeaders().set("X-Cluster-List-Placement-Ready", "true");
            writeJson(exchange, 200, List.of());
        });

        try {
            MicroVMClient client = clientFor(server);
            MicroVMException err = assertThrows(MicroVMException.class, client::list);
            assertTrue(err.getMessage().contains("incomplete cluster list"), err.getMessage());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void listDrainsClusterPageTokens() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            int n = calls.incrementAndGet();
            exchange.getResponseHeaders().set("X-Cluster-List-Partial", "false");
            exchange.getResponseHeaders().set("X-Cluster-List-Placement-Ready", "true");
            if (n == 1) {
                exchange.getResponseHeaders().set("X-Cluster-List-Next-Page-Token", "tok-1");
                writeJson(exchange, 200, List.of(mapOf(
                    "id", "sb-1",
                    "image", "alpine",
                    "status", "started",
                    "cpu", 1,
                    "memory_mb", 256,
                    "disk_gb", 1,
                    "created_at", "2024-01-01T00:00:00Z",
                    "updated_at", "2024-01-01T00:00:00Z"
                )));
                return;
            }
            assertEquals("page_token=tok-1", exchange.getRequestURI().getRawQuery());
            writeJson(exchange, 200, List.of(mapOf(
                "id", "sb-2",
                "image", "alpine",
                "status", "started",
                "cpu", 1,
                "memory_mb", 256,
                "disk_gb", 1,
                "created_at", "2024-01-01T00:00:00Z",
                "updated_at", "2024-01-01T00:00:00Z"
            )));
        });

        try {
            MicroVMClient client = clientFor(server);
            List<Sandbox> items = client.list();
            assertEquals(2, items.size());
            assertEquals("sb-1", items.get(0).id);
            assertEquals("sb-2", items.get(1).id);
            assertEquals(2, calls.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void listPageFetchesOnlyOnePage() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            calls.incrementAndGet();
            exchange.getResponseHeaders().set("X-Cluster-List-Placement-Ready", "true");
            exchange.getResponseHeaders().set("X-Cluster-List-Next-Page-Token", "tok-next");
            writeJson(exchange, 200, List.of(Map.of("id", "sb-page", "image", "alpine", "status", "started")));
        });

        try {
            MicroVMClient.SandboxPage page = clientFor(server).listPage(java.util.Collections.emptyMap(), false, "tok-current");
            assertEquals(1, calls.get());
            assertEquals(1, page.sandboxes.size());
            assertEquals("sb-page", page.sandboxes.get(0).id);
            assertEquals("tok-next", page.nextPageToken);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void exposePortSendsVisibilityOnlyWhenSet() throws Exception {
        List<String> bodies = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = startServer(exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            bodies.add(body);
            writeJson(exchange, 200, body.contains("token")
                ? mapOf("protocol", "http", "public_url", "https://sb-1-3000.example.com", "visibility", "token")
                : mapOf("protocol", "http", "public_url", "https://sb-1-3000.example.com"));
        });
        try {
            MicroVMClient client = clientFor(server);
            ExposeResult gated = client.exposePort("sb-1", 3000, ExposeOptions.token());
            assertEquals("token", gated.visibility);
            ExposeResult plain = client.exposePort("sb-1", 3000);
            assertNull(plain.visibility);
            client.exposePort("sb-1", 5432, ExposeOptions.tcp());
            assertEquals(3, bodies.size());
            assertEquals(mapOf("visibility", "token"), castMap(JsonSupport.read(bodies.get(0).getBytes(), Map.class)));
            assertEquals("", bodies.get(1));
            assertEquals(mapOf("protocol", "tcp"), castMap(JsonSupport.read(bodies.get(2).getBytes(), Map.class)));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createTokenPostsScopeAndMapsAnswer() throws Exception {
        AtomicReference<String> path = new AtomicReference<>();
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            path.set(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath());
            body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 201, mapOf(
                "token", "avmst_0.p.s",
                "token_id", "stk_abc",
                "sandbox_id", "sb-1",
                "path_prefix", "/files",
                "methods", List.of("GET"),
                "expires_at", "2026-11-06T10:15:00Z"
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";
            SandboxToken token = sandbox.createToken(new CreateSandboxTokenOptions()
                .setExpiresIn("15m").setPathPrefix("/files").setMethods(List.of("GET")));
            assertEquals("POST /v1/sandboxes/sb-1/tokens", path.get());
            assertEquals(mapOf("expires_in", "15m", "path_prefix", "/files", "methods", List.of("GET")), body.get());
            assertEquals("avmst_0.p.s", token.token);
            assertEquals("stk_abc", token.tokenId);
            assertEquals("sb-1", token.sandboxId);
            assertEquals("/files", token.pathPrefix);
            assertEquals(List.of("GET"), token.methods);
            assertNull(token.port);

            // A port token sends only the port; an empty method list is left out.
            client.createSandboxToken("sb-1", new CreateSandboxTokenOptions().setExpiresIn("1h").setPort(3000).setMethods(List.of()));
            assertEquals(mapOf("expires_in", "1h", "port", 3000), body.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createTokenSurfacesBadRequest() throws Exception {
        HttpServer server = startServer(exchange ->
            writeJson(exchange, 400, mapOf("error", "invalid sandbox token request: expires_in is required")));
        try {
            MicroVMClient client = clientFor(server);
            MicroVMException error = assertThrows(MicroVMException.class, () -> client.createSandboxToken("sb-1", null));
            assertTrue(error.getMessage().contains("expires_in"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void revokeTokensPostsNoBodyAndMapsAnswer() throws Exception {
        List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        HttpServer server = startServer(exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath() + " " + body.length);
            writeJson(exchange, 200, mapOf("sandbox_id", "sb-1", "tokens_not_before", "2026-11-07T10:00:01Z"));
        });
        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";
            RevokeSandboxTokensResult result = sandbox.revokeTokens();
            assertEquals("sb-1", result.sandboxId);
            assertEquals("2026-11-07T10:00:01Z", result.tokensNotBefore);
            assertEquals("2026-11-07T10:00:01Z", client.revokeSandboxTokens("sb-1").tokensNotBefore);
            assertEquals(List.of("POST /v1/sandboxes/sb-1/tokens/revoke 0", "POST /v1/sandboxes/sb-1/tokens/revoke 0"), seen);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void revokeTokensSurfacesNotFound() throws Exception {
        HttpServer server = startServer(exchange -> writeJson(exchange, 404, mapOf("error", "sandbox not found")));
        try {
            MicroVMClient client = clientFor(server);
            MicroVMException error = assertThrows(MicroVMException.class, () -> client.revokeSandboxTokens("sb-none"));
            assertTrue(error.getMessage().contains("not found"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void customDomainsAddListAndRemoveMapApiShapes() throws Exception {
        AtomicReference<Map<String, Object>> addBody = new AtomicReference<>();
        AtomicReference<String> deletePath = new AtomicReference<>();
        AtomicInteger deleteCalls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getRawPath();
            String method = exchange.getRequestMethod();
            if ("POST".equals(method) && "/v1/sandboxes/sb-1/custom-domains".equals(path)) {
                addBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
                writeJson(exchange, 201, mapOf(
                    "custom_domains", List.of(mapOf(
                        "hostname", "api.acme.com",
                        "status", "pending_dns",
                        "created_at", "2026-05-24T10:00:00Z",
                        "updated_at", "2026-05-24T10:00:00Z"
                    ))
                ));
                return;
            }
            if ("GET".equals(method) && "/v1/sandboxes/sb-1/custom-domains".equals(path)) {
                writeJson(exchange, 200, mapOf(
                    "custom_domains", List.of(
                        mapOf(
                            "hostname", "api.acme.com",
                            "status", "ready",
                            "created_at", "2026-05-24T10:00:00Z",
                            "updated_at", "2026-05-24T10:05:00Z"
                        ),
                        mapOf(
                            "hostname", "app.acme.com",
                            "status", "failed",
                            "last_error", "no DNS",
                            "created_at", "2026-05-24T10:00:00Z",
                            "updated_at", "2026-05-24T10:05:00Z"
                        )
                    )
                ));
                return;
            }
            if ("DELETE".equals(method) && path.startsWith("/v1/sandboxes/sb-1/custom-domains/")) {
                deletePath.set(path);
                deleteCalls.incrementAndGet();
                writeResponse(exchange, 204, "application/json", new byte[0]);
                return;
            }
            throw new AssertionError("unexpected request: " + method + " " + path);
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";

            List<CustomDomain> added = sandbox.addCustomDomain("api.acme.com");
            assertEquals(1, added.size());
            assertEquals("api.acme.com", added.get(0).hostname);
            assertEquals(CustomDomainStatus.PENDING_DNS, added.get(0).status);
            assertEquals("api.acme.com", addBody.get().get("hostname"));

            List<CustomDomain> listed = sandbox.listCustomDomains();
            assertEquals(2, listed.size());
            assertEquals(CustomDomainStatus.READY, listed.get(0).status);
            assertEquals(CustomDomainStatus.FAILED, listed.get(1).status);
            assertEquals("no DNS", listed.get(1).lastError);

            // Hostname with a space-y / colon-y character to prove URL-encoding.
            sandbox.removeCustomDomain("API.acme.com");
            assertEquals("/v1/sandboxes/sb-1/custom-domains/API.acme.com", deletePath.get());

            sandbox.removeCustomDomain("a b.example.com");
            assertEquals("/v1/sandboxes/sb-1/custom-domains/a%20b.example.com", deletePath.get());

            assertEquals(2, deleteCalls.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void addCustomDomainSurfacesServerError() throws Exception {
        HttpServer server = startServer(exchange -> {
            writeJson(exchange, 409, mapOf("error", "hostname already attached to sandbox sb-other"));
        });

        try {
            MicroVMClient client = clientFor(server);
            MicroVMException error = assertThrows(MicroVMException.class, () -> client.addCustomDomain("sb-1", "api.acme.com"));
            assertTrue(error.getMessage().contains("already attached"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createIncludesCustomDomainsWhenSet() throws Exception {
        AtomicReference<Map<String, Object>> requestBody = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            requestBody.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 200, mapOf(
                "id", "sb-cd",
                "image", "ubuntu:22.04",
                "status", "started",
                "public_url", "https://sb-cd.example.com",
                "cpu", 1,
                "memory_mb", 512,
                "disk_gb", 10,
                "os_user", "root",
                "network_block_all", false,
                "toolbox_enabled", true,
                "exposed_ports", List.of(),
                "created_at", "2026-05-24T10:00:00Z",
                "updated_at", "2026-05-24T10:00:00Z",
                "last_active_at", "2026-05-24T10:00:00Z"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            client.create(new CreateOptions()
                .setImage("ubuntu:22.04")
                .setCustomDomains(List.of("api.acme.com", "app.acme.com")));
            assertEquals(List.of("api.acme.com", "app.acme.com"), requestBody.get().get("custom_domains"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void dnsTargetReturnsHostnameOrIpsFromIngress() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            seenPath.set(exchange.getRequestURI().getRawPath());
            int n = calls.incrementAndGet();
            if (n == 1) {
                writeJson(exchange, 200, mapOf(
                    "hostname", "ingress.acme.com",
                    "source", "hostname"
                ));
                return;
            }
            writeJson(exchange, 200, mapOf(
                "ips", List.of("203.0.113.10", "203.0.113.11"),
                "source", "ips"
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            IngressTarget hostnameTarget = client.dnsTarget();
            assertEquals("/v1/ingress/dns", seenPath.get());
            assertEquals("ingress.acme.com", hostnameTarget.hostname);
            assertEquals(null, hostnameTarget.ips);
            assertEquals("hostname", hostnameTarget.source);

            IngressTarget ipsTarget = client.dnsTarget();
            assertEquals(null, ipsTarget.hostname);
            assertEquals(List.of("203.0.113.10", "203.0.113.11"), ipsTarget.ips);
            assertEquals("ips", ipsTarget.source);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void customDomainDnsReturnsRecordsAndTarget() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenMethod = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenMethod.set(exchange.getRequestMethod());
            seenPath.set(exchange.getRequestURI().getRawPath());
            writeJson(exchange, 200, mapOf(
                "records", List.of(
                    mapOf(
                        "hostname", "api.acme.com",
                        "type", "CNAME",
                        "name", "api.acme.com",
                        "value", "ingress.acme.com",
                        "notes", "primary"
                    ),
                    mapOf(
                        "hostname", "app.acme.com",
                        "type", "A",
                        "name", "app.acme.com",
                        "value", "203.0.113.10"
                    )
                ),
                "target", mapOf(
                    "hostname", "ingress.acme.com",
                    "source", "hostname"
                )
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            Sandbox sandbox = new Sandbox(client, new SandboxData());
            sandbox.id = "sb-1";

            CustomDomainDnsRecords result = sandbox.customDomainDns();
            assertEquals("GET", seenMethod.get());
            assertEquals("/v1/sandboxes/sb-1/custom-domains/dns", seenPath.get());
            assertNotNull(result);
            assertNotNull(result.records);
            assertEquals(2, result.records.size());

            DnsRecord first = result.records.get(0);
            assertEquals("api.acme.com", first.hostname);
            assertEquals("CNAME", first.type);
            assertEquals("api.acme.com", first.name);
            assertEquals("ingress.acme.com", first.value);
            assertEquals("primary", first.notes);

            DnsRecord second = result.records.get(1);
            assertEquals("A", second.type);
            assertEquals("203.0.113.10", second.value);
            assertEquals(null, second.notes);

            assertNotNull(result.target);
            assertEquals("ingress.acme.com", result.target.hostname);
            assertEquals("hostname", result.target.source);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void customDomainDnsDefaultsRecordsToEmptyList() throws Exception {
        HttpServer server = startServer(exchange -> {
            writeJson(exchange, 200, mapOf(
                "target", mapOf("hostname", "ingress.acme.com", "source", "hostname")
            ));
        });

        try {
            MicroVMClient client = clientFor(server);
            CustomDomainDnsRecords result = client.customDomainDns("sb-1");
            assertNotNull(result.records);
            assertTrue(result.records.isEmpty());
            assertNotNull(result.target);
            assertEquals("ingress.acme.com", result.target.hostname);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createTemplatePostsAndMapsResponse() throws Exception {
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/templates", exchange.getRequestURI().getPath());
            body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 202, mapOf(
                "id", "tpl-java",
                "image", "docker://python:3.11",
                "status", "pending",
                "min_size_mib", 512,
                "created_at", "2026-05-27T10:00:00Z",
                "updated_at", "2026-05-27T10:00:00Z",
                "has_snapshot", false,
                "has_overlay", false
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            Template tpl = client.createTemplate(new CreateTemplateOptions()
                .setId("tpl-java")
                .setImage("docker://python:3.11")
                .setMinSizeMib(512));
            assertEquals("tpl-java", tpl.id);
            assertEquals(TemplateStatus.PENDING, tpl.status);
            assertEquals(Integer.valueOf(512), tpl.minSizeMib);
            assertEquals("tpl-java", body.get().get("id"));
            assertEquals("docker://python:3.11", body.get().get("image"));
            assertEquals(512, ((Number) body.get().get("min_size_mib")).intValue());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createTemplateRejectsEmptyImage() {
        MicroVMClient client = new MicroVMClient(
            new MicroVMConfig().setApiUrl("http://127.0.0.1:1").setPatToken("pat-token"),
            HttpClient.newHttpClient(),
            new FakeWebSocketConnector(),
            name -> null
        );
        assertThrows(MicroVMException.class, () -> client.createTemplate(new CreateTemplateOptions()));
    }

    @Test
    void listTemplatesMapsRows() throws Exception {
        HttpServer server = startServer(exchange -> {
            assertEquals("GET", exchange.getRequestMethod());
            assertEquals("/v1/templates", exchange.getRequestURI().getPath());
            writeJson(exchange, 200, List.of(
                mapOf(
                    "id", "tpl-1",
                    "image", "docker://alpine:3.19",
                    "status", "ready",
                    "created_at", "2026-05-27T10:00:00Z",
                    "updated_at", "2026-05-27T10:05:00Z",
                    "ready_at", "2026-05-27T10:04:00Z",
                    "has_snapshot", true,
                    "has_overlay", false,
                    "push_state", "active"
                )
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            List<Template> rows = client.listTemplates();
            assertEquals(1, rows.size());
            assertEquals("tpl-1", rows.get(0).id);
            assertEquals(TemplateStatus.READY, rows.get(0).status);
            assertTrue(rows.get(0).hasSnapshot);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rebuildTemplatePostsToRebuildPathAndReturnsUnhealthyRow() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenPath.set(exchange.getRequestURI().getPath());
            assertEquals("POST", exchange.getRequestMethod());
            writeJson(exchange, 202, mapOf(
                "id", "tpl-r",
                "image", "docker://alpine:3.19",
                "status", "unhealthy",
                "created_at", "2026-05-27T10:00:00Z",
                "updated_at", "2026-05-27T10:10:00Z",
                "has_snapshot", true,
                "has_overlay", false
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            Template tpl = client.rebuildTemplate("tpl-r");
            assertEquals("/v1/templates/tpl-r/rebuild", seenPath.get());
            assertEquals(TemplateStatus.UNHEALTHY, tpl.status);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rebuildTemplate412SurfacesAsException() throws Exception {
        HttpServer server = startServer(exchange -> {
            writeJson(exchange, 412, mapOf("error", "template not eligible for rebuild: current status=pending"));
        });
        try {
            MicroVMClient client = clientFor(server);
            MicroVMException ex = assertThrows(MicroVMException.class, () -> client.rebuildTemplate("tpl-pending"));
            assertTrue(ex.getMessage().contains("not eligible for rebuild"),
                "exception message = " + ex.getMessage());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void deleteTemplateSendsDelete() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenMethod = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenMethod.set(exchange.getRequestMethod());
            seenPath.set(exchange.getRequestURI().getPath());
            exchange.sendResponseHeaders(204, -1);
        });
        try {
            MicroVMClient client = clientFor(server);
            client.deleteTemplate("tpl-x");
            assertEquals("DELETE", seenMethod.get());
            assertEquals("/v1/templates/tpl-x", seenPath.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createWasmModulePostsAndMapsResponse() throws Exception {
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            assertEquals("POST", exchange.getRequestMethod());
            assertEquals("/v1/wasm-modules", exchange.getRequestURI().getPath());
            body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 201, mapOf(
                "id", "mod-java",
                "module_ref", "file:///agent.wasm",
                "status", "ready",
                "module_size_bytes", 4096,
                "has_warm", true,
                "created_at", "2026-05-27T10:00:00Z",
                "updated_at", "2026-05-27T10:00:00Z",
                "ready_at", "2026-05-27T10:00:00Z"
            ));
        });
        try {
            MicroVMClient client = clientFor(server);
            WasmModule module = client.createWasmModule(new CreateWasmModuleOptions()
                .setModuleRef("file:///agent.wasm")
                .setEntrypoint("_start"));
            assertEquals("mod-java", module.id);
            assertEquals(WasmModuleStatus.READY, module.status);
            assertEquals("file:///agent.wasm", module.moduleRef);
            assertTrue(module.hasWarm);
            assertEquals("file:///agent.wasm", body.get().get("module_ref"));
            assertEquals("_start", body.get().get("entrypoint"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createWasmModuleRejectsEmptyModuleRef() {
        MicroVMClient client = new MicroVMClient(
            new MicroVMConfig().setApiUrl("http://127.0.0.1:1").setPatToken("pat-token"),
            HttpClient.newHttpClient(),
            new FakeWebSocketConnector(),
            name -> null
        );
        assertThrows(MicroVMException.class, () -> client.createWasmModule(new CreateWasmModuleOptions()));
    }

    @Test
    void deleteWasmModuleSendsDelete() throws Exception {
        AtomicReference<String> seenPath = new AtomicReference<>();
        AtomicReference<String> seenMethod = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            seenMethod.set(exchange.getRequestMethod());
            seenPath.set(exchange.getRequestURI().getPath());
            exchange.sendResponseHeaders(204, -1);
        });
        try {
            MicroVMClient client = clientFor(server);
            client.deleteWasmModule("mod-x");
            assertEquals("DELETE", seenMethod.get());
            assertEquals("/v1/wasm-modules/mod-x", seenPath.get());
        } finally {
            server.stop(0);
        }
    }

    // With a 1 ms backoff, only the server's Retry-After explains a 1 s wait.
    // The cases run side by side so the test takes about 2 s.
    @Test
    void retryWaitsOutRetryAfterOn429And503() throws Exception {
        java.time.format.DateTimeFormatter imfFixdate =
            java.time.format.DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", java.util.Locale.US);
        String inTwoSeconds = imfFixdate.format(java.time.ZonedDateTime.now(java.time.ZoneOffset.UTC).plusSeconds(2));
        // {name, status, header, min ms, max ms}; the date has whole-second
        // precision, so it asks for 1-2 s.
        Object[][] cases = {
            {"429 seconds", 429, "1", 1000L, 2000L},
            {"503 seconds", 503, "1", 1000L, 2000L},
            {"503 HTTP date", 503, inTwoSeconds, 1000L, 3000L},
        };
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(cases.length * 2);
        try {
            List<java.util.concurrent.Future<?>> runs = new ArrayList<>();
            for (Object[] c : cases) {
                for (boolean exec : new boolean[] {false, true}) {
                    runs.add(pool.submit(() -> {
                        AtomicInteger hits = new AtomicInteger();
                        HttpServer server = pacedServer((Integer) c[1], 1, () -> (String) c[2], hits);
                        try {
                            long start = System.nanoTime();
                            getOrExec(clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient()), exec);
                            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
                            String name = c[0] + (exec ? "/exec" : "/get");
                            assertEquals(2, hits.get(), name);
                            assertTrue(elapsedMs >= (Long) c[3] && elapsedMs <= (Long) c[4], name + ": retried after " + elapsedMs + " ms");
                        } finally {
                            server.stop(0);
                        }
                        return null;
                    }));
                }
            }
            for (java.util.concurrent.Future<?> run : runs) {
                run.get();
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void retryAfterIsCappedByMaxRetryAfterMs() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = pacedServer(503, 1, () -> "120", hits);
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry().setMaxRetryAfterMs(100), HttpClient.newHttpClient());
            long start = System.nanoTime();
            client.get("sb-1");
            long elapsedMs = (System.nanoTime() - start) / 1_000_000;
            assertEquals(2, hits.get());
            assertTrue(elapsedMs >= 80 && elapsedMs <= 1000, "Retry-After: 120 with a 100 ms cap waited " + elapsedMs + " ms");
        } finally {
            server.stop(0);
        }
    }

    // A missing or malformed header, or one on a status that is a hop's rather
    // than the server's pacing (421/502/504), keeps the 1 ms backoff.
    @Test
    void retryWithoutUsableRetryAfterUsesBackoff() throws Exception {
        Object[][] cases = {{503, null}, {429, "soon"}, {503, "-1"}, {421, "120"}, {502, "120"}, {504, "120"}};
        for (Object[] c : cases) {
            AtomicInteger hits = new AtomicInteger();
            HttpServer server = pacedServer((Integer) c[0], 1, () -> (String) c[1], hits);
            try {
                long start = System.nanoTime();
                clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient()).get("sb-1");
                long elapsedMs = (System.nanoTime() - start) / 1_000_000;
                assertEquals(2, hits.get(), c[0] + " " + c[1]);
                assertTrue(elapsedMs < 500, c[0] + " " + c[1] + ": retried after " + elapsedMs + " ms");
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void retryAfterKeepsRetryBudgetAndStatuses() throws Exception {
        AtomicInteger exhausted = new AtomicInteger();
        HttpServer server = pacedServer(503, 100, () -> "0", exhausted);
        try {
            MicroVMException ex = assertThrows(MicroVMException.class,
                () -> clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient()).get("sb-1"));
            assertEquals("busy", ex.getMessage());
            assertEquals(4, exhausted.get(), "1 + 3 retries");
        } finally {
            server.stop(0);
        }

        for (int status : new int[] {400, 404, 500}) {
            AtomicInteger hits = new AtomicInteger();
            HttpServer refusing = pacedServer(status, 100, () -> "1", hits);
            try {
                assertThrows(MicroVMException.class,
                    () -> clientFor(serverUrl(refusing), fastRetry(), HttpClient.newHttpClient()).get("sb-1"));
                assertEquals(1, hits.get(), status + " is not retried");
            } finally {
                refusing.stop(0);
            }
        }

        AtomicInteger execHits = new AtomicInteger();
        HttpServer gateway = pacedServer(502, 100, () -> "1", execHits);
        try {
            assertThrows(MicroVMException.class,
                () -> getOrExec(clientFor(serverUrl(gateway), fastRetry(), HttpClient.newHttpClient()), true));
            assertEquals(1, execHits.get(), "exec does not re-send a 502");
        } finally {
            gateway.stop(0);
        }
    }

    // Future.cancel(true) interrupts the calling thread; the call must end
    // then, not after a 30 s Retry-After, and keep the interrupt flag set.
    @Test
    void cancelEndsRetryAfterWait() throws Exception {
        for (boolean exec : new boolean[] {false, true}) {
            AtomicInteger hits = new AtomicInteger();
            HttpServer server = pacedServer(503, 100, () -> "30", hits);
            java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newSingleThreadExecutor();
            try {
                MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
                AtomicReference<Throwable> outcome = new AtomicReference<>();
                java.util.concurrent.atomic.AtomicBoolean interrupted = new java.util.concurrent.atomic.AtomicBoolean();
                java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
                java.util.concurrent.Future<?> call = pool.submit(() -> {
                    try {
                        getOrExec(client, exec);
                    } catch (Throwable t) {
                        outcome.set(t);
                        interrupted.set(Thread.currentThread().isInterrupted());
                    } finally {
                        done.countDown();
                    }
                });
                Thread.sleep(200);
                call.cancel(true);
                assertTrue(done.await(2, java.util.concurrent.TimeUnit.SECONDS), "the wait ignored the interrupt");
                assertTrue(outcome.get() instanceof MicroVMException, String.valueOf(outcome.get()));
                assertEquals("request interrupted during backoff", outcome.get().getMessage());
                assertTrue(interrupted.get(), "the interrupt flag is restored");
                assertEquals(1, hits.get());
            } finally {
                pool.shutdownNow();
                server.stop(0);
            }
        }
    }

    /**
     * Answers the first {@code refusals} requests with {@code status} and the
     * Retry-After {@code retryAfter} supplies (none for null), then 200.
     */
    private static HttpServer pacedServer(int status, int refusals, java.util.function.Supplier<String> retryAfter, AtomicInteger hits) throws IOException {
        return startServer(exchange -> {
            exchange.getRequestBody().readAllBytes();
            if (hits.incrementAndGet() <= refusals) {
                String value = retryAfter.get();
                if (value != null) {
                    exchange.getResponseHeaders().set("Retry-After", value);
                }
                writeJson(exchange, status, mapOf("error", "busy", "code", "overloaded"));
                return;
            }
            if (exchange.getRequestURI().getPath().endsWith("/toolbox/process/execute")) {
                writeJson(exchange, 200, mapOf("stdout", "", "stderr", "", "exit_code", 0, "duration_ms", 1));
                return;
            }
            writeJson(exchange, 200, mapOf(
                "id", "sb-1",
                "image", "ubuntu:22.04",
                "status", "started",
                "created_at", "2026-05-07T10:00:00Z",
                "updated_at", "2026-05-07T10:00:00Z"
            ));
        });
    }

    /** Get is idempotent; exec is re-sent only after a refusal. */
    private static void getOrExec(MicroVMClient client, boolean exec) {
        if (exec) {
            client.exec("sb-1", new ExecRequest().setCommand("true"));
        } else {
            client.get("sb-1");
        }
    }

    // Every HTTP error is a MicroVMApiException carrying the status, the
    // server's stable code and its Retry-After, with the message unchanged.
    @Test
    void createErrorsCarryStatusCodeAndRetryAfter() throws Exception {
        Object[][] cases = {
            // {name, status, content type, Retry-After, body, code, message, retry after}
            {"422 idempotency_key_reused", 422, "application/json", null,
                "{\"error\":\"Idempotency-Key reused with a different request\",\"code\":\"idempotency_key_reused\"}",
                "idempotency_key_reused", "Idempotency-Key reused with a different request", null},
            {"503 egress_floor_not_ready", 503, "application/json", "5",
                "{\"error\":\"egress deny floor not ready\",\"code\":\"egress_floor_not_ready\"}",
                "egress_floor_not_ready", "egress deny floor not ready", java.time.Duration.ofSeconds(5)},
            {"non-JSON body", 502, "text/html", null, "<html>Bad Gateway</html>",
                null, "request failed with status 502", null},
        };
        for (Object[] c : cases) {
            String name = (String) c[0];
            int status = (Integer) c[1];
            HttpServer server = startServer(exchange -> {
                if (c[3] != null) {
                    exchange.getResponseHeaders().set("Retry-After", (String) c[3]);
                }
                writeResponse(exchange, status, (String) c[2], ((String) c[4]).getBytes(StandardCharsets.UTF_8));
            });
            try {
                MicroVMClient client = clientFor(serverUrl(server), new RetryConfig().setMaxRetries(0), HttpClient.newHttpClient());
                MicroVMApiException err = assertThrows(MicroVMApiException.class,
                    () -> client.create(new CreateOptions().setImage("ubuntu:22.04")), name);
                assertTrue(err instanceof MicroVMException, name);
                assertEquals(status, err.getStatusCode(), name);
                assertEquals(c[5], err.getCode(), name);
                assertEquals(c[6], err.getMessage(), name);
                assertEquals(c[7], err.getRetryAfter(), name);
            } finally {
                server.stop(0);
            }
        }
    }

    // Each common status throws its own MicroVMApiException subclass, so a
    // caller can catch the case it handles; MicroVMApiException still
    // catches them all.
    @Test
    void eachCommonStatusThrowsItsOwnException() throws Exception {
        Object[][] cases = {
            {401, MicroVMAuthException.class},
            {403, MicroVMAuthException.class},
            {404, MicroVMNotFoundException.class},
            {408, MicroVMTimeoutException.class},
            {409, MicroVMConflictException.class},
            {503, MicroVMCapacityException.class},
            {504, MicroVMTimeoutException.class},
            {400, MicroVMApiException.class},
            {412, MicroVMApiException.class},
            {422, MicroVMApiException.class},
            {500, MicroVMApiException.class},
            {502, MicroVMApiException.class},
        };
        String[][] bodies = {
            // {content type, body, code, message (null: status message)}
            {"application/json", "{\"error\":\"nope\",\"code\":\"some_code\"}", "some_code", "nope"},
            {"text/html", "<html>error</html>", null, null},
        };
        for (Object[] c : cases) {
            int status = (Integer) c[0];
            for (String[] b : bodies) {
                String name = status + " " + b[0];
                HttpServer server = startServer(exchange -> writeResponse(exchange, status, b[0], b[1].getBytes(StandardCharsets.UTF_8)));
                try {
                    MicroVMClient client = clientFor(serverUrl(server), new RetryConfig().setMaxRetries(0), HttpClient.newHttpClient());
                    MicroVMApiException err = assertThrows(MicroVMApiException.class, () -> client.get("sb-1"), name);
                    assertEquals(c[1], err.getClass(), name);
                    assertEquals(status, err.getStatusCode(), name);
                    assertEquals(b[2], err.getCode(), name);
                    assertEquals(b[3] == null ? "request failed with status " + status : b[3], err.getMessage(), name);
                } finally {
                    server.stop(0);
                }
            }
        }
    }

    @Test
    void idempotencyKeyReusedIsNotRetried() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = startServer(exchange -> {
            hits.incrementAndGet();
            writeJson(exchange, 422, mapOf("error", "reused", "code", "idempotency_key_reused"));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            MicroVMApiException err = assertThrows(MicroVMApiException.class,
                () -> client.create(new CreateOptions().setImage("ubuntu:22.04")));
            assertEquals("idempotency_key_reused", err.getCode());
            assertEquals(1, hits.get());
        } finally {
            server.stop(0);
        }
    }

    // A create carries an Idempotency-Key: the caller's, or one the SDK makes
    // per call and sends unchanged on every automatic retry of that call.
    @Test
    void createSendsTheCallersIdempotencyKeyNotInTheBody() throws Exception {
        List<String> keys = java.util.Collections.synchronizedList(new ArrayList<>());
        AtomicReference<Map<String, Object>> body = new AtomicReference<>();
        HttpServer server = startServer(exchange -> {
            keys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            body.set(castMap(JsonSupport.read(exchange.getRequestBody().readAllBytes(), Map.class)));
            writeJson(exchange, 201, mapOf("id", "sb-keyed", "image", "ubuntu:22.04", "status", "started"));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            client.create(new CreateOptions().setImage("ubuntu:22.04").setIdempotencyKey(" order-42 "));
            assertEquals(List.of("order-42"), keys);
            assertFalse(body.get().containsKey("idempotency_key"));
            assertFalse(body.get().containsKey("idempotencyKey"));
            assertEquals("ubuntu:22.04", body.get().get("image"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createKeepsOneIdempotencyKeyAcrossRetries() throws Exception {
        // Two 503s, then the sandbox.
        List<String> keys = java.util.Collections.synchronizedList(new ArrayList<>());
        HttpServer server = startServer(exchange -> {
            keys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            if (keys.size() <= 2) {
                exchange.getResponseHeaders().set("Retry-After", "0");
                writeJson(exchange, 503, mapOf("error", "egress deny floor not ready", "code", "egress_floor_not_ready"));
                return;
            }
            writeJson(exchange, 201, mapOf("id", "sb-keyed", "image", "ubuntu:22.04", "status", "started"));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            Sandbox sandbox = client.create(new CreateOptions().setImage("ubuntu:22.04"));
            assertEquals("sb-keyed", sandbox.id);
            assertEquals(3, keys.size());
            assertTrue(keys.get(0).matches("[0-9a-f]{32}"), keys.get(0));
            assertEquals(List.of(keys.get(0), keys.get(0), keys.get(0)), keys);

            // Two connection resets after the request may have been sent, then
            // the sandbox; the caller's key rides every attempt too.
            for (String callerKey : new String[] {null, "order-42"}) {
                ScriptedHttpClient http = new ScriptedHttpClient(
                    new SocketException("Connection reset"),
                    new SocketException("Connection reset")
                );
                MicroVMClient resetClient = clientFor(serverUrl(server), fastRetry(), http);
                resetClient.create(new CreateOptions().setImage("ubuntu:22.04").setIdempotencyKey(callerKey));
                assertEquals(3, http.sends.get());
                String first = http.idempotencyKeys.get(0);
                if (callerKey == null) {
                    assertTrue(first.matches("[0-9a-f]{32}"), first);
                } else {
                    assertEquals(callerKey, first);
                }
                assertEquals(List.of(first, first, first), http.idempotencyKeys);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void eachCreateCallGetsANewIdempotencyKey() throws Exception {
        List<String> keys = java.util.Collections.synchronizedList(new ArrayList<>());
        HttpServer server = startServer(exchange -> {
            keys.add(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
            writeJson(exchange, 201, mapOf("id", "sb-keyed", "image", "ubuntu:22.04", "status", "started"));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            client.create(new CreateOptions().setImage("ubuntu:22.04"));
            client.create(new CreateOptions().setImage("ubuntu:22.04"));
            client.create(new CreateOptions().setImage("ubuntu:22.04").setIdempotencyKey("   "));
            assertEquals(3, new java.util.HashSet<>(keys).size(), keys.toString());
            for (String key : keys) {
                assertTrue(key.matches("[0-9a-f]{32}"), key);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void createWithImageKeepsTheCallersIdempotencyKey() throws Exception {
        Map<String, String> keyByPath = new java.util.concurrent.ConcurrentHashMap<>();
        HttpServer server = startServer(exchange -> {
            String path = exchange.getRequestURI().getPath();
            keyByPath.put(path, String.valueOf(exchange.getRequestHeaders().getFirst("Idempotency-Key")));
            if ("/v1/images/build".equals(path)) {
                writeJson(exchange, 200, mapOf("image", "aerolvm-build/abc:latest"));
                return;
            }
            writeJson(exchange, 201, mapOf("id", "sb-keyed", "image", "aerolvm-build/abc:latest", "status", "started"));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            client.createWithImage(Image.base("alpine"), new CreateOptions().setIdempotencyKey("order-42"));
            assertEquals("order-42", keyByPath.get("/v1/sandboxes"));
            assertEquals("null", keyByPath.get("/v1/images/build"), "only the create carries the key");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void onlySandboxCreateSendsTheIdempotencyKey() throws Exception {
        List<String> keys = java.util.Collections.synchronizedList(new ArrayList<>());
        HttpServer server = startServer(exchange -> {
            keys.add(String.valueOf(exchange.getRequestHeaders().getFirst("Idempotency-Key")));
            writeJson(exchange, 200, mapOf("id", "sb-keyed", "image", "ubuntu:22.04", "status", "started",
                "stdout", "", "stderr", "", "exit_code", 0));
        });
        try {
            MicroVMClient client = clientFor(serverUrl(server), fastRetry(), HttpClient.newHttpClient());
            client.get("sb-keyed");
            client.exec("sb-keyed", new ExecRequest().setCommand("true"));
            assertEquals(List.of("null", "null"), keys);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void newIdempotencyKeysAreHexAndUnique() {
        java.util.Set<String> keys = new java.util.HashSet<>();
        for (int i = 0; i < 1000; i++) {
            String key = MicroVMClient.newIdempotencyKey();
            assertTrue(key.matches("[0-9a-f]{32}"), key);
            keys.add(key);
        }
        assertEquals(1000, keys.size());
    }

    private static MicroVMClient clientFor(HttpServer server) {
        return new MicroVMClient(
            new MicroVMConfig().setApiUrl(serverUrl(server)).setPatToken("pat-token"),
            HttpClient.newHttpClient(),
            new FakeWebSocketConnector(),
            name -> null
        );
    }

    private static MicroVMClient clientFor(String apiUrl, RetryConfig retry, HttpClient httpClient) {
        return new MicroVMClient(
            new MicroVMConfig().setApiUrl(apiUrl).setPatToken("pat-token").setRetry(retry),
            httpClient,
            new FakeWebSocketConnector(),
            name -> null
        );
    }

    // Backoff timing is not under test; a 1 ms delay keeps retry tests fast.
    private static RetryConfig fastRetry() {
        return new RetryConfig().setMaxRetries(3).setBaseDelayMs(1).setMaxDelayMs(1);
    }

    // A loopback port nothing listens on, so a connect is refused at once.
    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    private static HttpServer startServer(ThrowingHandler handler) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (ExchangeResource exchangeResource = new ExchangeResource(exchange)) {
                exchangeResource.touch();
                handler.handle(exchange);
            }
        });
        server.start();
        return server;
    }

    private static String serverUrl(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void writeJson(HttpExchange exchange, int status, Object value) throws IOException {
        writeResponse(exchange, status, "application/json", JsonSupport.writeBytes(value));
    }

    private static void writeResponse(HttpExchange exchange, int status, String contentType, byte[] body) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, body.length);
        exchange.getResponseBody().write(body);
    }

    private static Map<String, Object> mapOf(Object... entries) {
        if ((entries.length & 1) != 0) {
            throw new IllegalArgumentException("mapOf requires key/value pairs");
        }
        Map<String, Object> map = new HashMap<>();
        for (int i = 0; i + 1 < entries.length; i += 2) {
            map.put((String) entries[i], entries[i + 1]);
        }
        return map;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object value) {
        return (Map<String, Object>) value;
    }

    @FunctionalInterface
    private interface ThrowingHandler {
        void handle(HttpExchange exchange) throws IOException;
    }

    private static final class ExchangeResource implements AutoCloseable {
        private final HttpExchange exchange;

        private ExchangeResource(HttpExchange exchange) {
            this.exchange = exchange;
        }

        private void touch() {
        }

        @Override
        public void close() {
            exchange.close();
        }
    }

    /**
     * Counts the SDK's send attempts and fails the first ones with scripted
     * transport errors before delegating to a real client, so a test can pin
     * the retry decision for a failure a loopback socket can't produce on
     * demand.
     */
    private static final class ScriptedHttpClient extends HttpClient {
        private final HttpClient delegate = HttpClient.newHttpClient();
        private final java.util.ArrayDeque<IOException> failures;
        private final AtomicInteger sends = new AtomicInteger();
        // The Idempotency-Key of every request sent, failed ones included.
        private final List<String> idempotencyKeys = java.util.Collections.synchronizedList(new ArrayList<>());

        private ScriptedHttpClient(IOException... failures) {
            this.failures = new java.util.ArrayDeque<>(List.of(failures));
        }

        @Override
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler) throws IOException, InterruptedException {
            sends.incrementAndGet();
            idempotencyKeys.add(request.headers().firstValue(MicroVMClient.IDEMPOTENCY_KEY_HEADER).orElse(null));
            IOException failure = failures.poll();
            if (failure != null) {
                throw failure;
            }
            return delegate.send(request, handler);
        }

        @Override
        public <T> java.util.concurrent.CompletableFuture<HttpResponse<T>> sendAsync(HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            return delegate.sendAsync(request, handler);
        }

        @Override
        public <T> java.util.concurrent.CompletableFuture<HttpResponse<T>> sendAsync(
            HttpRequest request,
            HttpResponse.BodyHandler<T> handler,
            HttpResponse.PushPromiseHandler<T> pushPromiseHandler
        ) {
            return delegate.sendAsync(request, handler, pushPromiseHandler);
        }

        @Override
        public java.util.Optional<java.net.CookieHandler> cookieHandler() {
            return delegate.cookieHandler();
        }

        @Override
        public java.util.Optional<java.time.Duration> connectTimeout() {
            return delegate.connectTimeout();
        }

        @Override
        public Redirect followRedirects() {
            return delegate.followRedirects();
        }

        @Override
        public java.util.Optional<java.net.ProxySelector> proxy() {
            return delegate.proxy();
        }

        @Override
        public javax.net.ssl.SSLContext sslContext() {
            return delegate.sslContext();
        }

        @Override
        public javax.net.ssl.SSLParameters sslParameters() {
            return delegate.sslParameters();
        }

        @Override
        public java.util.Optional<java.net.Authenticator> authenticator() {
            return delegate.authenticator();
        }

        @Override
        public Version version() {
            return delegate.version();
        }

        @Override
        public java.util.Optional<java.util.concurrent.Executor> executor() {
            return delegate.executor();
        }
    }

    private static final class FakeWebSocketConnector implements WebSocketConnector {
        private URI uri;
        private String authorizationHeader;
        private Map<String, String> headers;
        private FakeStreamingWebSocket socket;
        private StreamingWebSocketListener listener;

        @Override
        public StreamingWebSocket connect(URI uri, Map<String, String> headers, StreamingWebSocketListener listener) {
            this.uri = uri;
            this.headers = headers;
            this.authorizationHeader = headers.get("Authorization");
            this.listener = listener;
            this.socket = new FakeStreamingWebSocket();
            return socket;
        }

        private void emitText(String text) {
            listener.onText(text);
        }

        private void emitBinary(byte[] data) {
            listener.onBinary(data);
        }
    }

    private static final class FakeStreamingWebSocket implements StreamingWebSocket {
        private final List<String> sentTexts = new ArrayList<>();
        private final List<byte[]> sentBinary = new ArrayList<>();
        private final AtomicInteger closes = new AtomicInteger();

        @Override
        public void sendText(String text) {
            sentTexts.add(text);
        }

        @Override
        public void sendBinary(ByteBuffer data) {
            byte[] bytes = new byte[data.remaining()];
            data.get(bytes);
            sentBinary.add(bytes);
        }

        @Override
        public void sendClose(int statusCode, String reason) {
            closes.incrementAndGet();
        }
    }
}
