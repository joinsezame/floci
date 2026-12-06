package io.floci.aws.services.apigatewayv2;

import com.sun.net.httpserver.HttpServer;
import io.floci.aws.core.common.Base64Url;
import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.services.cognito.CognitoService;
import io.floci.aws.services.cognito.model.UserPool;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoAction;
import static io.floci.aws.services.cognito.CognitoRestAssuredUtils.cognitoJson;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that HTTP API JWT authorizers accept hosted Cognito pool tokens with both the
 * AWS-shaped issuer ({@code https://cognito-idp.<region>.amazonaws.com/<poolId>}) and the local
 * emulator issuer ({@code <base-url>/<poolId>}), whether the authorizer is configured with the
 * AWS-shaped issuer (as CDK's {@code HttpUserPoolAuthorizer} does) or the local emulator URL.
 */
@QuarkusTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class HttpApiLocalCognitoJwtAuthorizerIntegrationTest {

    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String PASSWORD = "Perm1234!";
    private static final AtomicReference<String> receivedIss = new AtomicReference<>();

    @Inject
    CognitoService cognitoService;

    private static HttpServer backend;
    private static String poolId;
    private static String clientId;
    private static String localIssuer;
    private static String awsIssuer;
    private static String idToken;
    private static String accessToken;
    private static String localSignedToken;
    private static String httpApiId;

    @BeforeAll
    static void startBackend() throws Exception {
        RestAssuredJsonUtils.configureAwsContentTypes();

        backend = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        backend.createContext("/", exchange -> {
            receivedIss.set(exchange.getRequestHeaders().getFirst("x-iss"));
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        backend.start();
    }

    @AfterAll
    static void stopBackend() {
        if (backend != null) {
            backend.stop(0);
        }
    }

    @Test
    @Order(1)
    void setUpPoolAndApi() throws Exception {
        poolId = cognitoJson("CreateUserPool", """
                {"PoolName": "HttpJwtIssuerPool"}
                """).path("UserPool").path("Id").asString();
        assertTrue(poolId.startsWith("us-east-1_"), poolId);
        localIssuer = "http://localhost:4566/" + poolId;
        awsIssuer = "https://cognito-idp.us-east-1.amazonaws.com/" + poolId;

        clientId = cognitoJson("CreateUserPoolClient", """
                {"UserPoolId": "%s", "ClientName": "http-jwt",
                 "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]}
                """.formatted(poolId)).path("UserPoolClient").path("ClientId").asString();
        cognitoAction("AdminCreateUser", """
                {"UserPoolId": "%s", "Username": "alice", "MessageAction": "SUPPRESS"}
                """.formatted(poolId)).then().statusCode(200);
        cognitoAction("AdminSetUserPassword", """
                {"UserPoolId": "%s", "Username": "alice", "Password": "%s", "Permanent": true}
                """.formatted(poolId, PASSWORD)).then().statusCode(200);
        JsonNode tokens = cognitoJson("InitiateAuth", """
                {"ClientId": "%s", "AuthFlow": "USER_PASSWORD_AUTH",
                 "AuthParameters": {"USERNAME": "alice", "PASSWORD": "%s"}}
                """.formatted(clientId, PASSWORD)).path("AuthenticationResult");
        idToken = tokens.path("IdToken").asString();
        accessToken = tokens.path("AccessToken").asString();

        UserPool pool = cognitoService.describeUserPool(poolId);
        localSignedToken = signPoolToken(pool, localIssuer, "local-iss-key-subject");

        httpApiId = given()
                .contentType(ContentType.JSON)
                .body("""
                        {"name":"local-cognito-jwt-authorizer","protocolType":"HTTP"}
                        """)
                .when().post("/v2/apis")
                .then().statusCode(201)
                .extract().path("apiId");
        given()
                .contentType(ContentType.JSON)
                .body("""
                        {"stageName":"test"}
                        """)
                .when().post("/v2/apis/" + httpApiId + "/stages")
                .then().statusCode(201);
        String backendUrl = "http://127.0.0.1:" + backend.getAddress().getPort();
        String integrationId = given()
                .contentType(ContentType.JSON)
                .body("""
                        {"integrationType":"HTTP_PROXY","integrationUri":"%s","payloadFormatVersion":"1.0","requestParameters":{"append:header.x-iss":"$context.authorizer.claims.iss"}}
                        """.formatted(backendUrl))
                .when().post("/v2/apis/" + httpApiId + "/integrations")
                .then().statusCode(201)
                .extract().path("integrationId");
        String awsAuthorizerId = given()
                .contentType(ContentType.JSON)
                .body("""
                        {"authorizerType":"JWT","name":"cognito-aws-issuer","identitySource":["$request.header.Authorization"],"jwtConfiguration":{"issuer":"%s","audience":["%s"]}}
                        """.formatted(awsIssuer, clientId))
                .when().post("/v2/apis/" + httpApiId + "/authorizers")
                .then().statusCode(201)
                .extract().path("authorizerId");
        String localAuthorizerId = given()
                .contentType(ContentType.JSON)
                .body("""
                        {"authorizerType":"JWT","name":"cognito-local-issuer","identitySource":["$request.header.Authorization"],"jwtConfiguration":{"issuer":"%s","audience":["%s"]}}
                        """.formatted(localIssuer, clientId))
                .when().post("/v2/apis/" + httpApiId + "/authorizers")
                .then().statusCode(201)
                .extract().path("authorizerId");
        given()
                .contentType(ContentType.JSON)
                .body("""
                        {"routeKey":"GET /hello","authorizationType":"JWT","authorizerId":"%s","target":"integrations/%s"}
                        """.formatted(awsAuthorizerId, integrationId))
                .when().post("/v2/apis/" + httpApiId + "/routes")
                .then().statusCode(201);
        given()
                .contentType(ContentType.JSON)
                .body("""
                        {"routeKey":"GET /local","authorizationType":"JWT","authorizerId":"%s","target":"integrations/%s"}
                        """.formatted(localAuthorizerId, integrationId))
                .when().post("/v2/apis/" + httpApiId + "/routes")
                .then().statusCode(201);
    }

    @Test
    @Order(10)
    void cognitoTokensEmitAwsIssuerAndValidateOnBothAwsAndLocalAuthorizers() throws Exception {
        assertEquals(awsIssuer, jwtPayload(idToken).path("iss").asString());
        assertEquals(awsIssuer, jwtPayload(accessToken).path("iss").asString());
        given()
                .when().get("/" + poolId + "/.well-known/openid-configuration")
                .then().statusCode(200)
                .body("issuer", equalTo(awsIssuer))
                .body("jwks_uri", equalTo(localIssuer + "/.well-known/jwks.json"));

        for (String route : new String[]{"/test/hello", "/test/local"}) {
            receivedIss.set(null);
            given()
                    .header("Authorization", "Bearer " + idToken)
                    .when().get("/execute-api/" + httpApiId + route)
                    .then().statusCode(200);
            assertEquals(awsIssuer, receivedIss.get());

            receivedIss.set(null);
            given()
                    .header("Authorization", "Bearer " + accessToken)
                    .when().get("/execute-api/" + httpApiId + route)
                    .then().statusCode(200);
            assertEquals(awsIssuer, receivedIss.get());

            receivedIss.set(null);
            given()
                    .header("Authorization", "Bearer " + localSignedToken)
                    .when().get("/execute-api/" + httpApiId + route)
                    .then().statusCode(200);
            assertEquals(localIssuer, receivedIss.get());
        }
    }

    @Test
    @Order(11)
    void tamperedSignatureAndWrongIssuerAreRejected() throws Exception {
        String tampered = idToken.substring(0, idToken.length() - 2) + "aa";
        given()
                .header("Authorization", "Bearer " + tampered)
                .when().get("/execute-api/" + httpApiId + "/test/hello")
                .then().statusCode(401)
                .body("message", equalTo("Unauthorized"));

        UserPool pool = cognitoService.describeUserPool(poolId);
        String wrongIssuerToken = signPoolToken(pool, "https://attacker.example/other", "alice");
        given()
                .header("Authorization", "Bearer " + wrongIssuerToken)
                .when().get("/execute-api/" + httpApiId + "/test/hello")
                .then().statusCode(401)
                .body("message", equalTo("Unauthorized"));
        given()
                .header("Authorization", "Bearer " + wrongIssuerToken)
                .when().get("/execute-api/" + httpApiId + "/test/local")
                .then().statusCode(401)
                .body("message", equalTo("Unauthorized"));
    }

    @Test
    @Order(12)
    void tokenFromAnotherPoolIsRejected() throws Exception {
        String otherPoolId = cognitoJson("CreateUserPool", """
                {"PoolName": "HttpJwtIssuerOtherPool"}
                """).path("UserPool").path("Id").asString();
        try {
            String otherClientId = cognitoJson("CreateUserPoolClient", """
                    {"UserPoolId": "%s", "ClientName": "other",
                     "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH"]}
                    """.formatted(otherPoolId)).path("UserPoolClient").path("ClientId").asString();
            cognitoAction("AdminCreateUser", """
                    {"UserPoolId": "%s", "Username": "bob", "MessageAction": "SUPPRESS"}
                    """.formatted(otherPoolId)).then().statusCode(200);
            cognitoAction("AdminSetUserPassword", """
                    {"UserPoolId": "%s", "Username": "bob", "Password": "%s", "Permanent": true}
                    """.formatted(otherPoolId, PASSWORD)).then().statusCode(200);
            String otherToken = cognitoJson("InitiateAuth", """
                    {"ClientId": "%s", "AuthFlow": "USER_PASSWORD_AUTH",
                     "AuthParameters": {"USERNAME": "bob", "PASSWORD": "%s"}}
                    """.formatted(otherClientId, PASSWORD)).path("AuthenticationResult").path("IdToken").asString();
            assertEquals("https://cognito-idp.us-east-1.amazonaws.com/" + otherPoolId,
                    jwtPayload(otherToken).path("iss").asString());

            given()
                    .header("Authorization", "Bearer " + otherToken)
                    .when().get("/execute-api/" + httpApiId + "/test/hello")
                    .then().statusCode(401)
                    .body("message", equalTo("Unauthorized"));
        } finally {
            cognitoAction("DeleteUserPool", """
                    {"UserPoolId": "%s"}
                    """.formatted(otherPoolId)).then().statusCode(200);
        }
    }

    @Test
    @Order(999)
    void cleanup() {
        if (httpApiId != null) {
            given().when().delete("/v2/apis/" + httpApiId);
        }
        if (poolId != null) {
            cognitoAction("DeleteUserPool", """
                    {"UserPoolId": "%s"}
                    """.formatted(poolId)).then().statusCode(200);
        }
    }

    private static String signPoolToken(UserPool pool, String issClaim, String sub) throws Exception {
        ObjectNode header = MAPPER.createObjectNode();
        header.put("alg", "RS256");
        header.put("typ", "JWT");
        header.put("kid", pool.getSigningKeyId());

        ObjectNode payload = MAPPER.createObjectNode();
        payload.put("sub", sub);
        payload.put("iss", issClaim);
        payload.put("aud", clientId);
        payload.put("exp", System.currentTimeMillis() / 1000L + 3600L);

        String signingInput = Base64Url.encode(header.toString()) + "." + Base64Url.encode(payload.toString());
        byte[] keyBytes = Base64.getDecoder().decode(pool.getSigningPrivateKey());
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
        return signingInput + "." + Base64Url.encode(signature.sign());
    }

    private static JsonNode jwtPayload(String token) throws Exception {
        return MAPPER.readTree(Base64Url.decode(token.split("\\.", -1)[1]));
    }
}
