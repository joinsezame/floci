package io.floci.aws.services.cloudwatch.metrics;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class CloudWatchDescribeInsightRulesIntegrationTest {

    private static final String ACCOUNT = "747474747474";
    private static final String REGION = "us-east-1";
    private static final ObjectMapper CBOR = JacksonConfig.cborMapper();

    @BeforeAll
    static void configureAwsJson() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void describeInsightRulesOverJson() {
        json("DescribeInsightRules", "{}")
                .then()
                .statusCode(200)
                .body("InsightRules", empty())
                .body("$", not(hasKey("NextToken")));

        json("DescribeInsightRules", "{\"MaxResults\": 50}")
                .then()
                .statusCode(200)
                .body("InsightRules", empty());

        json("DescribeInsightRules", "{\"MaxResults\": 501}")
                .then()
                .statusCode(400)
                .body("__type", equalTo("InvalidParameterValueException"));

        json("DescribeInsightRules", "{\"NextToken\": \"not-a-valid-token\"}")
                .then()
                .statusCode(400)
                .body("__type", equalTo("InvalidParameterValueException"));
    }

    @Test
    void describeInsightRulesOverRpcV2Cbor() throws Exception {
        JsonNode body = CBOR.readTree(cbor("DescribeInsightRules", Map.of("MaxResults", 20))
                .then()
                .statusCode(200)
                .header("smithy-protocol", equalTo("rpc-v2-cbor"))
                .extract()
                .asByteArray());
        assertTrue(body.path("InsightRules").isArray(), body.toString());
        assertEquals(0, body.path("InsightRules").size());
        assertFalse(body.has("NextToken"));

        cbor("DescribeInsightRules", Map.of("NextToken", "not-a-valid-token"))
                .then()
                .statusCode(400)
                .header("smithy-protocol", equalTo("rpc-v2-cbor"));
    }

    @Test
    void describeInsightRulesOverQuery() {
        query(Map.of("Action", "DescribeInsightRules", "MaxResults", "10"))
                .then()
                .statusCode(200)
                .body("DescribeInsightRulesResponse.DescribeInsightRulesResult.InsightRules", equalTo(""));

        query(Map.of("Action", "DescribeInsightRules", "NextToken", "not-a-valid-token"))
                .then()
                .statusCode(400)
                .body("ErrorResponse.Error.Code", equalTo("InvalidParameterValue"));
    }

    private static Response json(String operation, String body) {
        return given()
                .contentType("application/x-amz-json-1.0")
                .header("Authorization", auth())
                .header("X-Amz-Target", "GraniteServiceVersion20100801." + operation)
                .body(body)
                .post("/");
    }

    private static Response cbor(String operation, Map<String, Object> body) throws Exception {
        return given()
                .contentType("application/cbor")
                .accept("application/cbor")
                .header("smithy-protocol", "rpc-v2-cbor")
                .header("Authorization", auth())
                .body(CBOR.writeValueAsBytes(body))
                .post("/service/GraniteServiceVersion20100801/operation/" + operation);
    }

    private static Response query(Map<String, String> params) {
        return given()
                .contentType("application/x-www-form-urlencoded")
                .header("Authorization", auth())
                .formParams(params)
                .formParam("Version", "2010-08-01")
                .post("/");
    }

    private static String auth() {
        return "AWS4-HMAC-SHA256 Credential=" + ACCOUNT + "/20261208/" + REGION
                + "/monitoring/aws4_request, SignedHeaders=host, Signature=abc";
    }
}
