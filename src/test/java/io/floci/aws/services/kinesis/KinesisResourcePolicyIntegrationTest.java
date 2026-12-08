package io.floci.aws.services.kinesis;

import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

@QuarkusTest
class KinesisResourcePolicyIntegrationTest {

    private static final String KINESIS_CONTENT_TYPE = "application/x-amz-json-1.1";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    void streamResourcePolicyLifecycle() {
        String streamName = "policy-stream-" + UUID.randomUUID().toString().substring(0, 8);
        given()
                .header("X-Amz-Target", "Kinesis_20131202.CreateStream")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"StreamName\": \"" + streamName + "\", \"ShardCount\": 1}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        String streamArn = given()
                .header("X-Amz-Target", "Kinesis_20131202.DescribeStreamSummary")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"StreamName\": \"" + streamName + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200)
                .extract()
                .path("StreamDescriptionSummary.StreamARN");

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"))
                .body("message", containsString("No resource policy found for stream"));

        String policy = "{\\\"Version\\\":\\\"2012-10-17\\\",\\\"Statement\\\":[{\\\"Effect\\\":\\\"Allow\\\",\\\"Action\\\":\\\"kinesis:DescribeStream\\\",\\\"Resource\\\":\\\"" + streamArn + "\\\"}]}";
        String expectedPolicy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"kinesis:DescribeStream\",\"Resource\":\"" + streamArn + "\"}]}";

        given()
                .header("X-Amz-Target", "Kinesis_20131202.PutResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\", \"Policy\": \"" + policy + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200)
                .body("Policy", equalTo(expectedPolicy));

        given()
                .header("X-Amz-Target", "Kinesis_20131202.DeleteResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"));

        given()
                .header("X-Amz-Target", "Kinesis_20131202.DeleteResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + streamArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"));
    }

    @Test
    void consumerResourcePolicyLifecycle() {
        String streamName = "policy-consumer-stream-" + UUID.randomUUID().toString().substring(0, 8);
        given()
                .header("X-Amz-Target", "Kinesis_20131202.CreateStream")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"StreamName\": \"" + streamName + "\", \"ShardCount\": 1}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        String streamArn = given()
                .header("X-Amz-Target", "Kinesis_20131202.DescribeStreamSummary")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"StreamName\": \"" + streamName + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200)
                .extract()
                .path("StreamDescriptionSummary.StreamARN");

        String consumerArn = given()
                .header("X-Amz-Target", "Kinesis_20131202.RegisterStreamConsumer")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"StreamARN\": \"" + streamArn + "\", \"ConsumerName\": \"test-consumer\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200)
                .extract()
                .path("Consumer.ConsumerARN");

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + consumerArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"));

        String policy = "{\\\"Version\\\":\\\"2012-10-17\\\",\\\"Statement\\\":[]}";
        given()
                .header("X-Amz-Target", "Kinesis_20131202.PutResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + consumerArn + "\", \"Policy\": \"" + policy + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + consumerArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200)
                .body("Policy", equalTo("{\"Version\":\"2012-10-17\",\"Statement\":[]}"));

        given()
                .header("X-Amz-Target", "Kinesis_20131202.DeleteResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + consumerArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(200);

        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"" + consumerArn + "\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"));
    }

    @Test
    void getResourcePolicyForMissingStreamReturnsResourceNotFound() {
        given()
                .header("X-Amz-Target", "Kinesis_20131202.GetResourcePolicy")
                .contentType(KINESIS_CONTENT_TYPE)
                .body("{\"ResourceARN\": \"arn:aws:kinesis:us-east-1:000000000000:stream/missing-stream\"}")
                .when()
                .post("/")
                .then()
                .statusCode(400)
                .body("__type", equalTo("ResourceNotFoundException"));
    }
}
