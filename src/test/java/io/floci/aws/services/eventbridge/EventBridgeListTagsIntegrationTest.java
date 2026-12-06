package io.floci.aws.services.eventbridge;

import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.RestAssuredJsonUtils;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.eventbridge.EventBridgeClient;
import software.amazon.awssdk.services.eventbridge.model.Tag;

import java.util.Map;
import java.util.stream.Collectors;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class EventBridgeListTagsIntegrationTest {

    private static final String EVENT_BRIDGE_CONTENT_TYPE = "application/x-amz-json-1.1";

    @BeforeAll
    static void configureRestAssured() {
        RestAssuredJsonUtils.configureAwsContentTypes();
    }

    @Test
    @Order(1)
    void createRuleWithTags() {
        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.PutRule")
            .body("""
                {
                    "Name": "tagged-rule",
                    "ScheduleExpression": "rate(1 day)",
                    "Tags": [
                        {"Key": "env", "Value": "test"},
                        {"Key": "team", "Value": "platform"}
                    ]
                }
                """)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("RuleArn", notNullValue());
    }

    @Test
    @Order(2)
    void listTagsForRuleResource() {
        String ruleArn = given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.DescribeRule")
            .body("{\"Name\":\"tagged-rule\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().jsonPath().getString("Arn");

        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.ListTagsForResource")
            .body("{\"ResourceARN\":\"" + ruleArn + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("Tags", hasSize(2))
            .body("Tags.find { it.Key == 'env' }.Value", equalTo("test"))
            .body("Tags.find { it.Key == 'team' }.Value", equalTo("platform"));
    }

    @Test
    @Order(3)
    void listTagsForResourceWithNoTags() {
        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.PutRule")
            .body("{\"Name\":\"untagged-rule\",\"ScheduleExpression\":\"rate(1 day)\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200);

        String ruleArn = given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.DescribeRule")
            .body("{\"Name\":\"untagged-rule\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().jsonPath().getString("Arn");

        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.ListTagsForResource")
            .body("{\"ResourceARN\":\"" + ruleArn + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("Tags", hasSize(0));
    }

    @Test
    @Order(4)
    void createEventBusAndCustomBusRuleWithTagsAreListedAndMutable() {
        String busArn = given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.CreateEventBus")
            .body("""
                {
                    "Name": "alchemy-tagged-bus",
                    "Tags": [
                        {"Key": "alchemy::stack", "Value": "food-hub"},
                        {"Key": "env", "Value": "e2e"}
                    ]
                }
                """)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().jsonPath().getString("EventBusArn");

        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.ListTagsForResource")
            .body("{\"ResourceARN\":\"" + busArn + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("Tags", hasSize(2))
            .body("Tags.find { it.Key == 'alchemy::stack' }.Value", equalTo("food-hub"))
            .body("Tags.find { it.Key == 'env' }.Value", equalTo("e2e"));

        String customRuleArn = given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.PutRule")
            .body("""
                {
                    "Name": "to-stream",
                    "EventBusName": "alchemy-tagged-bus",
                    "EventPattern": "{\\"source\\":[\\"conduit\\"]}",
                    "Tags": [
                        {"Key": "alchemy::resource", "Value": "Rule"},
                        {"Key": "route", "Value": "kinesis"}
                    ]
                }
                """)
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .extract().jsonPath().getString("RuleArn");

        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.ListTagsForResource")
            .body("{\"ResourceARN\":\"" + customRuleArn + "\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200)
            .body("Tags", hasSize(2))
            .body("Tags.find { it.Key == 'alchemy::resource' }.Value", equalTo("Rule"))
            .body("Tags.find { it.Key == 'route' }.Value", equalTo("kinesis"));

        try (EventBridgeClient client = AwsTestClients.create(
                EventBridgeClient.builder(), "000000000000", Region.US_EAST_1)) {
            client.tagResource(r -> r.resourceARN(busArn)
                    .tags(Tag.builder().key("env").value("staging").build()));
            client.untagResource(r -> r.resourceARN(customRuleArn).tagKeys("route"));

            Map<String, String> busTags = client.listTagsForResource(r -> r.resourceARN(busArn))
                    .tags().stream().collect(Collectors.toMap(Tag::key, Tag::value));
            assertEquals(Map.of("alchemy::stack", "food-hub", "env", "staging"), busTags);

            Map<String, String> ruleTags = client.listTagsForResource(r -> r.resourceARN(customRuleArn))
                    .tags().stream().collect(Collectors.toMap(Tag::key, Tag::value));
            assertEquals(Map.of("alchemy::resource", "Rule"), ruleTags);
        } finally {
            given()
                .contentType(EVENT_BRIDGE_CONTENT_TYPE)
                .header("X-Amz-Target", "AWSEvents.DeleteRule")
                .body("{\"Name\":\"to-stream\",\"EventBusName\":\"alchemy-tagged-bus\"}")
            .when()
                .post("/")
            .then()
                .statusCode(200);
            given()
                .contentType(EVENT_BRIDGE_CONTENT_TYPE)
                .header("X-Amz-Target", "AWSEvents.DeleteEventBus")
                .body("{\"Name\":\"alchemy-tagged-bus\"}")
            .when()
                .post("/")
            .then()
                .statusCode(200);
        }
    }

    @Test
    @Order(5)
    void cleanup() {
        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.DeleteRule")
            .body("{\"Name\":\"tagged-rule\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200);

        given()
            .contentType(EVENT_BRIDGE_CONTENT_TYPE)
            .header("X-Amz-Target", "AWSEvents.DeleteRule")
            .body("{\"Name\":\"untagged-rule\"}")
        .when()
            .post("/")
        .then()
            .statusCode(200);
    }
}
