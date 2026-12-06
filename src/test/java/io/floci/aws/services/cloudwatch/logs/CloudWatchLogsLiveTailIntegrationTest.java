package io.floci.aws.services.cloudwatch.logs;

import io.floci.aws.core.common.JacksonConfig;
import io.floci.aws.testing.AwsTestClients;
import io.floci.aws.testing.EventStreamMessages;
import io.floci.aws.testing.EventStreamMessages.Message;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.cloudwatchlogs.CloudWatchLogsClient;
import software.amazon.awssdk.services.cloudwatchlogs.model.CloudWatchLogsException;
import software.amazon.awssdk.services.cloudwatchlogs.model.InputLogEvent;
import software.amazon.awssdk.services.cloudwatchlogs.model.LogGroupClass;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class CloudWatchLogsLiveTailIntegrationTest {

    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();
    private static final String ACCOUNT = "000000000000";

    @Test
    void streamsInitialResponseSessionStartAndFilteredUpdates() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String groupName = "/live-tail/" + suffix;
        CloudWatchLogsClient logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, Region.US_EAST_1);
        logs.createLogGroup(r -> r.logGroupName(groupName));
        logs.createLogStream(r -> r.logGroupName(groupName).logStreamName("prod/app"));
        logs.createLogStream(r -> r.logGroupName(groupName).logStreamName("staging/app"));
        String groupArn = logs.describeLogGroups(r -> r.logGroupNamePrefix(groupName))
                .logGroups().getFirst().logGroupArn();

        logs.putLogEvents(r -> r.logGroupName(groupName).logStreamName("prod/app")
                .logEvents(InputLogEvent.builder()
                        .timestamp(System.currentTimeMillis())
                        .message("ERROR pre-tail history")
                        .build()));

        HttpURLConnection connection = openLiveTail(Map.of(
                "logGroupIdentifiers", List.of(groupArn),
                "logStreamNamePrefixes", List.of("prod/"),
                "logEventFilterPattern", "\"ERROR\""));
        try (DataInputStream input = new DataInputStream(connection.getInputStream())) {
            assertEquals(200, connection.getResponseCode());
            assertThat(connection.getContentType(), containsString("application/vnd.amazon.eventstream"));

            Message initial = readFrame(input);
            assertEquals("event", initial.headers().get(":message-type"));
            assertEquals("initial-response", initial.type());

            Message start = readFrame(input);
            assertEquals("sessionStart", start.type());
            JsonNode startJson = MAPPER.readTree(start.payload());
            assertEquals(groupArn, startJson.path("logGroupIdentifiers").get(0).stringValue());
            assertEquals("prod/", startJson.path("logStreamNamePrefixes").get(0).stringValue());
            assertEquals("\"ERROR\"", startJson.path("logEventFilterPattern").stringValue());

            Message heartbeat = readFrame(input);
            assertEquals("sessionUpdate", heartbeat.type());
            JsonNode heartbeatJson = MAPPER.readTree(heartbeat.payload());
            assertEquals(0, heartbeatJson.path("sessionResults").size());

            long now = System.currentTimeMillis();
            logs.putLogEvents(r -> r.logGroupName(groupName).logStreamName("staging/app")
                    .logEvents(InputLogEvent.builder().timestamp(now).message("ERROR wrong stream").build()));
            logs.putLogEvents(r -> r.logGroupName(groupName).logStreamName("prod/app")
                    .logEvents(
                            InputLogEvent.builder().timestamp(now).message("INFO ignored").build(),
                            InputLogEvent.builder().timestamp(now + 1).message("ERROR kept").build()));

            JsonNode matched = waitForNonEmptyUpdate(input);
            assertEquals(1, matched.path("sessionResults").size());
            JsonNode event = matched.path("sessionResults").get(0);
            assertEquals("ERROR kept", event.path("message").stringValue());
            assertEquals("prod/app", event.path("logStreamName").stringValue());
            assertEquals(groupArn, event.path("logGroupIdentifier").stringValue());
        } finally {
            connection.disconnect();
        }
    }

    @Test
    void supportsMultipleLogGroupsAndRejectsInvalidRequests() throws Exception {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String groupA = "/live-tail/a-" + suffix;
        String groupB = "/live-tail/b-" + suffix;
        String iaGroup = "/live-tail/ia-" + suffix;
        CloudWatchLogsClient logs = AwsTestClients.create(CloudWatchLogsClient.builder(), ACCOUNT, Region.US_EAST_1);
        for (String name : List.of(groupA, groupB)) {
            logs.createLogGroup(r -> r.logGroupName(name));
            logs.createLogStream(r -> r.logGroupName(name).logStreamName("s1"));
        }
        logs.createLogGroup(r -> r.logGroupName(iaGroup).logGroupClass(LogGroupClass.INFREQUENT_ACCESS));

        String arnA = describeArn(logs, groupA);
        String arnB = describeArn(logs, groupB);
        String iaArn = describeArn(logs, iaGroup);

        HttpURLConnection connection = openLiveTail(Map.of("logGroupIdentifiers", List.of(arnA, arnB)));
        try (DataInputStream input = new DataInputStream(connection.getInputStream())) {
            assertEquals("initial-response", readFrame(input).type());
            assertEquals("sessionStart", readFrame(input).type());

            long now = System.currentTimeMillis();
            logs.putLogEvents(r -> r.logGroupName(groupA).logStreamName("s1")
                    .logEvents(InputLogEvent.builder().timestamp(now).message("from-a").build()));
            logs.putLogEvents(r -> r.logGroupName(groupB).logStreamName("s1")
                    .logEvents(InputLogEvent.builder().timestamp(now + 1).message("from-b").build()));

            List<String> messages = new ArrayList<>();
            for (int i = 0; i < 6 && messages.size() < 2; i++) {
                JsonNode update = MAPPER.readTree(readFrame(input).payload());
                for (JsonNode result : update.path("sessionResults")) {
                    messages.add(result.path("message").stringValue());
                }
            }
            assertThat(messages, containsInAnyOrder("from-a", "from-b"));
        } finally {
            connection.disconnect();
        }

        HttpURLConnection wildcardErr = openLiveTail(Map.of("logGroupIdentifiers", List.of(arnA + ":*")));
        assertEquals(400, wildcardErr.getResponseCode());
        JsonNode wildcardJson = MAPPER.readTree(wildcardErr.getErrorStream().readAllBytes());
        assertEquals("InvalidParameterException", wildcardJson.path("__type").stringValue());

        HttpURLConnection iaErr = openLiveTail(Map.of("logGroupIdentifiers", List.of(iaArn)));
        assertEquals(400, iaErr.getResponseCode());
        JsonNode iaJson = MAPPER.readTree(iaErr.getErrorStream().readAllBytes());
        assertEquals("InvalidOperationException", iaJson.path("__type").stringValue());

        HttpURLConnection missingErr = openLiveTail(Map.of(
                "logGroupIdentifiers", List.of("arn:aws:logs:us-east-1:" + ACCOUNT + ":log-group:/missing-" + suffix)));
        assertEquals(400, missingErr.getResponseCode());
        JsonNode missingJson = MAPPER.readTree(missingErr.getErrorStream().readAllBytes());
        assertEquals("ResourceNotFoundException", missingJson.path("__type").stringValue());

        HttpURLConnection bothSelectorsErr = openLiveTail(Map.of(
                "logGroupIdentifiers", List.of(arnA),
                "logStreamNames", List.of("s1"),
                "logStreamNamePrefixes", List.of("s")));
        assertEquals(400, bothSelectorsErr.getResponseCode());

        assertThat(assertThrows(CloudWatchLogsException.class, () -> logs.deleteLogGroup(r -> r.logGroupName("/missing-" + suffix)))
                .awsErrorDetails().errorCode(), is(not(emptyString())));
    }

    private static String describeArn(CloudWatchLogsClient logs, String groupName) {
        return logs.describeLogGroups(r -> r.logGroupNamePrefix(groupName)).logGroups().stream()
                .filter(g -> groupName.equals(g.logGroupName()))
                .findFirst()
                .orElseThrow()
                .logGroupArn();
    }

    private static JsonNode waitForNonEmptyUpdate(DataInputStream input) throws IOException {
        for (int i = 0; i < 6; i++) {
            Message frame = readFrame(input);
            assertEquals("sessionUpdate", frame.type());
            JsonNode update = MAPPER.readTree(frame.payload());
            if (!update.path("sessionResults").isEmpty()) {
                return update;
            }
        }
        throw new AssertionError("Expected non-empty sessionUpdate frame");
    }

    private static HttpURLConnection openLiveTail(Map<String, Object> body) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) URI.create("http://localhost:" + RestAssured.port + "/")
                .toURL().openConnection();
        connection.setReadTimeout(10_000);
        connection.setRequestMethod("POST");
        connection.setRequestProperty("Content-Type", "application/x-amz-json-1.1");
        connection.setRequestProperty("X-Amz-Target", "Logs_20140328.StartLiveTail");
        connection.setDoOutput(true);
        try (OutputStream output = connection.getOutputStream()) {
            output.write(MAPPER.writeValueAsBytes(body));
        }
        return connection;
    }

    private static Message readFrame(DataInputStream input) throws IOException {
        int totalLength = input.readInt();
        byte[] remaining = input.readNBytes(totalLength - 4);
        assertTrue(remaining.length == totalLength - 4, "Expected full event stream frame");
        byte[] frame = ByteBuffer.allocate(totalLength).putInt(totalLength).put(remaining).array();
        List<Message> decoded = EventStreamMessages.decode(frame);
        assertThat(decoded, hasSize(1));
        return decoded.getFirst();
    }
}
