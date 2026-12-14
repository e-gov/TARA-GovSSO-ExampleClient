package ee.ria.govsso.client;

import io.restassured.RestAssured;
import io.restassured.builder.RequestSpecBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import static io.restassured.RestAssured.given;
import static io.restassured.config.RedirectConfig.redirectConfig;
import static org.springframework.boot.test.context.SpringBootTest.WebEnvironment.RANDOM_PORT;

@SpringBootTest(webEnvironment = RANDOM_PORT, classes = {
        Application.class, MockPropertyBeanConfiguration.class
})
@ActiveProfiles(value = "tara")
@TestPropertySource(properties = {
        "management.endpoint.health.probes.add-additional-paths=true",
        "tara.issuer-uri=https://inproxy.localhost:13442/",
        "tara.trust-store=classpath:clienta.localhost.govsso.truststore.p12"
})
public class TaraHealthProbesTest {

    private static GovssoMock oidcMock;

    @LocalServerPort
    protected int port;

    @BeforeAll
    static void beforeAll() {
        oidcMock = new GovssoMock();
    }

    @AfterAll
    static void afterAll() {
        oidcMock.close();
    }

    @BeforeEach
    void setUp() {
        RestAssured.config = RestAssured.config().redirect(redirectConfig().followRedirects(false));
        RestAssured.requestSpecification = new RequestSpecBuilder()
                .setPort(port)
                .build();
    }

    @Test
    void livez_withoutAuthentication_returns200() {
        given()
                .when()
                .get("/livez")
                .then()
                .assertThat()
                .statusCode(200);
    }

    @Test
    void readyz_withoutAuthentication_returns200() {
        given()
                .when()
                .get("/readyz")
                .then()
                .assertThat()
                .statusCode(200);
    }
}
