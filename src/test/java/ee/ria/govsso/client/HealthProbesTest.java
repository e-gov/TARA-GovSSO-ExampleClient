package ee.ria.govsso.client;

import org.junit.jupiter.api.Test;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import static io.restassured.RestAssured.given;

@ActiveProfiles(value = "govsso")
@TestPropertySource(properties = "management.endpoint.health.probes.add-additional-paths=true")
public class HealthProbesTest extends BaseTest {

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
