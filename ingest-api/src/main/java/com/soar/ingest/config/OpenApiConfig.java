package com.soar.ingest.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI soarOpenAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("Mini-SOAR Platform — Ingest & Incident API")
                        .description("Security Orchestration, Automation, and Response (SOAR) REST API built with Spring Boot 3 & PostgreSQL.")
                        .version("1.0.0")
                        .contact(new Contact()
                                .name("SOC Automation Engineering")
                                .url("https://github.com/josartr/soar-system"))
                        .license(new License().name("MIT")));
    }
}
