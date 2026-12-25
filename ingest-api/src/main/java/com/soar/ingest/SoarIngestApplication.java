package com.soar.ingest;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication
@EnableAsync
public class SoarIngestApplication {

    public static void main(String[] args) {
        SpringApplication.run(SoarIngestApplication.class, args);
    }
}
