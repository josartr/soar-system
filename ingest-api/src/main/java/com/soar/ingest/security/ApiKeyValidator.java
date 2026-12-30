package com.soar.ingest.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * Constant-time service-to-service API key validator to mitigate timing side-channel attacks.
 */
@Component
public class ApiKeyValidator {

    private final byte[] expectedKeyBytes;

    public ApiKeyValidator(@Value("${soar.security.internal-api-key}") String internalApiKey) {
        if (internalApiKey == null || internalApiKey.isBlank()) {
            throw new IllegalStateException("soar.security.internal-api-key must not be blank");
        }
        this.expectedKeyBytes = internalApiKey.getBytes(StandardCharsets.UTF_8);
    }

    public void validate(String providedKey) {
        if (providedKey == null || providedKey.isBlank()) {
            throw new SecurityException("Invalid or missing X-API-Key header");
        }
        byte[] providedBytes = providedKey.getBytes(StandardCharsets.UTF_8);
        if (!MessageDigest.isEqual(providedBytes, expectedKeyBytes)) {
            throw new SecurityException("Invalid or missing X-API-Key header");
        }
    }
}
