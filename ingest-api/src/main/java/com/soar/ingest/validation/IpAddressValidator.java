package com.soar.ingest.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.net.InetAddress;
import java.util.regex.Pattern;

/**
 * Validates IPv4 and IPv6 literal addresses offline without triggering DNS resolution.
 */
public class IpAddressValidator implements ConstraintValidator<ValidIpAddress, String> {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$"
    );

    private static final Pattern IPV6_CHARS_ONLY = Pattern.compile("^[0-9a-fA-F:.]+$");

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String trimmed = value.trim();

        if (IPV4_PATTERN.matcher(trimmed).matches()) {
            return true;
        }

        // Strings containing ':' and strictly hex/colon/dot characters never trigger DNS lookups in InetAddress
        if (trimmed.contains(":") && IPV6_CHARS_ONLY.matcher(trimmed).matches()) {
            try {
                InetAddress.getByName(trimmed);
                return true;
            } catch (Exception ignored) {
                return false;
            }
        }

        return false;
    }
}
