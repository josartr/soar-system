package com.soar.ingest.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.*;

@Documented
@Constraint(validatedBy = IpAddressValidator.class)
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidIpAddress {
    String message() default "Must be a valid IPv4 or IPv6 literal address";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
