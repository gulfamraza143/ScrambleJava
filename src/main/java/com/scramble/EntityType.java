package com.scramble;

/**
 * The kinds of value SCRAMBLE replaces, grouped by the bank's four sanitization categories.
 * When two detections overlap and have the same length, the higher priority wins.
 */
public enum EntityType {
    PRIVATE_KEY(Category.CREDENTIAL, 100),
    SECRET(Category.CREDENTIAL, 90),
    CARD(Category.PII, 80),
    AADHAAR(Category.PII, 75),
    PAN(Category.PII, 70),
    EMAIL(Category.PII, 65),
    BANK_DOMAIN(Category.BRAND, 60),
    INTERNAL_HOST(Category.INTERNAL_REFERENCE, 60),
    ACCOUNT(Category.PII, 50),
    /**
     * A bank employee ID: BAN plus six digits (any prefix case), an eight-digit ID next to an employee keyword, or a
     * match of a configured {@code employee.id.patterns} entry. Not a personal name.
     */
    EMPLOYEE_ID(Category.PII, 48),
    PHONE(Category.PII, 45),
    IP_ADDRESS(Category.INTERNAL_REFERENCE, 40),
    COST_CENTRE(Category.INTERNAL_REFERENCE, 40),
    BRAND(Category.BRAND, 30),
    PROJECT_CODE(Category.BRAND, 30),
    /** Indian Financial System Code: four letters (the bank), 0, six branch characters. */
    IFSC(Category.BRAND, 55);

    /** The four categories in the Application Code Sanitization Guidelines. */
    public enum Category { BRAND, PII, INTERNAL_REFERENCE, CREDENTIAL }

    private final Category category;
    private final int priority;

    EntityType(Category category, int priority) {
        this.category = category;
        this.priority = priority;
    }

    public Category category() {
        return category;
    }

    public int priority() {
        return priority;
    }
}
