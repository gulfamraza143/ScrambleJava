package com.scramble;

import java.util.List;

/** Finds candidate sensitive values in a text. Candidates may overlap; {@link DetectionEngine} resolves that. */
interface Detector {
    List<Detection> detect(String text);
}
