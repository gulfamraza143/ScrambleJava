package com.scramble;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Runs every detector over a text and keeps one non-overlapping set of detections. */
public final class DetectionEngine {

    private final List<Detector> detectors;

    public DetectionEngine(ScrambleConfig config) {
        this(config, FixedMappings.empty());
    }

    /**
     * With a mappings file. The fixed-mapping detector comes first: {@link #resolveOverlaps} sorts stably, so on an
     * exact tie (same span, type priority and start) the bank's chosen replacement wins over a random one. The config
     * lists lose the terms and domains the mappings cover.
     */
    public DetectionEngine(ScrambleConfig config, FixedMappings mappings) {
        this.detectors = List.of(new FixedMappingDetector(mappings), new PatternDetector(config.employeeIdPatterns()),
                new DictionaryDetector(mappings.applyTo(config)), new PhileasDetector());
    }

    /** A custom detector set; used by tests to disable a detector and prove the verification gate catches it. */
    DetectionEngine(List<Detector> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    public List<Detection> detect(String text) {
        List<Detection> candidates = new ArrayList<>();
        for (Detector detector : detectors) {
            candidates.addAll(detector.detect(text));
        }
        return resolveOverlaps(candidates);
    }

    /**
     * Longest span first, then higher type priority, then earliest; a candidate overlapping one already kept is
     * dropped. So a private key block absorbs everything inside it, an email at a bank domain stays one email,
     * and no character is ever replaced twice. The result is sorted by position.
     */
    static List<Detection> resolveOverlaps(List<Detection> candidates) {
        List<Detection> ordered = new ArrayList<>(candidates);
        ordered.sort(Comparator.comparingInt(Detection::length).reversed()
                .thenComparing(d -> -d.type().priority())
                .thenComparingInt(Detection::start));
        TreeMap<Integer, Detection> kept = new TreeMap<>(); // by start; kept spans never overlap each other
        for (Detection d : ordered) {
            Map.Entry<Integer, Detection> before = kept.floorEntry(d.start());
            Map.Entry<Integer, Detection> after = kept.ceilingEntry(d.start());
            boolean clash = (before != null && before.getValue().overlaps(d))
                    || (after != null && after.getValue().overlaps(d));
            if (!clash) {
                kept.put(d.start(), d);
            }
        }
        return new ArrayList<>(kept.values());
    }
}
