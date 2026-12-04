A rule reload builds a new detection context for every flow worker before
it frees the old ones. With detection enabled, --memory-analysis measures
one context and counts it once per W thread, and the estimate adds that
second set to the other components.
