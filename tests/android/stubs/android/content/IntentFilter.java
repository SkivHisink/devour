package android.content;

import java.util.HashSet;
import java.util.Set;

/** Host-only action filtering for deterministic system broadcasts. */
public final class IntentFilter {
    private final Set<String> actions = new HashSet<>();
    public void addAction(String action) { actions.add(action); }
    public boolean hasAction(String action) { return actions.contains(action); }
}
