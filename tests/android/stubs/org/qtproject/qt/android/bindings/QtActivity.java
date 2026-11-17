package org.qtproject.qt.android.bindings;

import android.app.Activity;
import android.content.Intent;

/** Minimal Qt lifecycle surface; host tests execute the real DevourActivity. */
public class QtActivity extends Activity {
    protected void onResume() {
    }

    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
    }
}
