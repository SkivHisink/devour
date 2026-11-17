package app.devour.client;

import android.content.Intent;

import org.qtproject.qt.android.bindings.QtActivity;

/** Qt activity hooks for event-driven system VPN-consent observation. */
public final class DevourActivity extends QtActivity {
    @Override
    protected void onResume() {
        super.onResume();
        DevourVpnServiceContract.onActivityResumed(this);
    }

    @Override
    protected void onActivityResult(
            int requestCode,
            int resultCode,
            Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        DevourVpnServiceContract.onConsentActivityResult(
                this,
                requestCode,
                resultCode);
    }
}
