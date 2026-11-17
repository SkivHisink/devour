package app.devour.client;

import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

/** Applies VPN exclusion before binding each WireGuard UDP socket. */
final class DevourAndroidSocketRouter
        implements DevourNativePacketEngine.SocketRouter {
    private final VpnService owner;

    DevourAndroidSocketRouter(VpnService owner) {
        this.owner = owner;
    }

    @Override
    public boolean protectAndBind(Network network, int socketFileDescriptor) {
        if (owner == null || network == null || socketFileDescriptor < 0
                || !owner.protect(socketFileDescriptor)) {
            return false;
        }
        try (ParcelFileDescriptor duplicate =
                     ParcelFileDescriptor.fromFd(socketFileDescriptor)) {
            network.bindSocket(duplicate.getFileDescriptor());
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
