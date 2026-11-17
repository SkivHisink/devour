import Foundation

/// Secret-free lifecycle surface retained by the Network Extension provider.
protocol DevourPacketTunnelEngine: AnyObject {
    func stop(completion: @escaping () -> Void)
}
