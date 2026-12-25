# Devour Privacy Policy

Effective date: **[TO FILL IN: DATE]**

Publisher: **[TO FILL IN: NAME OF THE PERSON OR COMPANY]**

Contact: **[TO FILL IN: E-MAIL]**

Public address of this policy: **[TO FILL IN: URL]**

## In short

- Devour is a standalone VPN client. The app sells no access and comes with no servers or keys. You add them yourself.
- We do not collect data about you. The app has no analytics, no advertising and no automatic crash reports, and it sends us nothing.
- **We do not sell, use or disclose to third parties any data for any purpose.**
- To do its job, the app connects to servers that are not ours: your provider's servers and, for some functions, Cloudflare, Google and GitHub. What each of them sees is listed below.

"Provider" means whoever runs the server or issued the key you added. It can be a VPN service, your employer or you.

## What stays on your device

**Keys and server settings.** They are kept in protected storage: encrypted for your account on Windows, encrypted with a system key on Android, in the Keychain without iCloud sync on Apple devices, in the system secret store on Linux. A Linux computer without a secret store keeps them in files that only your user account can read.

**App settings.** Language, routing rules, lists of sites and apps, installed mods, the saved list of locations.

**Traffic journal.** It is off until you turn it on. It shows which addresses, sites and apps used the VPN. The entries exist only in memory, for at most 15 minutes and at most 5,000 entries. They are never written to disk and never sent. Turning the journal off erases them. If you create a rule from an entry, its address is saved with your rules.

**Diagnostic log.** On computers and Android the app records technical events as numeric codes, without keys, addresses or site names. The log has a size limit, and new events replace the oldest. On computers you can turn it off in Settings > Application. The log leaves the device only if you share it yourself.

**Crash files on Windows.** After a crash the app keeps up to three files next to the diagnostic log. They can contain fragments of the app's memory. The app never sends them.

## What your provider receives

**When the app talks to your provider.** With an access key, the app contacts the provider to sign this device in, get the connection settings, locations and notices, and check the connection. The provider receives:

- your IP address and the time of the request;
- proof that you hold the access key, and the public keys created for this device;
- the platform, the version and the language of the app;
- identifiers the provider itself issued to this device, and an identifier of the current system start, which changes after a restart;
- the location you choose, and a device name if you give one.

The app does not send your name, e-mail, phone number, contacts, location or hardware serial numbers.

**When the VPN is on.** Your traffic passes through the provider's server. As with any VPN, the provider can see your IP address, the connection times, the amount of data and the addresses you connect to. Sites and apps that you exclude from the VPN connect directly.

What the provider keeps and for how long is set by the provider's own policy, not by this one. Please read it before you connect.

**When you report a problem.** The report is sent to your provider only after you see its exact contents and agree. It contains the platform, the app version, the protocol, the result and duration of each check and, if you allow it, traffic and switch counters. It contains no addresses, site names, keys or free text.

**When you install a VPN on your own server.** The app signs in to the server you name. The SSH password is used for that attempt only and is not saved.

## Connections to other companies

**Cloudflare, site name lookups.** With VLESS and Hysteria2, and with OpenVPN on computers, the names of the sites you open are looked up through Cloudflare's public DNS, 1.1.1.1. The lookups travel inside the VPN, so Cloudflare sees the VPN server's address instead of yours. With WireGuard and AmneziaWG, the DNS server is set by your key. See [Cloudflare's resolver privacy commitments](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/).

**Google and Cloudflare, connection checks.** On Windows and Linux, while the VPN is on, the app regularly requests an empty test page from gstatic.com or cp.cloudflare.com. On Windows it can also send a test lookup to 1.1.1.1 or 8.8.8.8. The checks go through the VPN and carry no information about you. See [Google's privacy policy](https://policies.google.com/privacy).

**GitHub, updates.** On computers and Android the app asks GitHub for the latest version when it starts and about every six hours. An update is downloaded from GitHub when you choose to install it. GitHub sees the IP address of the request (yours, if the VPN is off) and the name Devour. GitHub shows us only the total number of downloads.

**GitHub, mods.** On computers, installing a mod downloads it from the GitHub page you choose. See [GitHub's privacy statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).

On iPhone and iPad the app does not check for updates, does not install mods and does not run these connection checks.

## Mods

Mods are written by other people. A mod can see the state of the VPN, the current location and the names of your saved servers. A mod with its own program runs with the same rights as your other programs. Install only mods you trust; what they do with data is the responsibility of their authors.

## How to delete your data

- "Reset settings and remove all data" in Settings > Application signs this device out and deletes keys, settings, the diagnostic log (of both the window and the VPN service) and crash files. After the reset the log starts anew; you can turn it off on the same page.
- Reset the app before you uninstall it: some systems keep protected entries after an app is removed.
- We hold no data about you, so there is nothing for us to show, correct or delete. For data held by your provider, contact the provider.

## Changes

If this policy changes, the new version is published at the address above and included in the next version of the app, with a new effective date.
